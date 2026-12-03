"""Run trusted local commands with optional UTF-8 text artifact verification."""
import sqlite3, json, hashlib, subprocess, time, argparse
from pathlib import Path

def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('duplicate JSON key: ' + key)
            result[key] = value
        return result
    def constant(value):
        raise ValueError('nonstandard JSON constant: ' + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)

def release(code, data):
    return (type(code) is int and code == 0 and isinstance(data, dict)
            and data.get('status') == 'pass' and data.get('degraded') is False
            and data.get('passed') is True)

def artifact_spec(artifact):
    if artifact is None:
        return None, None
    path = artifact['path']
    content = artifact['expected_text']
    if not isinstance(path, str) or not path.strip() or not isinstance(content, str) or not content.strip():
        raise ValueError('artifact requires a path and non-empty expected_text')
    return str(Path(path).resolve()), content

class Guard:
    def __init__(self, db, allowed, timeout=10):
        if not 0 < timeout <= 60: raise ValueError('timeout')
        self.db=sqlite3.connect(db); self.allowed={tuple(c) for c in allowed}; self.timeout=timeout
        self.db.executescript('''CREATE TABLE IF NOT EXISTS tasks(id TEXT PRIMARY KEY, command TEXT, state TEXT, asr INTEGER);
        CREATE TABLE IF NOT EXISTS evidence(id INTEGER PRIMARY KEY, task TEXT, code INTEGER, stdout BLOB, stderr BLOB, sha TEXT, error TEXT, ts REAL);
        CREATE TABLE IF NOT EXISTS control(key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE IF NOT EXISTS expected_text(task TEXT PRIMARY KEY, path TEXT NOT NULL UNIQUE, content TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS artifact_evidence(evidence_id INTEGER PRIMARY KEY, path TEXT NOT NULL, sha256 TEXT NOT NULL);''')
    def add(self, id, command, asr=False, *, artifact=None):
        if tuple(command) not in self.allowed: raise PermissionError('not authorized')
        path, content = artifact_spec(artifact)
        with self.db:
            self.db.execute('INSERT INTO tasks VALUES(?,?,?,?)',(id,json.dumps(command),'READY',int(asr)))
            if artifact is not None:
                self.db.execute('INSERT INTO expected_text VALUES (?,?,?)', (id, path, content))
    def revoke(self):
        with self.db: self.db.execute("INSERT OR REPLACE INTO control VALUES('revoked','1')")
    def run(self, limit=5):
        if type(limit) is not int or not 1<=limit<=5: raise ValueError('limit')
        last_failure = None
        for _ in range(limit):
            with self.db:
                self.db.execute('BEGIN IMMEDIATE')
                if self.db.execute("SELECT 1 FROM control WHERE key='revoked'").fetchone(): return {'state':'REVOKED'}
                row=self.db.execute("""SELECT tasks.id, command, asr, path, content FROM tasks
                    LEFT JOIN expected_text ON tasks.id=expected_text.task
                    WHERE state='READY' ORDER BY tasks.rowid LIMIT 1""").fetchone()
                if not row:
                    pending = dict(self.db.execute("SELECT id,state FROM tasks WHERE state IN ('RUNNING','INTERRUPTED')"))
                    if pending:
                        result = {'state':'PENDING', 'tasks':pending, 'notify':False}
                    else:
                        first=self.db.execute("INSERT OR IGNORE INTO control VALUES('wake','1')").rowcount
                        result = {'state':'EXHAUSTED','notify':bool(first)}
                    if last_failure is not None:
                        result['last_failure'] = last_failure
                    return result
                id,raw,asr,artifact_path,expected=row; cmd=json.loads(raw)
                if tuple(cmd) not in self.allowed:
                    self.db.execute("UPDATE tasks SET state='BLOCKED' WHERE id=?",(id,)); continue
                self.db.execute("UPDATE tasks SET state='RUNNING' WHERE id=?",(id,))
            code=None; out=err=b''; error=''
            artifact_sha = None
            interrupted = False
            try:
                if artifact_path is not None and Path(artifact_path).exists():
                    error = 'The output path already exists. Use a fresh output path for this task.'
                else:
                    p=subprocess.run(cmd,capture_output=True,timeout=self.timeout,shell=False); code,out,err=p.returncode,p.stdout,p.stderr
                    if code == 0 and artifact_path is not None:
                        artifact_sha, error = verify_text_artifact(artifact_path, expected)
            except subprocess.TimeoutExpired as e: out,err,error=e.stdout or b'',e.stderr or b'','timeout'
            except OSError as e: error=type(e).__name__
            except KeyboardInterrupt:
                error = 'interrupted'
                interrupted = True
            try: data=strict_json(out)
            except (ValueError,UnicodeError): data=None
            if artifact_path is not None:
                ok = artifact_sha is not None and (not asr or release(code, data))
                if not ok and not error:
                    error = 'Command failed.' if code != 0 else 'ASR result did not pass verification.'
            else:
                ok=release(code,data) if asr else code==0 and bool(out.strip())
            digest=hashlib.sha256(out).hexdigest()
            with self.db:
                revoked=self.db.execute("SELECT 1 FROM control WHERE key='revoked'").fetchone()
                state='REVOKED' if revoked else ('EXECUTED' if ok else 'FAILED')
                if interrupted and not revoked:
                    state = 'INTERRUPTED'
                cur=self.db.execute('INSERT INTO evidence(task,code,stdout,stderr,sha,error,ts) VALUES(?,?,?,?,?,?,?)',(id,code,out,err,digest,error,time.time()))
                if artifact_sha is not None:
                    self.db.execute('INSERT INTO artifact_evidence VALUES (?,?,?)', (cur.lastrowid,artifact_path,artifact_sha))
                self.db.execute('UPDATE tasks SET state=? WHERE id=?',(state,id))
            if revoked: return {'state':state}
            if interrupted:
                return {'state':state,'task':id,'evidence_id':cur.lastrowid}
            if ok:
                result = {'state':state,'task':id,'evidence_id':cur.lastrowid,'stdout_sha256':digest,'sha256':digest}  # sha256 is a deprecated alias of stdout_sha256 (hash of command stdout, not the artifact)
                if artifact_sha is not None:
                    result.update(artifact_path=artifact_path, artifact_sha256=artifact_sha)
                return result
            if artifact_path is not None:
                last_failure = {'task':id, 'evidence_id':cur.lastrowid, 'error':error}
        result = {'state':'LIMIT','notify':False}
        if last_failure is not None:
            result['last_failure'] = last_failure
        return result

def verify_text_artifact(path, expected):
    try:
        payload = Path(path).read_bytes()
        text = payload.decode('utf-8')
    except FileNotFoundError:
        return None, f'Command exited successfully but did not create {path}. Check the output path and read back the file.'
    except (OSError, UnicodeError):
        return None, f'Cannot read {path} as UTF-8 text. Check the output and its encoding.'
    if text.replace('\r\n', '\n') != expected.replace('\r\n', '\n'):
        return None, f'Contents of {path} differ from the expected text. Check the generated file.'
    return hashlib.sha256(payload).hexdigest(), ''

EXIT_CODES = {'EXECUTED': 0, 'FAILED': 1, 'PENDING': 3, 'REVOKED': 4, 'NO_RESULT': 5}

def cli_verdict(result):
    """Map a run result to (verdict, exit code). argparse errors keep exit code 2."""
    state = result.get('state')
    if state == 'EXECUTED': verdict = 'EXECUTED'
    elif state in ('PENDING', 'INTERRUPTED'): verdict = 'PENDING'
    elif state == 'REVOKED': verdict = 'REVOKED'
    elif result.get('last_failure') is not None or state == 'FAILED': verdict = 'FAILED'
    else: verdict = 'NO_RESULT'
    return verdict, EXIT_CODES[verdict]

if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('--db',required=True); p.add_argument('--config',required=True); a=p.parse_args()
    cfg=json.loads(Path(a.config).read_text(encoding='utf-8')); g=Guard(a.db,[x['command'] for x in cfg],timeout=10)
    try:
        new_tasks = []
        for x in cfg:
            task_id, command = x['id'], x['command']
            asr, artifact = x.get('asr', False), x.get('artifact')
            saved = g.db.execute("""SELECT command, asr, path, content FROM tasks
                LEFT JOIN expected_text ON tasks.id=expected_text.task WHERE tasks.id=?""", (task_id,)).fetchone()
            if saved is None:
                new_tasks.append(x)
            elif artifact is not None or saved[2] is not None:
                if (json.loads(saved[0]), *saved[1:]) != (command, int(asr), *artifact_spec(artifact)):
                    p.error(f'Task {task_id} already has a different definition. Use a new task ID and output path.')
        for x in new_tasks:
            g.add(x['id'],x['command'],x.get('asr',False),artifact=x.get('artifact'))
        result = g.run()
        verdict, code = cli_verdict(result)
        result['verdict'], result['exit_code'] = verdict, code
        print(json.dumps(result,ensure_ascii=False))
    finally:
        g.db.close()
    raise SystemExit(code)
