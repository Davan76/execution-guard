"""Run trusted local commands with optional UTF-8 text artifact verification."""
import sqlite3, json, hashlib, hmac, os, subprocess, time, argparse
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
    def __init__(self, db, allowed, timeout=10, *, evidence_key=None, credentials=None, lead=None):
        if not 0 < timeout <= 60: raise ValueError('timeout')
        if evidence_key is not None and not isinstance(evidence_key, bytes):
            raise TypeError('evidence_key must be bytes')
        self._evidence_key = evidence_key
        self._credentials = {name: secret.encode('utf-8')
                             for name, secret in (credentials or {}).items() if secret}
        if len(set(self._credentials.values())) != len(self._credentials):
            raise ValueError('each principal must have a distinct secret')
        self._lead = lead
        self.db=sqlite3.connect(db); self.allowed={tuple(c) for c in allowed}; self.timeout=timeout
        self.db.executescript('''CREATE TABLE IF NOT EXISTS tasks(id TEXT PRIMARY KEY, command TEXT, state TEXT, asr INTEGER);
        CREATE TABLE IF NOT EXISTS evidence(id INTEGER PRIMARY KEY, task TEXT, code INTEGER, stdout BLOB, stderr BLOB, sha TEXT, error TEXT, ts REAL);
        CREATE TABLE IF NOT EXISTS control(key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE IF NOT EXISTS expected_text(task TEXT PRIMARY KEY, path TEXT NOT NULL UNIQUE, content TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS artifact_evidence(evidence_id INTEGER PRIMARY KEY, path TEXT NOT NULL, sha256 TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS evidence_signatures (evidence_id INTEGER PRIMARY KEY, state TEXT NOT NULL, mac BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS task_owners (task TEXT PRIMARY KEY, owner TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS attempts (task TEXT, agent TEXT, strikes INTEGER NOT NULL, PRIMARY KEY(task,agent));
        CREATE TABLE IF NOT EXISTS used_progress (task TEXT, agent TEXT, evidence_id INTEGER, PRIMARY KEY(task,agent,evidence_id));''')
    def _authorize(self, principal, secret, *, role=None):
        if not isinstance(principal, str) or not isinstance(secret, str):
            raise PermissionError('valid credentials required')
        expected = self._credentials.get(principal)
        if (expected is None or not hmac.compare_digest(expected, secret.encode('utf-8'))
                or (role is not None and principal != role)):
            raise PermissionError('valid credentials required')

    def _evidence_digest(self, evidence_id, evidence, state, artifact):
        # SQLite reads output back as bytes. Encode BLOBs and their types explicitly.
        fields = [evidence_id, *evidence, state, artifact]
        payload = json.dumps(fields, default=lambda value: {'blob': value.hex()},
                             separators=(',', ':'), allow_nan=False).encode('utf-8')
        return hmac.digest(self._evidence_key, payload, 'sha256')

    def _verified_evidence(self, evidence_id):
        if not self._evidence_key or type(evidence_id) is not int:
            return None
        row = self.db.execute("""SELECT e.task,e.code,e.stdout,e.stderr,e.sha,e.error,e.ts,
            s.state,s.mac,a.path,a.sha256
            FROM evidence e JOIN evidence_signatures s ON e.id=s.evidence_id
            LEFT JOIN artifact_evidence a ON e.id=a.evidence_id WHERE e.id=?""",
                              (evidence_id,)).fetchone()
        if row is None:
            return None
        task, _, _, _, _, _, _, state, mac, artifact_path, artifact_sha = row
        artifact = (artifact_path, artifact_sha) if artifact_path is not None else None
        try:
            expected = self._evidence_digest(evidence_id, row[:7], state, artifact)
        except (TypeError, ValueError, AttributeError):
            return None
        if not isinstance(mac, bytes) or not hmac.compare_digest(mac, expected):
            return None
        return task, state

    def verify_evidence(self, evidence_id):
        return self._verified_evidence(evidence_id) is not None

    def report_attempt(self, task_id, agent, *, principal=None, secret=None, evidence_id=None):
        self._authorize(principal, secret)
        if principal != self._lead:
            raise PermissionError('only the lead may report an attempt')
        if not isinstance(agent, str) or not agent.strip():
            raise ValueError('agent required')
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            self._require_task(task_id)
            owner = self.db.execute('SELECT owner FROM task_owners WHERE task=?',
                                    (task_id,)).fetchone()
            owner = owner[0] if owner else agent
            previous = self.db.execute('SELECT strikes FROM attempts WHERE task=? AND agent=?',
                                       (task_id, agent)).fetchone()
            strikes = (previous[0] if previous else 0) + 1
            if self._verified_evidence(evidence_id) == (task_id, 'EXECUTED'):
                consumed = self.db.execute('INSERT OR IGNORE INTO used_progress VALUES (?,?,?)',
                                           (task_id, agent, evidence_id))
                if consumed.rowcount:
                    strikes = 0
            if strikes >= 3:
                owner = self._lead
            self.db.execute('INSERT OR REPLACE INTO attempts VALUES (?,?,?)',
                            (task_id, agent, strikes))
            self.db.execute('INSERT OR REPLACE INTO task_owners VALUES (?,?)', (task_id, owner))
            return {'strikes': strikes, 'owner': owner}

    def _require_task(self, task_id):
        if not self.db.execute('SELECT 1 FROM tasks WHERE id=?', (task_id,)).fetchone():
            raise KeyError(task_id)

    def transfer(self, task_id, to, *, principal=None, secret=None):
        self._authorize(principal, secret, role='user')
        if not isinstance(to, str) or to not in self._credentials:
            raise ValueError('unknown assignee')
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            self._require_task(task_id)
            self.db.execute('INSERT OR REPLACE INTO task_owners VALUES (?,?)', (task_id, to))
    def add(self, id, command, asr=False, *, artifact=None):
        if tuple(command) not in self.allowed: raise PermissionError('not authorized')
        path, content = artifact_spec(artifact)
        with self.db:
            self.db.execute('INSERT INTO tasks VALUES(?,?,?,?)',(id,json.dumps(command),'READY',int(asr)))
            if artifact is not None:
                self.db.execute('INSERT INTO expected_text VALUES (?,?,?)', (id, path, content))
    def revoke(self, *, principal=None, secret=None):
        self._authorize(principal, secret)
        with self.db: self.db.execute("INSERT OR REPLACE INTO control VALUES('revoked','1')")
    def run(self, limit=5, *, principal=None, secret=None):
        self._authorize(principal, secret)
        if not self._evidence_key:
            raise PermissionError('evidence key required')
        if type(limit) is not int or not 1<=limit<=5: raise ValueError('limit')
        last_failure = None
        for _ in range(limit):
            with self.db:
                self.db.execute('BEGIN IMMEDIATE')
                if self.db.execute("SELECT 1 FROM control WHERE key='revoked'").fetchone(): return {'state':'REVOKED'}
                row=self.db.execute("""SELECT tasks.id, command, asr, path, content FROM tasks
                    LEFT JOIN expected_text ON tasks.id=expected_text.task
                    LEFT JOIN task_owners ON tasks.id=task_owners.task
                    WHERE state='READY' AND (owner IS NULL OR owner=? OR ?='user')
                    ORDER BY tasks.rowid LIMIT 1""", (principal, principal)).fetchone()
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
                    p=subprocess.run(cmd,capture_output=True,timeout=self.timeout,shell=False,env=command_environment()); code,out,err=p.returncode,p.stdout,p.stderr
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
                self.db.execute('BEGIN IMMEDIATE')
                revoked=self.db.execute("SELECT 1 FROM control WHERE key='revoked'").fetchone()
                state='REVOKED' if revoked else ('EXECUTED' if ok else 'FAILED')
                if interrupted and not revoked:
                    state = 'INTERRUPTED'
                evidence = (id, code, out, err, digest, error, time.time())
                cur = self.db.execute('INSERT INTO evidence(task,code,stdout,stderr,sha,error,ts) VALUES(?,?,?,?,?,?,?)',
                                      evidence)
                artifact = (artifact_path, artifact_sha) if artifact_sha is not None else None
                mac = self._evidence_digest(cur.lastrowid, evidence, state, artifact)
                self.db.execute('INSERT INTO evidence_signatures VALUES (?,?,?)',
                                (cur.lastrowid, state, mac))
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

CLI_ENV = {'GUARD_EVIDENCE_KEY', 'GUARD_USER_SECRET'}

def command_environment():
    return {name: value for name, value in os.environ.items() if name.upper() not in CLI_ENV}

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
    try:
        evidence_key = bytes.fromhex(os.environ.get('GUARD_EVIDENCE_KEY', ''))
    except ValueError:
        p.error('GUARD_EVIDENCE_KEY must contain 64 hexadecimal digits')
    secret = os.environ.get('GUARD_USER_SECRET')
    if len(evidence_key) != 32 or not secret:
        p.error('GUARD_EVIDENCE_KEY (32 bytes in hex) and GUARD_USER_SECRET are required')
    cfg = json.loads(Path(a.config).read_text(encoding='utf-8'))
    g = Guard(a.db, [x['command'] for x in cfg], timeout=10,
              evidence_key=evidence_key, credentials={'user': secret})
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
        result = g.run(principal='user', secret=secret)
        verdict, code = cli_verdict(result)
        result['verdict'], result['exit_code'] = verdict, code
        print(json.dumps(result,ensure_ascii=False))
    finally:
        g.db.close()
    raise SystemExit(code)
