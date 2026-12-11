import json
import os
import subprocess
import unittest,tempfile,sys,hashlib
from pathlib import Path
from unittest.mock import patch
from execution_guard_v04 import Guard,release

KEY = b't' * 32
AUTH = {'principal': 'user', 'secret': 'fixture-user'}
GUARD_CONFIG = {'evidence_key': KEY, 'credentials': {'user': AUTH['secret']}}

def cmd(s): return [sys.executable,'-c',s]
class Tests(unittest.TestCase):
 def setUp(self):
  self.enterContext(patch.dict(os.environ, GUARD_EVIDENCE_KEY=KEY.hex(),
                               GUARD_USER_SECRET=AUTH['secret']))
  self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); self.db=Path(self.tmp.name)/'guard.db'
 def make_guard(self, allowed, **kwargs):
  guard = Guard(self.db, allowed, **GUARD_CONFIG, **kwargs)
  self.addCleanup(guard.db.close)
  return guard
 def test_release(self):
  good=dict(status='pass',degraded=False,passed=True); self.assertTrue(release(0,good))
  for k,v in [('status','fail'),('degraded',True),('passed',False),('degraded',0),('passed',1)]:
   self.assertFalse(release(0,dict(good,**{k:v})))
  for k in good: self.assertFalse(release(0,{x:y for x,y in good.items() if x!=k}))
  self.assertFalse(release(False,good)); self.assertFalse(release(1,good))
 def test_fallback_and_persistence(self):
  a,b=cmd('raise SystemExit(1)'),cmd('print(42)'); g=self.make_guard([a,b]); g.add('a',a); g.add('b',b); r=g.run(**AUTH); self.assertEqual(r['task'],'b'); self.assertEqual(r['sha256'],hashlib.sha256(('42'+os.linesep).encode()).hexdigest()); g.db.close(); g=self.make_guard([a,b]); self.assertTrue(g.run(**AUTH)['notify']); self.assertFalse(g.run(**AUTH)['notify'])
 def test_empty(self):
  a=cmd('pass'); g=self.make_guard([a]); g.add('a',a); self.assertEqual(g.run(**AUTH)['state'],'EXHAUSTED'); self.assertEqual(g.db.execute('SELECT state FROM tasks').fetchone()[0],'FAILED')
 def test_revocation(self):
  a=cmd('print(1)'); g=self.make_guard([a]); g.add('a',a); g.revoke(**AUTH); self.assertEqual(g.run(**AUTH)['state'],'REVOKED'); self.assertEqual(g.db.execute('SELECT count(*) FROM evidence').fetchone()[0],0)
 def test_unauthorized(self):
  g=self.make_guard([]); self.assertRaises(PermissionError,g.add,'a',cmd('print(1)'))
 def test_asr_degraded(self):
  a=cmd('print(\'{"status":"pass","degraded":true,"passed":true}\')'); g=self.make_guard([a]); g.add('a',a,True); self.assertEqual(g.run(**AUTH)['state'],'EXHAUSTED')
 def test_timeout(self):
  a,b=cmd('import time;time.sleep(10)'),cmd('print(1)'); g=self.make_guard([a,b],timeout=3); g.add('a',a);g.add('b',b);self.assertEqual(g.run(**AUTH)['task'],'b');self.assertEqual(g.db.execute('SELECT error FROM evidence ORDER BY id').fetchone()[0],'timeout')

 def run_txt_demo(self, script, *, preexisting=False):
  output = self.db.with_suffix('.txt')
  config = self.db.with_suffix('.json')
  if preexisting:
   output.write_bytes(b'verified\n')
  command = [sys.executable, '-c', script, str(output)]
  config.write_text(json.dumps([{
   'id': 'txt',
   'command': command,
   'artifact': {'path': str(output), 'expected_text': 'verified\n'},
  }]), encoding='utf-8')
  guard_script = Path(__file__).with_name('execution_guard_v04.py')
  process = subprocess.run(
   [sys.executable, str(guard_script), '--db', str(self.db), '--config', str(config)],
   capture_output=True, timeout=20,  # failures now exit non-zero; results are asserted from the JSON state
  )
  return json.loads(process.stdout), output

 def test_txt_demo_with_actual_file(self):
  result, output = self.run_txt_demo(
   "import sys; from pathlib import Path; Path(sys.argv[1]).write_bytes(b'verified\\r\\n')"
  )
  self.assertEqual(result['state'], 'EXECUTED')
  self.assertEqual(output.read_bytes(), b'verified\r\n')
  digest = hashlib.sha256(output.read_bytes()).hexdigest()
  self.assertEqual(result['artifact_sha256'], digest)
  guard = self.make_guard([])
  evidence = guard.db.execute(
   'SELECT path, sha256 FROM artifact_evidence WHERE evidence_id=?', (result['evidence_id'],)
  ).fetchone()
  self.assertIsNotNone(evidence)
  self.assertTrue(Path(evidence[0]).samefile(output))
  self.assertEqual(evidence[1], digest)

 def test_success_message_without_txt(self):
  result, output = self.run_txt_demo("print('finished')")
  self.assertFalse(output.exists())
  self.assertEqual(result['state'], 'EXHAUSTED')
  self.assertIn('did not create', result['last_failure']['error'])
  guard = self.make_guard([])
  self.assertEqual(guard.db.execute('SELECT state FROM tasks').fetchone(), ('FAILED',))
  self.assertEqual(guard.db.execute('SELECT code FROM evidence').fetchone(), (0,))

 def test_txt_content_mismatch(self):
  result, _ = self.run_txt_demo(
   "import sys; from pathlib import Path; Path(sys.argv[1]).write_bytes(b'wrong')"
  )
  self.assertIn('differ from the expected text', result['last_failure']['error'])

 def test_preexisting_txt_is_not_accepted(self):
  result, _ = self.run_txt_demo("print('finished')", preexisting=True)
  self.assertIn('already exists', result['last_failure']['error'])
  guard = self.make_guard([])
  self.assertEqual(guard.db.execute('SELECT code FROM evidence').fetchone(), (None,))

 def test_changed_txt_contract_requires_new_id(self):
  output = self.db.with_suffix('.txt')
  command = cmd(f"from pathlib import Path; Path({str(output)!r}).write_bytes(b'old')")
  guard = self.make_guard([command])
  guard.add('txt', command, artifact={'path': str(output), 'expected_text': 'old'})
  config = self.db.with_suffix('.json')
  config.write_text(json.dumps([{
   'id': 'txt', 'command': command,
   'artifact': {'path': str(output), 'expected_text': 'new'},
  }]), encoding='utf-8')
  guard_script = Path(__file__).with_name('execution_guard_v04.py')
  process = subprocess.run(
   [sys.executable, str(guard_script), '--db', str(self.db), '--config', str(config)],
   capture_output=True, timeout=20,
  )
  self.assertEqual(process.returncode, 2)
  self.assertIn(b'Use a new task ID and output path', process.stderr)
  self.assertFalse(output.exists())
  self.assertEqual(guard.db.execute('SELECT state FROM tasks').fetchone(), ('READY',))

 def test_interruption_remains_pending_after_reopen(self):
  command = cmd("print('finished')")
  for signal, state in ((KeyboardInterrupt, 'INTERRUPTED'), (SystemExit, 'RUNNING')):
   with self.subTest(signal=signal), tempfile.TemporaryDirectory() as directory:
    db = Path(directory) / 'guard.db'
    guard = Guard(db, [command], **GUARD_CONFIG)
    try:
     guard.add('txt', command, artifact={
      'path': str(db.with_suffix('.txt')), 'expected_text': 'verified\n',
     })
     with patch('execution_guard_v04.subprocess.run', side_effect=signal):
      if signal is KeyboardInterrupt:
       self.assertEqual(guard.run(**AUTH)['state'], 'INTERRUPTED')
      else:
       with self.assertRaises(SystemExit):
        guard.run(**AUTH)
    finally:
     guard.db.close()
    reopened = Guard(db, [command], **GUARD_CONFIG)
    try:
     self.assertEqual(reopened.run(**AUTH), {'state': 'PENDING', 'tasks': {'txt': state}, 'notify': False})
    finally:
     reopened.db.close()

 def run_cli(self, task_config):
  config = self.db.with_suffix('.json')
  config.write_text(json.dumps([task_config]), encoding='utf-8')
  script = Path(__file__).with_name('execution_guard_v04.py')
  process = subprocess.run([sys.executable, str(script), '--db', str(self.db), '--config', str(config)],
                           capture_output=True, timeout=20)
  return process.returncode, json.loads(process.stdout)

 def test_cli_exit_code_matches_verdict(self):
  out = Path(self.tmp.name) / 'ok.txt'
  code, data = self.run_cli({'id': 'ok', 'command': cmd(f"open({str(out)!r},'w',encoding='utf-8').write('x')"),
                             'artifact': {'path': str(out), 'expected_text': 'x'}})
  self.assertEqual((code, data['verdict'], data['exit_code'], data['state']), (0, 'EXECUTED', 0, 'EXECUTED'))
  self.assertEqual(data['stdout_sha256'], data['sha256'])
  missing = Path(self.tmp.name) / 'missing.txt'
  code, data = self.run_cli({'id': 'miss', 'command': cmd("print('success')"),
                             'artifact': {'path': str(missing), 'expected_text': 'x'}})
  self.assertEqual((code, data['verdict']), (1, 'FAILED'))
  self.assertIn(str(missing), data['last_failure']['error'])
  self.assertFalse(missing.exists())

 def test_cli_exit_code_for_pending_and_nothing_to_run(self):
  out = Path(self.tmp.name) / 'p.txt'
  command = cmd("print('x')")
  guard = self.make_guard([command]); guard.add('p', command, artifact={'path': str(out), 'expected_text': 'x'})
  guard.db.execute("UPDATE tasks SET state='INTERRUPTED'"); guard.db.commit(); guard.db.close()
  code, data = self.run_cli({'id': 'p', 'command': command, 'artifact': {'path': str(out), 'expected_text': 'x'}})
  self.assertEqual((code, data['verdict'], data['state']), (3, 'PENDING', 'PENDING'))
  self.assertFalse(out.exists())

if __name__=='__main__': unittest.main(verbosity=2)
