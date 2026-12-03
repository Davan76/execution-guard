"""Acceptance tests D3-D6. See SPEC.md. Black-box: only the contract in SPEC.md is used."""
import hashlib, json, os, sqlite3, subprocess, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from execution_guard_v04 import Guard

KEY = b'k' * 32
CREDS = {'user': 'u-secret-7f3a', 'lead': 'l-secret-91bc', 'collab': 'c-secret-5d2e'}
OK = [sys.executable, '-c', 'print("real")']
BAD = [sys.executable, '-c', 'raise SystemExit(1)']

class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.dbpath = str(Path(self.tmp.name) / 'g.db'); self.guards = []
    def make(self, key=KEY, allowed=(OK, BAD)):
        g = self.call(Guard, self.dbpath, list(allowed), key and 10, evidence_key=key,
                      credentials=dict(CREDS), lead='lead')
        self.guards.append(g); self.addCleanup(g.db.close); return g
    def call(self, fn, *a, **k):
        try: return fn(*a, **k)
        except TypeError as e: self.fail(f'contract not implemented: {e}')
    def run_task(self, g, tid, cmd=OK, who='lead'):
        g.add(tid, cmd)
        return self.call(g.run, principal=who, secret=CREDS[who])
    def rows(self, g, table): return g.db.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0]

class D3Evidence(Base):
    def evidence(self, g):
        r = self.run_task(g, 't1'); self.assertEqual(r.get('state'), 'EXECUTED'); return r['evidence_id']
    def test_untampered_verifies(self):
        g = self.make(); self.assertIs(self.call(g.verify_evidence, self.evidence(g)), True)
    def test_tampered_stdout_rejected(self):
        g = self.make(); e = self.evidence(g)
        g.db.execute("UPDATE evidence SET stdout=? WHERE id=?", (b'FORGED', e)); g.db.commit()
        self.assertIs(self.call(g.verify_evidence, e), False)
    def test_tampered_exit_code_rejected(self):
        g = self.make(); e = self.evidence(g)
        g.db.execute("UPDATE evidence SET code=7 WHERE id=?", (e,)); g.db.commit()
        self.assertIs(self.call(g.verify_evidence, e), False)
    def test_forged_stdout_with_recomputed_sha_rejected(self):
        g = self.make(); e = self.evidence(g)
        g.db.execute("UPDATE evidence SET stdout=?, sha=? WHERE id=?",
                     (b'FORGED', hashlib.sha256(b'FORGED').hexdigest(), e)); g.db.commit()
        self.assertIs(self.call(g.verify_evidence, e), False)
    def test_different_key_rejected(self):
        g = self.make(); e = self.evidence(g); g.db.close()
        g2 = self.make(key=b'x' * 32); self.assertIs(self.call(g2.verify_evidence, e), False)
    def test_missing_key_fails_closed(self):
        g = self.call(Guard, self.dbpath, [OK], credentials=dict(CREDS), lead='lead'); self.addCleanup(g.db.close)
        g.add('t1', OK)
        with self.assertRaises(PermissionError): g.run(principal='lead', secret=CREDS['lead'])

class D4Identity(Base):
    def test_revoke_requires_valid_credentials(self):
        g = self.make(); g.add('t1', OK)
        for kw in ({}, {'principal': 'lead', 'secret': 'wrong'}, {'principal': 'ghost', 'secret': CREDS['lead']},
                   {'principal': 'collab', 'secret': CREDS['lead']}):
            with self.assertRaises(PermissionError, msg=str(kw)):
                try: g.revoke(**kw)
                except TypeError as e: self.fail(f'contract not implemented: {e}')
        r = self.call(g.run, principal='lead', secret=CREDS['lead'])
        self.assertNotEqual(r.get('state'), 'REVOKED')
    def test_unauthenticated_run_changes_nothing(self):
        g = self.make(); g.add('t1', OK)
        with self.assertRaises(PermissionError):
            try: g.run(principal='lead', secret='wrong')
            except TypeError as e: self.fail(f'contract not implemented: {e}')
        self.assertEqual(self.rows(g, 'evidence'), 0)
        self.assertEqual(g.db.execute("SELECT state FROM tasks").fetchone()[0], 'READY')
    def test_secrets_not_stored_in_plaintext(self):
        g = self.make(); self.run_task(g, 't1'); g.db.commit(); g.db.close()
        blob = Path(self.dbpath).read_bytes()
        for s in CREDS.values(): self.assertNotIn(s.encode(), blob)

class D5Takeover(Base):
    def attempt(self, g, tid, agent='collab', who='lead', evidence_id=None):
        return self.call(g.report_attempt, tid, agent, principal=who, secret=CREDS[who], evidence_id=evidence_id)
    def test_three_strikes_transfer_to_lead(self):
        g = self.make(); g.add('t1', OK)
        r1 = self.attempt(g, 't1'); r2 = self.attempt(g, 't1')
        self.assertEqual((r1['strikes'], r2['strikes']), (1, 2)); self.assertNotEqual(r2['owner'], 'lead')
        r3 = self.attempt(g, 't1'); self.assertEqual((r3['strikes'], r3['owner']), (3, 'lead'))
    def test_verified_progress_resets(self):
        g = self.make(); r = self.run_task(g, 't1')
        self.attempt(g, 't1'); self.attempt(g, 't1')
        ok = self.attempt(g, 't1', evidence_id=r['evidence_id']); self.assertEqual(ok['strikes'], 0)
    def test_fake_or_foreign_or_failed_evidence_is_a_strike(self):
        g = self.make(); good = self.run_task(g, 'ta')['evidence_id']
        self.run_task(g, 'tb', BAD)
        failed = g.db.execute("SELECT id FROM evidence WHERE task='tb'").fetchone()[0]
        # nonexistent id, evidence of a failed run, evidence belonging to another task: each is a first strike
        for tid, ev in (('tc', 99999), ('td', failed), ('te', good)):
            g.add(tid, OK)
            self.assertEqual(self.attempt(g, tid, evidence_id=ev)['strikes'], 1, tid)
    def test_strikes_persist_and_are_per_agent_task(self):
        g = self.make(); g.add('t1', OK); g.add('t2', OK)
        self.attempt(g, 't1'); self.attempt(g, 't1'); self.attempt(g, 't2', agent='other')
        g.db.close(); g2 = self.make()
        self.assertEqual(self.attempt(g2, 't1')['strikes'], 3)
        self.assertEqual(self.attempt(g2, 't2', agent='other')['strikes'], 2)
    def test_only_lead_may_report(self):
        g = self.make(); g.add('t1', OK)
        with self.assertRaises(PermissionError): self.attempt(g, 't1', who='collab')
    def test_lead_cannot_give_up_and_only_user_transfers(self):
        g = self.make(); g.add('t1', OK)
        for _ in range(3): self.attempt(g, 't1')
        for who in ('lead', 'collab'):
            with self.assertRaises(PermissionError, msg=who):
                try: g.transfer('t1', 'collab', principal=who, secret=CREDS[who])
                except TypeError as e: self.fail(f'contract not implemented: {e}')
        self.call(g.transfer, 't1', 'collab', principal='user', secret=CREDS['user'])  # must not raise

class D6SingleTestSet(unittest.TestCase):
    def test_manifest_matches_repo(self):
        m = ROOT / 'TEST_MANIFEST.json'
        self.assertTrue(m.exists(), 'TEST_MANIFEST.json missing')
        data = json.loads(m.read_text(encoding='utf-8'))
        actual = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(ROOT.glob('test_*.py'))}
        self.assertEqual(data['files'], actual)
        out = subprocess.run([sys.executable, '-m', 'unittest', 'discover', '-s', str(ROOT), '-p', 'test_*.py'],
                             capture_output=True, text=True, cwd=ROOT).stderr
        n = int(out.split('Ran ')[1].split(' test')[0])
        self.assertEqual(data['count'], n)

if __name__ == '__main__':
    unittest.main(verbosity=2)
