# Source: ChatGPT's test_delta.py (sha256 a218f312...), adapted by Claude only to import
# execution_guard_v04 directly (no argv) so unittest discover / CI can run it.
import sys, tempfile, unittest
from pathlib import Path
from execution_guard_v04 import Guard

class Delta(unittest.TestCase):
    def check(self, payload, expected):
        with tempfile.TemporaryDirectory() as d:
            cmd = [sys.executable, '-c', f'print({payload!r})']
            g = Guard(Path(d) / 'guard.db', [cmd], evidence_key=b't' * 32,
                      credentials={'user': 'fixture-user'})
            try:
                g.add('a', cmd, True); g.run(principal='user', secret='fixture-user')
                self.assertEqual(g.db.execute('SELECT state FROM tasks').fetchone()[0], expected)
            finally:
                g.db.close()
    def test_duplicate(self): self.check('{"status":"fail","status":"pass","degraded":false,"passed":true}', 'FAILED')
    def test_nan(self): self.check('{"status":"pass","degraded":false,"passed":true,"x":NaN}', 'FAILED')
    def test_nested_duplicate(self): self.check('{"status":"pass","degraded":false,"passed":true,"x":{"a":1,"a":2}}', 'FAILED')
    def test_infinity(self): self.check('{"status":"pass","degraded":false,"passed":true,"x":Infinity}', 'FAILED')
    def test_list_duplicate(self): self.check('{"status":"pass","degraded":false,"passed":true,"x":[{"a":1,"a":2}]}', 'FAILED')
    def test_negative_infinity(self): self.check('{"status":"pass","degraded":false,"passed":true,"x":-Infinity}', 'FAILED')
    def test_valid(self): self.check('{"status":"pass","degraded":false,"passed":true}', 'EXECUTED')
    def test_valid_nested(self): self.check('{"status":"pass","degraded":false,"passed":true,"x":{"a":1,"b":[1,2]}}', 'EXECUTED')

if __name__ == '__main__':
    unittest.main(verbosity=2)
