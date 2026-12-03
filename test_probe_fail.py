import unittest
class Probe(unittest.TestCase):
    def test_must_fail(self): self.assertTrue(False, 'deliberate failure to probe CI')
