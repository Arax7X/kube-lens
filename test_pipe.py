import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent


@unittest.skipIf(os.name == "nt", "Windows reports a closed pipe differently")
class ClosedPipeTests(unittest.TestCase):
    def test_a_reader_that_stops_early_is_not_an_error(self):
        read, write = os.pipe()
        os.close(read)
        try:
            done = subprocess.run(
                [sys.executable, str(ROOT / "kube_lens.py"), *["examples/risky-pod.yaml"]],
                cwd=str(ROOT), stdout=write, stderr=subprocess.PIPE, timeout=60)
        finally:
            os.close(write)
        self.assertEqual(done.returncode, 141, done.stderr)
        self.assertNotIn(b"Traceback", done.stderr)
        self.assertNotIn(b"roken pipe", done.stderr)


if __name__ == "__main__":
    unittest.main()
