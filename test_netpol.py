import tempfile
import unittest
from pathlib import Path

import kube_lens


def reported(manifest):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "m.json"
        path.write_text(manifest, encoding="utf-8")
        report = kube_lens.audit_document(kube_lens.read_yaml(path)[0], str(path))
        return [f["evidence"] for f in report["findings"]]


class NetpolTest(unittest.TestCase):
    def test_reported(self):
        self.assertIn('NetworkPolicy lets all incoming traffic through', reported('{"apiVersion": "v1", "kind": "NetworkPolicy", "metadata": {"name": "x"}, "spec": {"podSelector": {}, "ingress": [{}]}}'))

    def test_left_alone(self):
        self.assertNotIn('NetworkPolicy lets all incoming traffic through', reported('{"apiVersion": "v1", "kind": "NetworkPolicy", "metadata": {"name": "x"}, "spec": {"podSelector": {}, "ingress": []}}'))


if __name__ == "__main__":
    unittest.main()
