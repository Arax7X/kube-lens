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


class ExternalTest(unittest.TestCase):
    def test_reported(self):
        self.assertIn('Service claims outside IP addresses', reported('{"apiVersion": "v1", "kind": "Service", "metadata": {"name": "x"}, "spec": {"externalIPs": ["203.0.113.5"], "ports": [{"port": 80}]}}'))

    def test_left_alone(self):
        self.assertNotIn('Service claims outside IP addresses', reported('{"apiVersion": "v1", "kind": "Service", "metadata": {"name": "x"}, "spec": {"ports": [{"port": 80}]}}'))


if __name__ == "__main__":
    unittest.main()
