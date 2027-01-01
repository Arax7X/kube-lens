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


class SharedTest(unittest.TestCase):
    def test_reported(self):
        self.assertIn('Containers in the pod share one process namespace', reported('{"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "x"}, "spec": {"shareProcessNamespace": true, "containers": [{"name": "a", "image": "nginx:1.27"}]}}'))

    def test_left_alone(self):
        self.assertNotIn('Containers in the pod share one process namespace', reported('{"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "x"}, "spec": {"containers": [{"name": "a", "image": "nginx:1.27"}]}}'))


if __name__ == "__main__":
    unittest.main()
