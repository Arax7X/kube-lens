import tempfile
import unittest
from pathlib import Path

import kube_lens


def reported(manifest):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "rbac.json"
        path.write_text(manifest, encoding="utf-8")
        report = kube_lens.audit_document(kube_lens.read_yaml(path)[0], str(path))
        return [f["evidence"] for f in report["findings"]]


class ProxyTest(unittest.TestCase):
    def test_reported(self):
        self.assertIn('Role can reach the kubelet through nodes/proxy', reported('{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": {"name": "a"}, "rules": [{\'apiGroups\': [\'\'], \'resources\': [\'nodes/proxy\'], \'verbs\': [\'get\']}]}'))

    def test_left_alone(self):
        self.assertNotIn('Role can reach the kubelet through nodes/proxy', reported('{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": {"name": "a"}, "rules": [{\'apiGroups\': [\'\'], \'resources\': [\'nodes/metrics\'], \'verbs\': [\'get\']}]}'))


if __name__ == "__main__":
    unittest.main()
