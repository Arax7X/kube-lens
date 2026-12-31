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


class AnonymousTest(unittest.TestCase):
    def test_reported(self):
        self.assertIn('A role is given to people who have not logged in', reported('{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": {"name": "b"}, "roleRef": {"kind": "ClusterRole", "name": "view"}, "subjects": [{"kind": "Group", "name": "system:unauthenticated"}]}'))

    def test_left_alone(self):
        self.assertNotIn('A role is given to people who have not logged in', reported('{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": {"name": "b"}, "roleRef": {"kind": "ClusterRole", "name": "view"}, "subjects": [{"kind": "Group", "name": "system:authenticated-team"}]}'))


if __name__ == "__main__":
    unittest.main()
