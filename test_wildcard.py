import unittest

from kube_lens import audit_document

SECRETS = "ClusterRole can read every secret in the cluster"
EXEC = "Role can run commands inside running pods"
TOKEN = "Role can create tokens for other service accounts"


def reported(resources, verbs, groups=("",), **extra):
    role = {"kind": "ClusterRole", "metadata": {"name": "a"}, "rules": [
        {"apiGroups": list(groups), "resources": resources, "verbs": verbs, **extra}]}
    return [item["evidence"] for item in audit_document(role, "role.yaml")["findings"]]


class WildcardTests(unittest.TestCase):
    def test_reading_everything_includes_secrets(self):
        self.assertIn(SECRETS, reported(["*"], ["get", "list", "watch"], ["*"]))
        self.assertIn(SECRETS, reported(["secrets"], ["*"]))
        self.assertNotIn(SECRETS, reported(["*"], ["get", "list"], ["metrics.k8s.io"]))

    def test_creating_everything_includes_exec(self):
        self.assertIn(EXEC, reported(["*"], ["create"]))
        self.assertIn(EXEC, reported(["*/exec"], ["create"]))
        self.assertNotIn(EXEC, reported(["*"], ["create"], ["batch"]))

    def test_full_access_is_reported_once(self):
        self.assertEqual(reported(["*"], ["*"], ["*"]), ["Role allows every action on every resource"])

    def test_making_tokens(self):
        self.assertIn(TOKEN, reported(["serviceaccounts/token"], ["create"]))
        self.assertNotIn(TOKEN, reported(["serviceaccounts/token"], ["create"], resourceNames=["ci"]))
        self.assertNotIn(TOKEN, reported(["serviceaccounts"], ["create"]))


if __name__ == "__main__":
    unittest.main()
