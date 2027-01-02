import unittest

import kube_lens


def evidence(role, group, kind="ClusterRoleBinding"):
    document = {"kind": kind, "metadata": {"name": "b"}, "roleRef": {"name": role},
                "subjects": [{"kind": "Group", "name": group}]}
    return [f["evidence"] for f in kube_lens.audit_document(document, "b.yaml")["findings"]]


class EveryoneTest(unittest.TestCase):
    def test_role_for_every_account(self):
        self.assertEqual(evidence("edit", "system:authenticated"),
                         ["ClusterRole edit is given to system:authenticated"])

    def test_built_in_roles_and_one_namespace_are_left_alone(self):
        self.assertEqual(evidence("system:image-puller", "system:serviceaccounts"), [])
        self.assertEqual(evidence("edit", "system:serviceaccounts:web"), [])
        self.assertEqual(evidence("edit", "system:authenticated", "RoleBinding"), [])


if __name__ == "__main__":
    unittest.main()
