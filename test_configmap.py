import unittest

import kube_lens


def evidence(data):
    document = {"kind": "ConfigMap", "metadata": {"name": "c"}, "data": data}
    return [f["evidence"] for f in kube_lens.audit_document(document, "x.yaml")["findings"]]


class ConfigMapTest(unittest.TestCase):
    def test_password_reported(self):
        self.assertEqual(evidence({"DB_PASSWORD": "hunter2"}), ["ConfigMap holds secret values: DB_PASSWORD"])

    def test_references_left_alone(self):
        self.assertEqual(evidence({"password": "${PW}", "password_file": "x", "secret_name": "db"}), [])


if __name__ == "__main__":
    unittest.main()
