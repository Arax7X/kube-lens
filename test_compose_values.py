import unittest

import kube_lens


def evidence(service):
    document = {"services": {"web": {"image": "nginx:1.27", **service}}}
    return [f["evidence"] for f in kube_lens.audit_document(document, "compose.yml")["findings"]]


class ComposeSwitchTest(unittest.TestCase):
    def test_switches_are_not_passwords(self):
        self.assertEqual(evidence({"environment": {"ALLOW_EMPTY_PASSWORD": "yes", "USE_TOKEN": False}}), [])
        self.assertEqual(evidence({"environment": ["MYSQL_ALLOW_EMPTY_PASSWORD=1"]}), [])


if __name__ == "__main__":
    unittest.main()
