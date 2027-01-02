import unittest

import kube_lens


def evidence(value):
    document = {"services": {"web": {"image": "nginx:1.27", "privileged": value}}}
    return [f["evidence"] for f in kube_lens.audit_document(document, "compose.yml")["findings"]]


class ComposeQuotedTest(unittest.TestCase):
    def test_quoted_true_is_privileged(self):
        self.assertEqual(evidence("true"), ["web is privileged"])
        self.assertEqual(evidence("false"), [])
        self.assertEqual(evidence("${PRIVILEGED:-false}"), [])


if __name__ == "__main__":
    unittest.main()
