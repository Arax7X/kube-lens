import unittest

import kube_lens


def evidence(spec):
    document = {"kind": "Ingress", "metadata": {"name": "i"}, "spec": spec}
    return [f["evidence"] for f in kube_lens.audit_document(document, "x.yaml")["findings"]]


class IngressTest(unittest.TestCase):
    def test_without_tls(self):
        self.assertEqual(evidence({"rules": []}), ["Ingress has no TLS section"])

    def test_with_tls(self):
        self.assertEqual(evidence({"tls": [{"secretName": "s"}]}), [])


if __name__ == "__main__":
    unittest.main()
