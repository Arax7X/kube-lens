import unittest

import kube_lens


class KubeLensTests(unittest.TestCase):
    def test_privileged_pod_finding(self):
        document = {
            "kind": "Pod",
            "spec": {
                "hostNetwork": True,
                "containers": [{
                    "name": "app",
                    "image": "nginx:latest",
                    "securityContext": {
                        "privileged": True,
                        "runAsNonRoot": False,
                        "allowPrivilegeEscalation": True,
                    },
                }],
            },
        }
        report = kube_lens.audit_document(document, "test.yaml")
        evidence = " ".join(item["evidence"] for item in report["findings"])
        self.assertIn("hostNetwork", evidence)
        self.assertIn("privileged", evidence)
        self.assertIn("latest", evidence)

    def test_secure_pod_is_clean(self):
        document = {
            "kind": "Pod",
            "spec": {
                "containers": [{
                    "name": "app",
                    "image": "app@sha256:abc",
                    "securityContext": {
                        "privileged": False,
                        "runAsNonRoot": True,
                        "allowPrivilegeEscalation": False,
                        "readOnlyRootFilesystem": True,
                    },
                }],
            },
        }
        report = kube_lens.audit_document(document, "test.yaml")
        self.assertEqual(report["findings"], [])


if __name__ == "__main__":
    unittest.main()
