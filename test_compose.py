import unittest

import kube_lens


def evidence(service):
    document = {"services": {"web": {"image": "nginx:1.27", **service}}}
    return [f["evidence"] for f in kube_lens.audit_document(document, "compose.yml")["findings"]]


class ComposeTest(unittest.TestCase):
    def test_safe_service(self):
        self.assertEqual(evidence({}), [])

    def test_privileged_and_host(self):
        self.assertEqual(evidence({"privileged": True, "network_mode": "host"}),
                         ["web is privileged", "web shares the host's network namespace"])

    def test_capabilities_profile_and_image(self):
        found = evidence({"image": "nginx", "cap_add": ["SYS_ADMIN"], "security_opt": ["seccomp:unconfined"]})
        self.assertEqual(len(found), 3)


if __name__ == "__main__":
    unittest.main()
