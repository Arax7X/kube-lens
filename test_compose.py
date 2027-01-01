import unittest

import kube_lens


def evidence(service):
    document = {"services": {"web": {"image": "nginx:1.27", **service}}}
    return [f["evidence"] for f in kube_lens.audit_document(document, "compose.yml")["findings"]]


class ComposeTest(unittest.TestCase):
    def test_safe_service(self):
        self.assertEqual(evidence({}), [])

    def test_root_user(self):
        self.assertEqual(evidence({"user": "0:0"}), ["web is set to run as root"])
        self.assertEqual(evidence({"user": "1000"}), [])

    def test_raw_devices(self):
        self.assertEqual(evidence({"devices": ["/dev/sda:/dev/sda"]}), ["web is given /dev/sda directly"])
        self.assertEqual(evidence({"devices": ["/dev/ttyUSB0:/dev/ttyUSB0"]}), [])

    def test_privileged_and_host(self):
        self.assertEqual(evidence({"privileged": True, "network_mode": "host"}),
                         ["web is privileged", "web shares the host's network namespace"])

    def test_capabilities_profile_and_image(self):
        found = evidence({"image": "nginx", "cap_add": ["SYS_ADMIN"], "security_opt": ["seccomp:unconfined"]})
        self.assertEqual(len(found), 3)

    def test_mounts(self):
        self.assertEqual(len(evidence({"volumes": ["/var/run/docker.sock:/var/run/docker.sock", "/:/host:ro"]})), 2)
        self.assertEqual(evidence({"volumes": ["data:/var/lib/data", "./src:/app"]}), [])

    def test_database_ports(self):
        self.assertEqual(evidence({"ports": ["5432:5432"]}), ["web publishes port 5432 to other machines"])
        self.assertEqual(evidence({"ports": ["127.0.0.1:5432:5432", "5432", "80:80"]}), [])

    def test_written_password(self):
        self.assertEqual(evidence({"environment": ["DB_PASSWORD=hunter2"]}), ["web has DB_PASSWORD written in the file"])
        self.assertEqual(evidence({"environment": {"DB_PASSWORD": "${DB_PASSWORD}", "TOKEN_URL": "x"}}), [])


if __name__ == "__main__":
    unittest.main()
