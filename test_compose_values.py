import unittest

import kube_lens


def evidence(service):
    document = {"services": {"web": {"image": "nginx:1.27", **service}}}
    return [f["evidence"] for f in kube_lens.audit_document(document, "compose.yml")["findings"]]


class ComposeSwitchTest(unittest.TestCase):
    def test_switches_are_not_passwords(self):
        self.assertEqual(evidence({"environment": {"ALLOW_EMPTY_PASSWORD": "yes", "USE_TOKEN": False}}), [])
        self.assertEqual(evidence({"environment": ["MYSQL_ALLOW_EMPTY_PASSWORD=1"]}), [])

    def test_a_variable_port_on_this_machine_only(self):
        self.assertEqual(evidence({"ports": ["127.0.0.1:${DB_PORT:-5432}:5432"]}), [])
        self.assertEqual(evidence({"ports": ["${DB_PORT:-5432}:5432"]}), ["web publishes port 5432 to other machines"])

    def test_an_override_file_without_images(self):
        document = {"services": {"db": {"ports": ["5432:5432"], "privileged": True}}}
        found = [f["evidence"] for f in kube_lens.audit_document(document, "compose.override.yml")["findings"]]
        self.assertEqual(found, ["db is privileged", "db publishes port 5432 to other machines"])


if __name__ == "__main__":
    unittest.main()
