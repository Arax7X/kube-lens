import unittest

import kube_lens


class ComposeSlashTest(unittest.TestCase):
    def test_final_slash_is_the_same_folder(self):
        document = {"services": {"web": {"image": "nginx:1.27", "volumes": ["/etc/:/host", "./etc/:/app"]}}}
        found = [f["evidence"] for f in kube_lens.audit_document(document, "compose.yml")["findings"]]
        self.assertEqual(found, ["web mounts the host folder /etc/"])


if __name__ == "__main__":
    unittest.main()
