import unittest

import kube_lens


def reported(name, value):
    pod = {"kind": "Pod", "spec": {"containers": [
        {"name": "c", "image": "nginx:1.27", "env": [{"name": name, "value": value}]}]}}
    return any(".env." in f["path"] for f in kube_lens.audit_document(pod, "p.yaml")["findings"])


class SecretSettingsTest(unittest.TestCase):
    def test_paths_and_settings_are_not_secrets(self):
        for name, value in [("SERVICE_TOKEN", "/var/run/secrets/tokens/vault-token"), ("TOKEN_TYPE", "Bearer"),
                            ("CSRF_TOKEN_HEADER", "X-CSRF-Token"), ("PASSWORD_AUTH_ENABLED", "enabled")]:
            self.assertFalse(reported(name, value), name)

    def test_real_values_still_are(self):
        self.assertTrue(reported("SERVICE_TOKEN", "abc123def456"))
        self.assertTrue(reported("DB_PASSWORD", "/9xK2pq+zz"))


if __name__ == "__main__":
    unittest.main()
