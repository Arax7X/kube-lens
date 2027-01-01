import unittest

from kube_lens import audit_document


def reported(name, value):
    pod = {"kind": "Pod", "metadata": {"name": "p"}, "spec": {"containers": [
        {"name": "c", "image": "c:1", "env": [{"name": name, "value": value}]}]}}
    return any(".env." in item["path"] for item in audit_document(pod, "pod.yaml")["findings"])


class StandInTests(unittest.TestCase):
    def test_names_of_where_a_secret_is_kept_and_stand_ins_are_not_reported(self):
        for name, value in (("DB_PASSWORD_SECRET_ARN", "arn:aws:secretsmanager:eu-west-1:1:secret:db"),
                            ("SECRET_BACKEND", "arn:aws:iam::1:role/reader"),
                            ("SECRET_MANAGER_PROJECT", "my-project"),
                            ("SECRET_MANAGER_REGION", "eu-west-1"),
                            ("API_TOKEN", "<your-token>"),
                            ("API_TOKEN", "${API_TOKEN}"),
                            ("DATABASE_URL", "postgres://app:<password>@db/app")):
            self.assertFalse(reported(name, value), name)

    def test_real_values_still_are(self):
        self.assertTrue(reported("API_TOKEN", "abc123"))
        self.assertTrue(reported("DATABASE_URL", "postgres://app:s3cret@db/app"))


if __name__ == "__main__":
    unittest.main()
