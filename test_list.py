import unittest

import kube_lens


class ListTest(unittest.TestCase):
    def test_objects_inside_a_list_are_checked(self):
        items = [
            {"kind": "Ingress", "metadata": {"name": "web"}, "spec": {}},
            {"kind": "ConfigMap", "metadata": {"name": "c"}, "data": {"DB_PASSWORD": "hunter2"}},
            {"kind": "Service", "metadata": {"name": "s"}, "spec": {"externalIPs": ["203.0.113.7"]}},
            {"kind": "NetworkPolicy", "metadata": {"name": "n"}, "spec": {"ingress": [{}]}},
        ]
        report = kube_lens.audit_document({"kind": "List", "items": items}, "x.yaml")
        self.assertEqual(sorted(f["path"] for f in report["findings"]),
                         ["ConfigMap/c data", "Ingress/web spec.tls",
                          "NetworkPolicy/n spec.ingress", "Service/s spec.externalIPs"])


if __name__ == "__main__":
    unittest.main()
