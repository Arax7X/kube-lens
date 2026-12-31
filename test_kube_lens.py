import contextlib
import io
import tempfile
import unittest
from pathlib import Path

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
                    "resources": {"limits": {"memory": "128Mi"}},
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

class Regressions(unittest.TestCase):
    def evidence(self, document):
        return " | ".join(f["evidence"] for f in kube_lens.audit_document(document, "x")["findings"])

    def pod(self, image="app:1.0", **spec):
        return {"kind": "Pod", "spec": {"containers": [{"name": "a", "image": image}], **spec}}

    def test_registry_port_is_not_a_tag(self):
        self.assertIn("Unpinned", self.evidence(self.pod("registry:5000/app")))
        self.assertNotIn("Unpinned", self.evidence(self.pod("registry:5000/app:1.2")))

    def test_pod_level_non_root_counts(self):
        document = self.pod(securityContext={"runAsNonRoot": True})
        self.assertNotIn("non-root", self.evidence(document))

    def test_list_is_opened(self):
        document = {"kind": "List", "items": [self.pod(hostNetwork=True)]}
        self.assertIn("hostNetwork", self.evidence(document))

    def test_empty_values_do_not_crash(self):
        kube_lens.audit_document({"kind": "CronJob", "spec": {"jobTemplate": None}}, "x")
        kube_lens.audit_document({"kind": "Pod", "spec": {"containers": [None], "volumes": [None]}}, "x")

    def test_runtime_socket_paths(self):
        for path in ("/run/containerd/containerd.sock", "/etc/"):
            spec = {"volumes": [{"name": "v", "hostPath": {"path": path}}]}
            found = kube_lens.audit_document({"kind": "Pod", "spec": spec}, "x")["findings"]
            self.assertEqual(found[0]["severity"], "high", path)

    def test_cap_prefix(self):
        spec = {"containers": [{"name": "a", "image": "a:1",
                                "securityContext": {"capabilities": {"add": ["CAP_SYS_ADMIN"]}}}]}
        found = kube_lens.audit_document({"kind": "Pod", "spec": spec}, "x")["findings"]
        self.assertIn("high", [f["severity"] for f in found if "capabilities" in f["evidence"]])

    def found_in(self, spec, kind="Pod"):
        document = {"kind": kind, "spec": spec}
        return [f["evidence"] for f in kube_lens.audit_document(document, "x")["findings"]]

    def test_user_zero(self):
        spec = {"securityContext": {"runAsUser": 0}, "containers": [{"name": "a", "image": "a:1"}]}
        self.assertIn("a runs as user 0", self.found_in(spec))

    def test_more_workload_kinds(self):
        pod = {"spec": {"hostPID": True}}
        self.assertIn("hostPID is enabled", self.found_in({"template": pod}, "ReplicationController"))
        found = kube_lens.audit_document({"kind": "PodTemplate", "template": pod}, "x")
        self.assertTrue(found["findings"])

    def test_ephemeral_container(self):
        spec = {"ephemeralContainers": [{"name": "debug", "image": "a:1", "securityContext": {"privileged": True}}]}
        self.assertIn("debug is privileged", self.found_in(spec))

class PlainSecret(unittest.TestCase):
    def test_rule(self):
        pod = {"kind": "Pod", "spec": {"containers": [{"name": "a", "image": "x:1", "env": [{"name": "DB_PASSWORD", "value": "hunter2"}]}]}}
        report = kube_lens.audit_document(pod, "p.yaml")
        self.assertIn("DB_PASSWORD written", " ".join(f["evidence"] for f in report["findings"]))

class HostPort(unittest.TestCase):
    def test_rule(self):
        pod = {"kind": "Pod", "spec": {"containers": [{"name": "a", "image": "x:1", "ports": [{"hostPort": 80}]}]}}
        report = kube_lens.audit_document(pod, "p.yaml")
        self.assertIn("port on the node", " ".join(f["evidence"] for f in report["findings"]))

class Seccomp(unittest.TestCase):
    def test_rule(self):
        pod = {"kind": "Pod", "spec": {"containers": [{"name": "a", "image": "x:1", "securityContext": {"seccompProfile": {"type": "Unconfined"}}}]}}
        report = kube_lens.audit_document(pod, "p.yaml")
        self.assertIn("seccomp", " ".join(f["evidence"] for f in report["findings"]))

class MemoryLimit(unittest.TestCase):
    def test_rule(self):
        pod = {"kind": "Pod", "spec": {"containers": [{"name": "a", "image": "x:1"}]}}
        report = kube_lens.audit_document(pod, "p.yaml")
        self.assertIn("a has no memory limit", [f["evidence"] for f in report["findings"]])

class Settings(unittest.TestCase):
    def test_case(self):
        env = [{"name": "TOKEN_EXPIRY", "value": "3600"}, {"name": "PASSWORD_POLICY", "value": "strict"}]
        pod = {"kind": "Pod", "spec": {"containers": [{"name": "a", "image": "x:1", "env": env}]}}
        report = kube_lens.audit_document(pod, "p.yaml")
        self.assertNotIn("written in the manifest", " ".join(f["evidence"] for f in report["findings"]))

class FailOn(unittest.TestCase):
    def test_option_is_checked(self):
        import contextlib, io
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            kube_lens.main(["--fail-on", "sometimes", "x"])

class Folders(unittest.TestCase):
    def test_empty_folder_is_an_error(self):
        import tempfile
        with tempfile.TemporaryDirectory() as folder, self.assertRaises(ValueError):
            kube_lens.expand([folder])

class Ignore(unittest.TestCase):
    def test_empty_text_hides_nothing(self):
        import contextlib, io
        with contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()):
            kube_lens.main(["--ignore", "", "--fail-on", "never", __file__ + ".missing"])
        self.assertNotIn("Ignored 1", err.getvalue())


class NumericUser(unittest.TestCase):
    def test_a_user_above_zero_is_not_root(self):
        for user, expected in [(1000, False), (0, True), (None, True)]:
            pod = {"kind": "Pod", "spec": {"securityContext": {"runAsUser": user},
                                           "containers": [{"name": "a", "image": "x:1"}]}}
            found = [f["evidence"] for f in kube_lens.audit_document(pod, "p")["findings"]]
            self.assertEqual("a does not require a non-root user" in found, expected, user)

class WorkloadNames(unittest.TestCase):
    def test_findings_say_which_workload(self):
        document = {"kind": "Deployment", "metadata": {"name": "web"},
                    "spec": {"template": {"spec": {"hostPID": True}}}}
        found = kube_lens.audit_document(document, "x")["findings"]
        self.assertEqual(found[0]["path"], "Deployment/web podSpec[0].hostPID")

class EmptyInFolder(unittest.TestCase):
    def test_a_comment_only_file_does_not_stop_a_folder_scan(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "empty.yaml").write_text("# nothing yet\n---\n")
            Path(folder, "pod.yaml").write_text("kind: Pod\n")
            self.assertEqual(kube_lens.expand([folder]), [str(Path(folder, "pod.yaml"))])
class EnvSecrets(unittest.TestCase):
    def evidence(self, name, value):
        pod = {"kind": "Pod", "spec": {"containers": [{"name": "a", "image": "x:1",
                                                       "env": [{"name": name, "value": value}]}]}}
        return [f["evidence"] for f in kube_lens.audit_document(pod, "p")["findings"]
                if ".env." in f["path"]]

    def test_api_and_private_keys_are_secrets(self):
        for name in ("API_KEY", "OPENAI_API_KEY", "AWS_ACCESS_KEY", "SSH_PRIVATE_KEY"):
            self.assertTrue(self.evidence(name, "not-a-real-value"), name)
        self.assertFalse(self.evidence("PRIVATE_KEY", "/etc/tls/tls.key"))
        self.assertFalse(self.evidence("SORT_KEY", "date"))

    def test_a_reference_to_another_variable_is_not_a_secret(self):
        self.assertFalse(self.evidence("REDIS_PASSWORD", "$(REDIS_PW)"))
        self.assertTrue(self.evidence("REDIS_PASSWORD", "abc$(SUFFIX)"))
class UrlPasswords(unittest.TestCase):
    evidence = EnvSecrets.evidence

    def test_a_password_inside_a_url(self):
        for url in ("postgres://app:notreal@db:5432/app", "redis://:notreal@cache:6379"):
            found = self.evidence("DATABASE_URL", url)
            self.assertEqual(found, ["a has a password inside the URL in DATABASE_URL"], url)
            self.assertNotIn("notreal", found[0])
        for url in ("postgres://app:$(DB_PASSWORD)@db/app", "https://api.test:8443/a@b", "redis://cache:6379"):
            self.assertFalse(self.evidence("DATABASE_URL", url), url)
class OtherWorkloads(unittest.TestCase):
    def test_rollouts_and_deployment_configs_are_read(self):
        for kind in ("Rollout", "DeploymentConfig"):
            document = {"kind": kind, "metadata": {"name": "w"},
                        "spec": {"template": {"spec": {"hostPID": True}}}}
            found = kube_lens.audit_document(document, "x")["findings"]
            self.assertEqual([f["path"] for f in found], [f"{kind}/w podSpec[0].hostPID"])
class Access(unittest.TestCase):
    def evidence(self, document):
        return [f["evidence"] for f in kube_lens.audit_document(document, "x")["findings"]]

    def test_cluster_admin_bindings(self):
        binding = {"kind": "ClusterRoleBinding", "metadata": {"name": "b"},
                   "roleRef": {"name": "cluster-admin"},
                   "subjects": [{"kind": "ServiceAccount", "name": "default"}]}
        self.assertEqual(self.evidence(binding), ["cluster-admin is given to ServiceAccount default"])
        self.assertEqual(self.evidence({"kind": "List", "items": [binding]}), self.evidence(binding))
        binding["subjects"] = [{"kind": "Group", "name": "system:masters"}]
        self.assertEqual(self.evidence(binding), [])

    def test_wildcard_roles(self):
        rule = {"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}
        role = {"kind": "ClusterRole", "metadata": {"name": "r"}, "rules": [rule]}
        self.assertEqual(self.evidence(role), ["Role allows every action on every resource"])
        rule["apiGroups"] = ["example.com"]
        self.assertEqual(self.evidence(role), [])
        rule["apiGroups"] = ["*"]
        role["metadata"]["labels"] = {"kubernetes.io/bootstrapping": "rbac-defaults"}
        self.assertEqual(self.evidence(role), [])
class OneBadFile(unittest.TestCase):
    def test_the_rest_of_a_folder_is_still_audited(self):
        import contextlib, io, tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "a.yaml").write_text("name: {{ .Release.Name }}\nspec: {{- toYaml . }}\n")
            Path(folder, "b.yaml").write_text("kind: Pod\nspec:\n  hostPID: true\n")
            output = io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
                status = kube_lens.main([folder, "--fail-on", "never"])
            self.assertEqual(status, 2)
            self.assertIn("hostPID is enabled", output.getvalue())


class WrongTypeTests(unittest.TestCase):
    def test_wrong_types_do_not_crash(self):
        for document in (
            {"kind": "Role", "rules": True},
            {"kind": "List", "items": 5},
            {"kind": {"a": 1}},
            {"kind": "Pod", "spec": {"containers": 3, "volumes": 1}},
            {"kind": "Pod", "spec": {"containers": [{"env": 2, "ports": 3}]}},
        ):
            kube_lens.audit_document(document, "f")


class MarkdownTests(unittest.TestCase):
    def output(self, *flags):
        import contextlib, io, tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "m.yaml"
            target.write_text('kind: Pod\nmetadata:\n  name: a\nspec:\n  hostPID: true\n  containers:\n  - name: c\n    image: nginx\n', encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                kube_lens.main([str(target), *flags])
        return out.getvalue()

    def test_table(self):
        out = self.output("--markdown")
        self.assertTrue(out.startswith("| Severity | Where |"), out)
        self.assertGreater(len(out.splitlines()), 2)


class AnnotationTests(unittest.TestCase):
    def output(self, *flags):
        import contextlib, io, tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "m.yaml"
            target.write_text('kind: Pod\nmetadata:\n  name: a\nspec:\n  hostPID: true\n  containers:\n  - name: c\n    image: nginx\n', encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                kube_lens.main([str(target), *flags])
        return out.getvalue()

    def test_commands(self):
        lines = self.output("--github").splitlines()
        self.assertTrue(lines)
        for line in lines:
            self.assertRegex(line, r"^::(error|warning|notice) file=[^\n]+::")


class SarifTests(unittest.TestCase):
    def output(self, *flags):
        import contextlib, io, tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "m.yaml"
            target.write_text('kind: Pod\nmetadata:\n  name: a\nspec:\n  hostPID: true\n  containers:\n  - name: c\n    image: nginx\n', encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                kube_lens.main([str(target), *flags])
        return out.getvalue()

    def test_shape(self):
        import json
        run = json.loads(self.output("--sarif"))["runs"][0]
        rules = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
        self.assertTrue(run["results"])
        for result in run["results"]:
            self.assertIn(result["ruleId"], rules)
            self.assertGreaterEqual(result["locations"][0]["physicalLocation"]["region"]["startLine"], 1)


class StdinTests(unittest.TestCase):
    def test_dash_reads_the_pipe(self):
        import contextlib, io, json, sys
        from unittest import mock
        with mock.patch.object(sys, "stdin", io.StringIO('kind: Pod\nmetadata:\n  name: a\nspec:\n  hostPID: true\n  containers:\n  - name: c\n    image: nginx\n')):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                kube_lens.main(["-", "--json"])
        self.assertTrue(json.loads(out.getvalue())[0]["findings"])


class BaselineTests(unittest.TestCase):
    def test_known_findings_are_hidden_and_new_ones_are_not(self):
        import contextlib, io, json, tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            target = folder / "m.yaml"
            target.write_text('kind: Pod\nmetadata:\n  name: a\nspec:\n  hostPID: true\n  containers:\n  - name: c\n    image: nginx\n', encoding="utf-8")
            known = str(folder / "baseline.json")

            def run(*flags):
                with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
                    code = kube_lens.main([str(target), *flags])
                return code, out.getvalue()

            self.assertEqual(run("--write-baseline", known)[0], 0)
            code, out = run("--baseline", known, "--json")
            self.assertEqual(code, 0)
            reports = json.loads(out)
            self.assertEqual((reports[0])["findings"], [])
            entries = json.loads(Path(known).read_text())
            Path(known).write_text(json.dumps(entries[1:]))
            code, out = run("--baseline", known, "--json", "--fail-on", "low")
            self.assertEqual(code, 1)
            Path(known).write_text("not json")
            self.assertEqual(run("--baseline", known)[0], 2)


class NothingToAuditTests(unittest.TestCase):
    def run_on(self, text):
        import contextlib, io, tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "m.yaml"
            target.write_text(text, encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                return kube_lens.main([str(target)])

    def test_patch_lists_and_commented_out_files_pass(self):
        self.assertEqual(self.run_on("- op: replace\n  path: /spec/replicas\n  value: 3\n"), 0)
        self.assertEqual(self.run_on("# kind: Pod\n"), 0)

    def test_plain_text_is_still_an_error(self):
        self.assertEqual(self.run_on("not a manifest\n"), 2)


class SwitchTests(unittest.TestCase):
    def test_a_switch_is_not_a_secret(self):
        def names(value):
            report = kube_lens.audit_document({"kind": "Pod", "spec": {"containers": [
                {"name": "a", "env": [{"name": "ALLOW_EMPTY_PASSWORD", "value": value}]}]}}, "m")
            return [f for f in report["findings"] if ".env." in f["path"]]

        self.assertEqual(names("yes"), [])
        self.assertEqual(names("False"), [])
        self.assertTrue(names("hunter2"))


class BaselineOrderTests(unittest.TestCase):
    def test_a_new_first_container_does_not_bring_old_findings_back(self):
        import contextlib, io, json, tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "m.yaml"
            known = Path(directory) / "baseline.json"
            old = "  - name: web\n    image: nginx\n"
            head = "kind: Pod\nmetadata:\n  name: a\nspec:\n  containers:\n"

            def run(*flags):
                with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
                    kube_lens.main([str(target), *flags])
                return out.getvalue()

            target.write_text(head + old, encoding="utf-8")
            run("--write-baseline", str(known))
            target.write_text(head + "  - name: side\n    image: busybox:1\n" + old, encoding="utf-8")
            found = json.loads(run("--baseline", str(known), "--json"))[0]["findings"]
            self.assertEqual([f for f in found if "web" in f["evidence"] or "nginx" in f["evidence"]], [])
            self.assertTrue(found)
            # A baseline written before numbers were left out.
            entries = json.loads(known.read_text())
            for entry in entries:
                entry[1] = entry[1].replace("podSpec", "podSpec[0]").replace("containers", "containers[0]")
            known.write_text(json.dumps(entries), encoding="utf-8")
            target.write_text(head + old, encoding="utf-8")
            self.assertEqual(json.loads(run("--baseline", str(known), "--json"))[0]["findings"], [])


class SecretObjectTests(unittest.TestCase):
    def found(self, document):
        return [(f["severity"], f["evidence"]) for f in kube_lens.audit_document(document, "s.yaml")["findings"]]

    def test_values_in_a_secret_are_reported_without_showing_them(self):
        secret = {"kind": "Secret", "metadata": {"name": "db"},
                  "data": {"password": "aHVudGVyMg=="}, "stringData": {"url": "postgres://x"}}
        expected = [("high", "Secret values are written in the manifest: password, url")]
        self.assertEqual(self.found(secret), expected)
        self.assertEqual(self.found({"kind": "List", "items": [secret]}), expected)

    def test_a_secret_without_real_values_is_not_reported(self):
        for extra in ({}, {"data": {"a": ""}}, {"stringData": {"a": "${DB_PASSWORD}", "b": "<set-me>"}},
                      {"stringData": {"a": "ENC[AES256_GCM,data:abc,type:str]"}},
                      {"type": "kubernetes.io/service-account-token", "data": {"token": "eA=="}}):
            self.assertEqual(self.found({"kind": "Secret", "metadata": {"name": "x"}, **extra}), [], extra)


class LineNumberTests(unittest.TestCase):
    MANIFEST = """apiVersion: v1
kind: Pod
metadata:
  name: web
spec:
  hostNetwork: true
  containers:
    - name: app
      image: nginx:latest
      env:
        - name: DB_PASSWORD
          value: hunter2
      securityContext:
        privileged: true
---
kind: Secret
metadata: {name: db}
stringData: {a: b}
"""

    def test_findings_point_at_the_line_they_are_about(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "pod.yaml"
            path.write_text(self.MANIFEST, encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                kube_lens.main([str(path), "--github"])
            lines = {}
            for row in out.getvalue().splitlines():
                lines[row.split("::")[2].split(": ", 1)[1]] = int(row.split(",line=")[1].split("::")[0])
            self.assertEqual(lines["hostNetwork is enabled"], 6)
            self.assertEqual(lines["Unpinned image: nginx:latest"], 8)
            self.assertEqual(lines["app has DB_PASSWORD written in the manifest"], 11)
            self.assertEqual(lines["app is privileged"], 14)
            self.assertEqual(lines["Secret values are written in the manifest: a"], 16)


class InitContainerPathTests(unittest.TestCase):
    def test_each_kind_of_container_is_named_as_in_the_manifest(self):
        pod = {"kind": "Pod", "metadata": {"name": "p"}, "spec": {
            "initContainers": [{"name": "i", "image": "a"}], "containers": [{"name": "c", "image": "b"}]}}
        found = kube_lens.audit_document(pod, "pod.yaml")
        found = found["findings"] if isinstance(found, dict) else found
        paths = [f["path"].split("podSpec[0].")[1] for f in found if f["path"].endswith(".image")]
        self.assertEqual(paths, ["initContainers[0].image", "containers[0].image"])


class HostProcess(unittest.TestCase):
    def found(self, spec):
        document = {'kind': 'Pod', 'metadata': {'name': 'p'}, 'spec': spec}
        return ' '.join(f['evidence'] for f in kube_lens.audit_document(document, 'p.yaml')['findings'])

    def test_it(self):
        self.assertIn('host process', self.found({'containers': [{'name': 'c', 'securityContext': {'windowsOptions': {'hostProcess': True}}}]}))
        self.assertNotIn('host process', self.found({'containers': [{'name': 'c'}]}))


class UnmaskedProc(unittest.TestCase):
    def found(self, spec):
        document = {'kind': 'Pod', 'metadata': {'name': 'p'}, 'spec': spec}
        return ' '.join(f['evidence'] for f in kube_lens.audit_document(document, 'p.yaml')['findings'])

    def test_it(self):
        self.assertIn('unmasked /proc', self.found({'containers': [{'name': 'c', 'securityContext': {'procMount': 'Unmasked'}}]}))
        self.assertNotIn('unmasked /proc', self.found({'containers': [{'name': 'c', 'securityContext': {'procMount': 'Default'}}]}))


class AppArmorOff(unittest.TestCase):
    def found(self, spec):
        document = {'kind': 'Pod', 'metadata': {'name': 'p'}, 'spec': spec}
        return ' '.join(f['evidence'] for f in kube_lens.audit_document(document, 'p.yaml')['findings'])

    def test_it(self):
        self.assertIn('without AppArmor', self.found({'securityContext': {'appArmorProfile': {'type': 'Unconfined'}}, 'containers': [{'name': 'c'}]}))
        self.assertNotIn('without AppArmor', self.found({'containers': [{'name': 'c', 'securityContext': {'appArmorProfile': {'type': 'RuntimeDefault'}}}]}))


class UnsafeSysctl(unittest.TestCase):
    def found(self, spec):
        document = {'kind': 'Pod', 'metadata': {'name': 'p'}, 'spec': spec}
        return ' '.join(f['evidence'] for f in kube_lens.audit_document(document, 'p.yaml')['findings'])

    def test_it(self):
        self.assertIn('Unsafe sysctl', self.found({'securityContext': {'sysctls': [{'name': 'kernel.msgmax', 'value': '1'}]}, 'containers': [{'name': 'c'}]}))
        self.assertNotIn('Unsafe sysctl', self.found({'securityContext': {'sysctls': [{'name': 'net.ipv4.tcp_syncookies', 'value': '1'}]}, 'containers': [{'name': 'c'}]}))


def found(spec):
    document = {'kind': 'Pod', 'metadata': {'name': 'p'}, 'spec': spec}
    return ' '.join(f['severity'] + ' ' + f['evidence'] for f in kube_lens.audit_document(document, 'p.yaml')['findings'])


class TokenSettings(unittest.TestCase):
    def test_how_long_a_token_lasts_is_not_a_secret(self):
        for label in ("ACCESS_TOKEN_EXPIRE_MINUTES", "TOKEN_LIFETIME", "PASSWORD_RESET_HOURS", "TOKEN_AUDIENCE", "TOKEN_ALGORITHM"):
            text = found({'containers': [{'name': 'c', 'env': [{'name': label, 'value': '30'}]}]})
            self.assertNotIn(label, text)
        self.assertIn('API_TOKEN', found({'containers': [{'name': 'c', 'env': [{'name': 'API_TOKEN', 'value': '30abc'}]}]}))


class BindingLowPorts(unittest.TestCase):
    def test_net_bind_service_alone_is_allowed(self):
        def add(*names):
            return found({'containers': [{'name': 'c', 'securityContext': {'capabilities': {'drop': ['ALL'], 'add': list(names)}}}]})
        self.assertNotIn('adds capabilities', add('NET_BIND_SERVICE'))
        self.assertIn('NET_BIND_SERVICE, CHOWN', add('NET_BIND_SERVICE', 'CHOWN'))


class NodeWideCapabilities(unittest.TestCase):
    def test_they_are_high(self):
        for name in ('SYS_MODULE', 'SYS_RAWIO', 'BPF', 'CAP_DAC_READ_SEARCH'):
            text = found({'containers': [{'name': 'c', 'securityContext': {'capabilities': {'add': [name]}}}]})
            self.assertIn('high c adds capabilities', text)


class WindowsPod(unittest.TestCase):
    def test_linux_only_settings_are_not_asked_for(self):
        text = found({'os': {'name': 'windows'}, 'containers': [{'name': 'c'}]})
        self.assertNotIn('privilege escalation', text)
        self.assertNotIn('read-only root', text)
        self.assertIn('non-root', text)


if __name__ == "__main__":
    unittest.main()
