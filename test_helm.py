import contextlib
import io
import tempfile
import unittest
from pathlib import Path

import kube_lens

TEMPLATE = "{{- if .Values.on }}\napiVersion: v1\nkind: Pod\n{{- end }}\n"


def run(files, argument=""):
    with tempfile.TemporaryDirectory() as folder:
        for name, text in files.items():
            path = Path(folder) / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        errors = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(errors):
            code = kube_lens.main([str(Path(folder) / argument), "--fail-on", "never"])
        return code, errors.getvalue()


class HelmTests(unittest.TestCase):
    def test_chart_templates_are_skipped_in_a_folder(self):
        code, errors = run({"c/Chart.yaml": "name: c\n", "c/templates/sub/pod.yaml": TEMPLATE})
        self.assertEqual(code, 0, errors)
        self.assertIn("Skipped 1 Helm template(s)", errors)

    def test_other_broken_files_and_named_templates_still_fail(self):
        self.assertEqual(run({"templates/pod.yaml": TEMPLATE, "ok.yaml": "a: 1\n"})[0], 2)
        self.assertEqual(run({"c/Chart.yaml": "name: c\n", "c/templates/pod.yaml": TEMPLATE},
                             "c/templates/pod.yaml")[0], 2)


if __name__ == "__main__":
    unittest.main()
