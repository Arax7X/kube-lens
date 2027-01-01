import tempfile
import unittest
from pathlib import Path

import kube_lens


def read(text):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "file.yml"
        path.write_text(text, encoding="utf-8")
        return kube_lens.read_yaml(path)


class TagTests(unittest.TestCase):
    def test_other_tools_tags_do_not_make_a_file_unreadable(self):
        documents = read("a: !Ref Name\nb: !reset []\nc: !Sub {x: 1}\n")
        self.assertEqual(documents, [{"a": "Name", "b": [], "c": {"x": 1}}])

    def test_python_tags_are_still_refused(self):
        with self.assertRaises(ValueError):
            read('a: !!python/object/apply:os.system ["true"]\n')


if __name__ == "__main__":
    unittest.main()
