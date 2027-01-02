import unittest
from pathlib import Path


class PackagingTest(unittest.TestCase):
    def test_licence_uses_the_supported_form(self):
        text = (Path(__file__).resolve().parent / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('\nlicense = "MIT"\n', text)
        self.assertIn('requires = ["setuptools>=77"]', text)


if __name__ == "__main__":
    unittest.main()
