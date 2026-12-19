import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(
    0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
)

from lazarus_readiness.cli import main  # noqa: E402
from lazarus_readiness.fixtures import clean_config  # noqa: E402


class CliTests(unittest.TestCase):
    def run_cli(self, argv):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_demo_json_is_one_parseable_document(self):
        code, stdout, stderr = self.run_cli(["--demo", "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        reports = json.loads(stdout)
        self.assertEqual([r["decision"] for r in reports], ["go", "no_go"])

    def test_single_config_json_is_parseable(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "config.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(clean_config(), handle)
            code, stdout, stderr = self.run_cli([path, "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        self.assertEqual(json.loads(stdout)["decision"], "go")

    def test_unreadable_config_is_a_clean_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, "bad.json")
            with open(bad, "w", encoding="utf-8") as handle:
                handle.write("{not json")
            for argv in (
                [os.path.join(tmp, "missing.json")],
                [bad],
                [tmp],
                [bad, "--json"],
            ):
                code, stdout, stderr = self.run_cli(argv)
                self.assertEqual(code, 2, argv)
                self.assertEqual(stdout, "", argv)
                self.assertIn("error:", stderr, argv)
                self.assertNotIn("Traceback", stderr, argv)


if __name__ == "__main__":
    unittest.main()
