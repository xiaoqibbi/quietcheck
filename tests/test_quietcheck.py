import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import quietcheck


class QuietCheckTests(unittest.TestCase):
    def scan(self, files):
        with tempfile.TemporaryDirectory() as root:
            for name, body in files.items():
                path = os.path.join(root, name)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(body)
            return quietcheck.scan(root)

    def kinds(self, report):
        return {f["kind"] for f in report["findings"]}

    def test_clean_tree_has_no_findings(self):
        report = self.scan({"main.py": "print('hello world')\n"})
        self.assertEqual(report["findings"], [])

    def test_detects_assigned_secret_without_printing_it(self):
        report = self.scan({"config.py": "api_key = 'abcd1234efgh5678'\n"})
        self.assertIn("assigned-secret", self.kinds(report))

    def test_detects_private_key_block(self):
        report = self.scan({"key.txt": "-----BEGIN RSA PRIVATE KEY-----\n"})
        self.assertIn("private-key-block", self.kinds(report))

    def test_placeholders_are_ignored(self):
        report = self.scan({"readme.md": "api_key = 'your-example-key-here'\n"})
        self.assertEqual(report["findings"], [])

    def test_skips_git_directory(self):
        report = self.scan({".git/config": "password = 'supersecret123'\n"})
        self.assertEqual(report["findings"], [])

    def test_binary_and_bad_utf8_do_not_crash(self):
        with tempfile.TemporaryDirectory() as root:
            with open(os.path.join(root, "blob.txt"), "wb") as fh:
                fh.write(b"\xff\xfe\x00\x01" * 100)
            report = quietcheck.scan(root)
        self.assertEqual(report["findings"], [])

    def test_high_entropy_token_flagged(self):
        report = self.scan({"a.txt": "value Xk9$mQ2!vR7#zP4&wL8@nB3% done\n"})
        self.assertIn("high-entropy-string", self.kinds(report))

    def test_exit_codes(self):
        with tempfile.TemporaryDirectory() as root:
            self.assertEqual(quietcheck.main([root]), 0)
            with open(os.path.join(root, "x.py"), "w") as fh:
                fh.write("token = 'abcd1234efgh5678'\n")
            self.assertEqual(quietcheck.main([root]), 1)
        self.assertEqual(quietcheck.main(["/no/such/dir"]), 2)


if __name__ == "__main__":
    unittest.main()
