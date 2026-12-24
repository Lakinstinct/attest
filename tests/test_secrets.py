import unittest

from attest.checks.secrets import scan_text
from attest.util import redact, shannon_entropy


class SecretRuleTests(unittest.TestCase):
    def test_aws_key_is_found_and_redacted(self):
        hits = scan_text('aws_access_key_id = "AKIA3Q7XK2M5P9R4T6V8"', "app.py")
        self.assertTrue(hits)
        rule_ids = [h["rule"] for h in hits]
        self.assertIn("aws-access-key", rule_ids)
        self.assertNotIn("AKIA3Q7XK2M5P9R4T6V8", hits[0]["excerpt"])

    def test_github_token_is_found(self):
        hits = scan_text('token = "ghp_' + "a1B2c3D4e5" * 4 + '"', "config.js")
        self.assertIn("github-pat", [h["rule"] for h in hits])

    def test_placeholder_is_ignored(self):
        hits = scan_text('api_key = "your-api-key-goes-here"', "config.js")
        self.assertEqual([h for h in hits if h["rule"] == "generic-assignment"], [])

    def test_private_key_block_is_critical(self):
        hits = scan_text("-----BEGIN RSA PRIVATE KEY-----", "id_rsa")
        self.assertEqual(hits[0]["sev"], "critical")

    def test_clean_file_has_no_hits(self):
        hits = scan_text("def add(a, b):\n    return a + b\n", "math.py")
        self.assertEqual(hits, [])

    def test_redaction_keeps_a_fingerprint_not_the_value(self):
        out = redact("supersecretvalue")
        self.assertIn("sha256:", out)
        self.assertNotIn("supersecretvalue", out)

    def test_entropy_separates_random_from_words(self):
        self.assertGreater(shannon_entropy("a8Fk2LmQ9zXr4TbV"), shannon_entropy("passwordpassword"))


if __name__ == "__main__":
    unittest.main()


class FalsePositiveTests(unittest.TestCase):
    """A local or documented database URL is not a leaked credential."""

    def test_localhost_dev_database_url_is_ignored(self):
        hits = scan_text('PGK_TEST_PG: postgres://pgk:pgk@127.0.0.1:5432/pgkeys', "ci.yml")
        self.assertEqual(hits, [])

    def test_documented_placeholder_host_is_ignored(self):
        hits = scan_text("PGK_DB_URL='postgres://pgk:pgkeys@host:5432/pgkeys'", "docs/SELF-HOSTING.md")
        self.assertEqual(hits, [])

    def test_real_production_database_url_is_reported(self):
        hits = scan_text('DATABASE_URL = "postgres://svc_user:S7r0ngPassw0rd@db.acme-cloud.net:5432/app"', "settings.py")
        self.assertEqual([h["rule"] for h in hits], ["db-url-with-password"])
        self.assertEqual(hits[0]["sev"], "high")

    def test_test_fixture_is_reported_at_info_only(self):
        hits = scan_text('const TOKEN = "runnertoken0123456789abcdef0123";', "test/runner.test.mjs")
        self.assertTrue(hits)
        self.assertTrue(all(h["sev"] == "info" for h in hits))

    def test_location_is_path_and_line(self):
        hits = scan_text('x = 1\nkey = "AKIA3Q7XK2M5P9R4T6V8"\n', "src/app.py")
        self.assertEqual(hits[0]["location"], "src/app.py:2")
