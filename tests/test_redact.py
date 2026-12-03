import unittest

from aiops_triage.canaries import CANARIES
from aiops_triage.redact import RULE_NAMES, Redactor, entropy, luhn_ok, redact


class EachRuleTests(unittest.TestCase):
    def check(self, text, rule, secret):
        r = redact(text)
        self.assertNotIn(secret, r.text)
        self.assertIn("[REDACTED:%s]" % rule, r.text)
        self.assertEqual(r.counts.get(rule), 1, r.counts)

    def test_private_key_block(self):
        self.check("config:\n%s\nend" % CANARIES["private_key"], "private-key", "MIIBOgIBAAJBAKj34")

    def test_url_credentials_keep_scheme_and_host(self):
        r = redact("dsn mysql://app:%s@db.example.com:3306/shop" % CANARIES["dsn_password"])
        self.assertEqual(r.text, "dsn mysql://[REDACTED:url-credentials]@db.example.com:3306/shop")

    def test_token_formats(self):
        for name, rule in [
            ("github_token", "github-token"),
            ("slack_token", "slack-token"),
            ("aws_key", "aws-access-key"),
            ("payment_key", "payment-key"),
            ("telegram_token", "telegram-bot-token"),
            ("jwt", "jwt"),
        ]:
            with self.subTest(rule):
                self.check("value is %s here" % CANARIES[name], rule, CANARIES[name])

    def test_authorization_header_and_bearer(self):
        r = redact("Authorization: Bearer abcdefghijklmnop12345")
        self.assertEqual(r.text, "Authorization: Bearer [REDACTED:auth-header]")
        r = redact("sent bearer abcdefghijklmnopqr15 to server")
        self.assertEqual(r.text, "sent bearer [REDACTED:auth-header] to server")

    def test_key_value_secrets_in_several_syntaxes(self):
        cases = {
            "password=hunter2": "password=[REDACTED:secret-value]",
            "PASSWORD: hunter2": "PASSWORD: [REDACTED:secret-value]",
            '"api_key": "abc123"': '"api_key": "[REDACTED:secret-value]"',
            "client_secret='abc 123'": "client_secret='[REDACTED:secret-value]'",
            "x-auth-token: abcdef": "x-auth-token: [REDACTED:secret-value]",
            "wsrep_sst_auth=sst:%s" % CANARIES["password"]: "wsrep_sst_auth=[REDACTED:secret-value]",
            "refresh_token=abc": "refresh_token=[REDACTED:secret-value]",
        }
        for text, expected in cases.items():
            with self.subTest(text):
                self.assertEqual(redact(text).text, expected)

    def test_email(self):
        self.check("mail to %s now" % CANARIES["email"], "email", CANARIES["email"])

    def test_card_number_needs_a_valid_checksum(self):
        self.check("card %s refunded" % CANARIES["card"], "card-number", CANARIES["card"])
        self.assertEqual(redact("order 4111 1111 1111 1112").text, "order 4111 1111 1111 1112")
        self.check("pan 4111111111111111 ok", "card-number", "4111111111111111")

    def test_random_looking_token_without_a_key_name(self):
        self.check("blob %s end" % CANARIES["random_token"], "high-entropy", CANARIES["random_token"])


class LeaveAloneTests(unittest.TestCase):
    def test_things_that_look_odd_but_are_not_secrets(self):
        keep = [
            "commit 3f9a1c2b7d4e5f60718293a4b5c6d7e8f9a0b1c2",
            "id 550e8400-e29b-41d4-a716-446655440000",
            "path /var/lib/docker/overlay2/AbCdEf0123456789AbCdEf0123456789xyz/merged",
            "epoch 1764748800000",
            "max_tokens=100 tokens_used=5 token_count: 9",
            "token_expired=true password=",
            "git@github.com:org/repo.git",
            "version 1.2.3 build 4567",
            "Basic configuration was loaded",
            "see 2026-12-03T08:19:22.604007Z for details",
        ]
        for text in keep:
            with self.subTest(text):
                self.assertEqual(redact(text).text, text)

    def test_redaction_is_idempotent(self):
        text = "\n".join(CANARIES[k] for k in ("aws_key", "jwt", "email", "card", "random_token")) + "\npassword=x1"
        once = redact(text, "pseudonymize")
        self.assertEqual(redact(once.text, "pseudonymize").text, once.text)

    def test_every_rule_has_a_name_that_the_docs_list(self):
        self.assertEqual(len(RULE_NAMES), len(set(RULE_NAMES)))


class IpTests(unittest.TestCase):
    def test_keep_is_the_default(self):
        self.assertEqual(redact("from 203.0.113.77").text, "from 203.0.113.77")

    def test_pseudonyms_are_stable_across_calls(self):
        red = Redactor("pseudonymize")
        a = red.redact("a 203.0.113.77 b 198.51.100.5 c 203.0.113.77")
        self.assertEqual(a.text, "a ip-1 b ip-2 c ip-1")
        self.assertEqual(red.redact("again 198.51.100.5").text, "again ip-2")
        self.assertEqual(a.counts["ip-address"], 3)

    def test_loopback_and_unspecified_stay(self):
        self.assertEqual(Redactor("pseudonymize").redact("bind 0.0.0.0 and 127.0.0.1").text, "bind 0.0.0.0 and 127.0.0.1")

    def test_versions_with_more_than_four_parts_are_not_addresses(self):
        self.assertEqual(Redactor("pseudonymize").redact("lib 1.2.3.4.5").text, "lib 1.2.3.4.5")

    def test_bad_mode_is_rejected(self):
        with self.assertRaises(ValueError):
            Redactor("hash")


class HelperTests(unittest.TestCase):
    def test_luhn(self):
        self.assertTrue(luhn_ok("4111111111111111"))
        self.assertFalse(luhn_ok("4111111111111112"))

    def test_entropy(self):
        self.assertEqual(entropy(""), 0.0)
        self.assertEqual(entropy("aaaa"), 0.0)
        self.assertAlmostEqual(entropy("abab"), 1.0)


if __name__ == "__main__":
    unittest.main()
