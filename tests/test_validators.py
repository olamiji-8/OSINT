"""Unit tests for cyber_validator."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cyber_validator.batch import run_batch
from cyber_validator.cli import main
from cyber_validator.domain_check import check_domain
from cyber_validator.email_check import check_email
from cyber_validator.phone_check import check_phone


class TestEmailCheck(unittest.TestCase):
    def test_invalid_syntax(self) -> None:
        res = check_email("not-an-email")
        self.assertFalse(res["syntax_valid"])
        self.assertIsNone(res["domain"])

    def test_disposable_domain_detected(self) -> None:
        with patch("cyber_validator.email_check.dns", None):
            res = check_email("test@mailinator.com")
        self.assertTrue(res["syntax_valid"])
        self.assertEqual(res["domain"], "mailinator.com")
        self.assertTrue(res["is_disposable"])


class TestDomainCheck(unittest.TestCase):
    def test_domain_normalization(self) -> None:
        with (
            patch("cyber_validator.domain_check._query_dns", return_value=[]),
            patch("cyber_validator.domain_check.get_tls_info", return_value={"available": False}),
            patch("cyber_validator.domain_check.get_whois_info", return_value={"available": False}),
            patch("cyber_validator.domain_check.get_security_headers", return_value={"available": False}),
        ):
            res = check_domain("https://Example.COM/path")
        self.assertEqual(res["domain"], "example.com")
        self.assertIn("security_headers", res)


class TestBatchCheck(unittest.TestCase):
    def test_batch_email_skips_comments_and_blanks(self) -> None:
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as tmp:
            tmp.write("# comment\n\nbad-email\n")
            tmp_path = tmp.name
        try:
            with patch("cyber_validator.email_check.dns", None):
                results = run_batch(tmp_path, "email")
            self.assertEqual(len(results), 1)
            self.assertFalse(results[0]["syntax_valid"])
        finally:
            Path(tmp_path).unlink(missing_ok=True)


class TestPhoneCheck(unittest.TestCase):
    def test_phone_check_returns_dict(self) -> None:
        res = check_phone("+14155552671")
        self.assertIn("number", res)
        self.assertIn("available", res)


class TestCLI(unittest.TestCase):
    def test_cli_email_json(self) -> None:
        with patch("cyber_validator.email_check.dns", None):
            exit_code = main(["email", "bad-email", "--json"])
        self.assertEqual(exit_code, 0)


if __name__ == "__main__":
    unittest.main()
