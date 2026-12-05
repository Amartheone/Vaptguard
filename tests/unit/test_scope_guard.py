"""Unit tests for ScopePolicy, ScopeGuard, and AuthorizedHttpClient."""

from pathlib import Path
import unittest
from unittest.mock import MagicMock

import requests

from src.core.enums import ScopeDecision, ScopeViolationReason
from src.core.exceptions import OutOfScopeError
from src.scope.policy import load_scope_policy
from src.scope.scope_guard import AuthorizedHttpClient, ScopeGuard

PROJECT_ROOT = Path(__file__).resolve().parents[2]
EXAMPLE_POLICY_PATH = PROJECT_ROOT / "config" / "scope.example.yaml"


def _make_response(status_code: int, location: str | None = None) -> MagicMock:
    """Create a minimal mock requests.Response for redirect tests."""
    resp = MagicMock(spec=requests.Response)
    resp.status_code = status_code
    resp.headers = {"Location": location} if location is not None else {}
    return resp


class TestScopePolicyAndGuard(unittest.TestCase):
    """Tests for loading scope.example.yaml and validating URLs."""

    def setUp(self) -> None:
        self.policy = load_scope_policy(EXAMPLE_POLICY_PATH)
        self.guard = ScopeGuard(self.policy)

    def test_example_policy_values(self) -> None:
        self.assertEqual(self.policy.default_action, ScopeDecision.DENY)
        self.assertEqual(self.policy.allowed_schemes, frozenset({"http", "https"}))
        self.assertEqual(self.policy.allowed_hosts, frozenset({"localhost", "127.0.0.1"}))
        self.assertEqual(self.policy.allowed_ports, frozenset({3000, 8000, 8080}))
        self.assertEqual(self.policy.max_redirects, 3)
        self.assertEqual(self.policy.timeout_seconds, 5.0)

    def test_allows_localhost_and_loopback_on_allowed_ports(self) -> None:
        allowed_urls = [
            "http://localhost:3000/login",
            "https://localhost:8000/api/v1/health",
            "http://127.0.0.1:8080/",
            "https://127.0.0.1:3000/dashboard?tab=1",
        ]
        for url in allowed_urls:
            with self.subTest(url=url):
                self.assertEqual(self.guard.validate_url(url), url)

    def test_blocks_external_domains(self) -> None:
        blocked_urls = [
            "https://example.com:8000/",
            "http://evil.localhost:3000/",
            "http://169.254.169.254:8000/latest/meta-data/",
        ]
        for url in blocked_urls:
            with self.subTest(url=url):
                with self.assertRaises(OutOfScopeError) as ctx:
                    self.guard.validate_url(url)
                self.assertEqual(ctx.exception.reason, ScopeViolationReason.HOST_NOT_ALLOWED)

    def test_blocks_unlisted_and_default_ports(self) -> None:
        blocked_urls = [
            "http://localhost/admin",  # implicit port 80
            "https://127.0.0.1/admin",  # implicit port 443
            "http://localhost:9000/metrics",
            "http://127.0.0.1:22/",
        ]
        for url in blocked_urls:
            with self.subTest(url=url):
                with self.assertRaises(OutOfScopeError) as ctx:
                    self.guard.validate_url(url)
                self.assertEqual(ctx.exception.reason, ScopeViolationReason.PORT_NOT_ALLOWED)

    def test_blocks_unsupported_schemes(self) -> None:
        blocked_urls = [
            "file:///etc/passwd",
            "file://localhost/etc/passwd",
            "ftp://127.0.0.1:8000/pub",
            "javascript:alert(1)",
        ]
        for url in blocked_urls:
            with self.subTest(url=url):
                with self.assertRaises(OutOfScopeError) as ctx:
                    self.guard.validate_url(url)
                self.assertEqual(ctx.exception.reason, ScopeViolationReason.UNSUPPORTED_SCHEME)

    def test_blocks_embedded_credentials(self) -> None:
        blocked_urls = [
            "http://user:pass@localhost:8000/",
            "https://admin@127.0.0.1:3000/secret",
            "http://@localhost:8080/",
        ]
        for url in blocked_urls:
            with self.subTest(url=url):
                with self.assertRaises(OutOfScopeError) as ctx:
                    self.guard.validate_url(url)
                self.assertEqual(ctx.exception.reason, ScopeViolationReason.EMBEDDED_CREDENTIALS)


class TestAuthorizedHttpClient(unittest.TestCase):
    """Tests for AuthorizedHttpClient redirect disabling and hop revalidation."""

    def setUp(self) -> None:
        self.policy = load_scope_policy(EXAMPLE_POLICY_PATH)
        self.guard = ScopeGuard(self.policy)
        self.session = MagicMock(spec=requests.Session)
        self.client = AuthorizedHttpClient(self.guard, session=self.session)

    def test_disables_automatic_redirects_and_applies_policy_timeout(self) -> None:
        ok_response = _make_response(200)
        self.session.request.return_value = ok_response

        # Even if caller passes allow_redirects=True, the client must force False.
        result = self.client.get("http://localhost:8000/status", allow_redirects=True)

        self.assertIs(result, ok_response)
        self.session.request.assert_called_once_with(
            "GET",
            "http://localhost:8000/status",
            allow_redirects=False,
            timeout=5.0,
        )

    def test_blocks_out_of_scope_initial_url_without_sending_request(self) -> None:
        with self.assertRaises(OutOfScopeError):
            self.client.get("https://example.com:8000/")

        self.session.request.assert_not_called()

    def test_follows_in_scope_redirect(self) -> None:
        redirect_resp = _make_response(302, location="/dashboard")
        final_resp = _make_response(200)
        self.session.request.side_effect = [redirect_resp, final_resp]

        result = self.client.get("http://localhost:8000/login")

        self.assertIs(result, final_resp)
        redirect_resp.close.assert_called_once()
        self.assertEqual(self.session.request.call_count, 2)
        second_call_args = self.session.request.call_args_list[1]
        self.assertEqual(second_call_args.args, ("GET", "http://localhost:8000/dashboard"))

    def test_blocks_redirect_to_external_domain(self) -> None:
        redirect_resp = _make_response(302, location="https://evil.example/steal")
        self.session.request.return_value = redirect_resp

        with self.assertRaises(OutOfScopeError) as ctx:
            self.client.get("http://localhost:8000/redirect")

        self.assertEqual(ctx.exception.reason, ScopeViolationReason.HOST_NOT_ALLOWED)
        redirect_resp.close.assert_called_once()
        # Must stop after the first response and never request evil.example.
        self.assertEqual(self.session.request.call_count, 1)

    def test_blocks_redirect_to_file_scheme(self) -> None:
        redirect_resp = _make_response(301, location="file:///etc/passwd")
        self.session.request.return_value = redirect_resp

        with self.assertRaises(OutOfScopeError) as ctx:
            self.client.get("http://127.0.0.1:3000/export")

        self.assertEqual(ctx.exception.reason, ScopeViolationReason.UNSUPPORTED_SCHEME)
        redirect_resp.close.assert_called_once()
        self.assertEqual(self.session.request.call_count, 1)

    def test_blocks_redirect_to_unlisted_port(self) -> None:
        redirect_resp = _make_response(307, location="http://localhost:9999/internal")
        self.session.request.return_value = redirect_resp

        with self.assertRaises(OutOfScopeError) as ctx:
            self.client.post("http://localhost:8000/submit", json={"a": 1})

        self.assertEqual(ctx.exception.reason, ScopeViolationReason.PORT_NOT_ALLOWED)
        redirect_resp.close.assert_called_once()
        self.assertEqual(self.session.request.call_count, 1)

    def test_blocks_when_max_redirects_exceeded(self) -> None:
        # max_redirects=3 allows 3 hops (4 total requests); a 4th redirect must fail.
        hop1 = _make_response(302, location="/hop2")
        hop2 = _make_response(302, location="/hop3")
        hop3 = _make_response(302, location="/hop4")
        hop4 = _make_response(302, location="/hop5")
        self.session.request.side_effect = [hop1, hop2, hop3, hop4]

        with self.assertRaises(OutOfScopeError) as ctx:
            self.client.get("http://localhost:8000/hop1")

        self.assertEqual(ctx.exception.reason, ScopeViolationReason.REDIRECT_LIMIT_EXCEEDED)
        self.assertEqual(self.session.request.call_count, 4)


if __name__ == "__main__":
    unittest.main()
