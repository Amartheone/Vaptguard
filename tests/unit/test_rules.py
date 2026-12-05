"""Unit tests for HttpCollector, security header rules, cookie rules, and Finding fingerprints."""

from pathlib import Path
import unittest
from unittest.mock import MagicMock

import requests

from src.collectors.http_collector import HttpCollector, HttpObservation
from src.core.enums import Confidence, Severity
from src.core.exceptions import OutOfScopeError
from src.models.finding import compute_finding_fingerprint
from src.rules.cookie_security import evaluate_cookie_security
from src.rules.security_headers import evaluate_security_headers
from src.scope.policy import load_scope_policy
from src.scope.scope_guard import AuthorizedHttpClient, ScopeGuard

PROJECT_ROOT = Path(__file__).resolve().parents[2]
EXAMPLE_POLICY_PATH = PROJECT_ROOT / "config" / "scope.example.yaml"


def _make_observation(
    *,
    scheme: str = "https",
    host: str = "localhost",
    port: int = 8000,
    path: str = "/login",
    status_code: int = 200,
    headers: dict[str, str] | None = None,
    set_cookie_headers: list[str] | None = None,
) -> HttpObservation:
    """Create a deterministic HttpObservation fixture."""
    url = f"{scheme}://{host}:{port}{path}"
    return HttpObservation(
        target_url=url,
        final_url=url,
        scheme=scheme,
        host=host,
        port=port,
        path=path,
        status_code=status_code,
        headers=headers or {},
        set_cookie_headers=set_cookie_headers or [],
        body_preview="<html>ok</html>",
        body_truncated=False,
    )


class TestHttpCollector(unittest.TestCase):
    """Tests for HttpCollector using AuthorizedHttpClient."""

    def setUp(self) -> None:
        policy = load_scope_policy(EXAMPLE_POLICY_PATH)
        guard = ScopeGuard(policy)
        self.session = MagicMock(spec=requests.Session)
        self.client = AuthorizedHttpClient(guard, session=self.session)
        self.collector = HttpCollector(self.client, max_preview_chars=10)

    def test_collects_bounded_preview_and_multiple_set_cookies(self) -> None:
        resp = MagicMock(spec=requests.Response)
        resp.status_code = 200
        resp.url = "http://localhost:8000/app"
        resp.headers = {"Content-Type": "text/html"}
        resp.text = "0123456789ABCDEF"

        raw = MagicMock()
        raw.headers = MagicMock()
        raw.headers.getlist.return_value = [
            "sid=secret1; Path=/",
            "csrf=secret2; Path=/; HttpOnly",
        ]
        resp.raw = raw
        self.session.request.return_value = resp

        obs = self.collector.collect("http://localhost:8000/app")

        self.assertEqual(obs.status_code, 200)
        self.assertEqual(obs.scheme, "http")
        self.assertEqual(obs.host, "localhost")
        self.assertEqual(obs.port, 8000)
        self.assertEqual(obs.path, "/app")
        self.assertEqual(obs.body_preview, "0123456789")
        self.assertTrue(obs.body_truncated)
        self.assertEqual(len(obs.set_cookie_headers), 2)
        resp.close.assert_called_once()

    def test_collector_respects_scope_guard(self) -> None:
        with self.assertRaises(OutOfScopeError):
            self.collector.collect("https://example.com:8000/")
        self.session.request.assert_not_called()


class TestSecurityHeaderRules(unittest.TestCase):
    """Tests for security_headers deterministic rule evaluation."""

    def test_vulnerable_headers_emit_all_findings(self) -> None:
        obs = _make_observation(headers={"Server": "nginx"})
        findings = evaluate_security_headers(obs)

        rule_ids = {f.rule_id for f in findings}
        self.assertEqual(
            rule_ids,
            {
                "HDR-CSP-MISSING",
                "HDR-XCTO-MISSING",
                "HDR-FRAME-PROTECTION-MISSING",
            },
        )
        for finding in findings:
            self.assertTrue(finding.cwe_ids)
            self.assertTrue(finding.remediation)
            self.assertIsInstance(finding.severity, Severity)
            self.assertIsInstance(finding.confidence, Confidence)

    def test_secure_headers_with_xfo_emit_no_findings(self) -> None:
        obs = _make_observation(
            headers={
                "Content-Security-Policy": "default-src 'self'",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
            }
        )
        self.assertEqual(evaluate_security_headers(obs), [])

    def test_secure_headers_with_csp_frame_ancestors_emit_no_findings(self) -> None:
        obs = _make_observation(
            headers={
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff",
            }
        )
        self.assertEqual(evaluate_security_headers(obs), [])


class TestCookieSecurityRules(unittest.TestCase):
    """Tests for cookie_security deterministic rule evaluation."""

    def test_vulnerable_https_cookie_emits_all_three_findings(self) -> None:
        obs = _make_observation(
            scheme="https",
            set_cookie_headers=["session_id=abc123; Path=/"],
        )
        findings = evaluate_cookie_security(obs)
        rule_ids = {f.rule_id for f in findings}
        self.assertEqual(
            rule_ids,
            {
                "COOKIE-HTTPONLY-MISSING",
                "COOKIE-SECURE-MISSING",
                "COOKIE-SAMESITE-MISSING",
            },
        )
        for finding in findings:
            self.assertTrue(finding.cwe_ids)
            self.assertTrue(finding.remediation)
            # Ensure raw cookie secret value is not leaked in evidence.
            self.assertNotIn("abc123", str(finding.evidence))

    def test_secure_https_cookie_emits_no_findings(self) -> None:
        obs = _make_observation(
            scheme="https",
            set_cookie_headers=["session_id=abc123; Path=/; HttpOnly; Secure; SameSite=Strict"],
        )
        self.assertEqual(evaluate_cookie_security(obs), [])

    def test_http_cookie_does_not_require_secure_flag(self) -> None:
        obs = _make_observation(
            scheme="http",
            set_cookie_headers=["session_id=abc123; Path=/; HttpOnly; SameSite=Lax"],
        )
        self.assertEqual(evaluate_cookie_security(obs), [])


class TestFindingFingerprints(unittest.TestCase):
    """Tests for deterministic SHA-256 Finding fingerprint generation."""

    def test_fingerprint_is_deterministic_across_evaluations(self) -> None:
        obs1 = _make_observation(headers={})
        obs2 = _make_observation(headers={})

        findings1 = evaluate_security_headers(obs1)
        findings2 = evaluate_security_headers(obs2)

        fp1 = {f.rule_id: f.fingerprint for f in findings1}
        fp2 = {f.rule_id: f.fingerprint for f in findings2}
        self.assertEqual(fp1, fp2)

        expected_csp_fp = compute_finding_fingerprint(
            "HDR-CSP-MISSING", "https", "localhost", 8000, "/login"
        )
        self.assertEqual(len(expected_csp_fp), 64)
        self.assertEqual(fp1["HDR-CSP-MISSING"], expected_csp_fp)

    def test_fingerprint_changes_when_target_tuple_changes(self) -> None:
        obs_login = _make_observation(path="/login", headers={})
        obs_admin = _make_observation(path="/admin", headers={})

        fp_login = {f.rule_id: f.fingerprint for f in evaluate_security_headers(obs_login)}
        fp_admin = {f.rule_id: f.fingerprint for f in evaluate_security_headers(obs_admin)}

        self.assertNotEqual(fp_login["HDR-CSP-MISSING"], fp_admin["HDR-CSP-MISSING"])


if __name__ == "__main__":
    unittest.main()
