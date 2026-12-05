"""Unit tests for the advisory-only ai_advisor module and CLI integration."""

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

from pydantic import ValidationError
import pytest

from src.ai_advisor import (
    AdvisorProvider,
    AdvisoryReport,
    OfflineTemplateAdvisor,
    generate_advisory,
)
from src.app import main, run_assessment
from src.collectors.http_collector import HttpObservation
from src.core.enums import Confidence, Severity
from src.evidence.sanitizer import REDACTED
from src.evidence.vault import verify_manifest
from src.models.finding import Finding


def _sample_finding(*, rule_id: str = "HDR-CSP-MISSING", severity: Severity = Severity.MEDIUM) -> Finding:
    return Finding(
        rule_id=rule_id,
        title="Missing Content-Security-Policy Header",
        description="CSP header is missing.",
        severity=severity,
        confidence=Confidence.HIGH,
        target_url="http://127.0.0.1:3000/",
        scheme="http",
        host="127.0.0.1",
        port=3000,
        path="/",
        cwe_ids=["CWE-693"],
        remediation="Add a strict Content-Security-Policy header.",
        evidence={"header": "Content-Security-Policy", "Authorization": REDACTED},
    )


def test_advisory_only_is_always_true() -> None:
    finding = _sample_finding()
    report = generate_advisory(
        assessment_id="adv-001",
        target_url="http://127.0.0.1:3000/",
        findings=[finding],
    )

    assert report.advisory_only is True
    assert isinstance(OfflineTemplateAdvisor(), AdvisorProvider)

    with pytest.raises(ValidationError):
        AdvisoryReport(
            advisory_only=False,
            provider_name="test",
            assessment_id="adv-001",
            target_url="http://127.0.0.1:3000/",
            executive_summary="test",
        )


def test_advisor_does_not_modify_finding_severity_confidence_or_fingerprint() -> None:
    f_low = _sample_finding(rule_id="HDR-XCTO-MISSING", severity=Severity.LOW)
    f_med = _sample_finding(rule_id="HDR-CSP-MISSING", severity=Severity.MEDIUM)
    original_snapshots = [
        (f.severity, f.confidence, f.fingerprint) for f in (f_low, f_med)
    ]

    report = generate_advisory(
        assessment_id="adv-002",
        target_url="http://127.0.0.1:3000/",
        findings=[f_low, f_med],
    )

    # Original Finding objects are completely unchanged.
    assert [(f.severity, f.confidence, f.fingerprint) for f in (f_low, f_med)] == original_snapshots

    # Prioritized order places MEDIUM before LOW, reflecting original ratings.
    assert [item.rule_id for item in report.prioritized_findings] == [
        "HDR-CSP-MISSING",
        "HDR-XCTO-MISSING",
    ]
    assert report.prioritized_findings[0].observed_severity == Severity.MEDIUM
    assert report.prioritized_findings[0].observed_confidence == Confidence.HIGH
    assert report.prioritized_findings[0].fingerprint == f_med.fingerprint


def test_advisor_rejects_raw_http_observation_and_preserves_redaction() -> None:
    raw_obs = HttpObservation(
        target_url="http://127.0.0.1:3000/",
        final_url="http://127.0.0.1:3000/",
        scheme="http",
        host="127.0.0.1",
        port=3000,
        path="/",
        status_code=200,
        headers={"Authorization": "Bearer raw-secret-token"},
    )

    with pytest.raises(TypeError):
        generate_advisory(
            assessment_id="adv-003",
            target_url="http://127.0.0.1:3000/",
            findings=[raw_obs],  # type: ignore[list-item]
        )

    finding_with_secret = Finding(
        rule_id="COOKIE-HTTPONLY-MISSING",
        title="Cookie Missing HttpOnly",
        description="Cookie lacks HttpOnly.",
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        target_url="http://127.0.0.1:3000/",
        scheme="http",
        host="127.0.0.1",
        port=3000,
        path="/",
        remediation="Add HttpOnly.",
        evidence={
            "cookie_name": "session",
            "Authorization": "Bearer should-never-leak",
            "Set-Cookie": f"session={REDACTED}; Path=/",
        },
    )

    report = generate_advisory(
        assessment_id="adv-004",
        target_url="http://127.0.0.1:3000/",
        findings=[finding_with_secret],
    )
    serialized = report.model_dump_json()
    assert "should-never-leak" not in serialized


def test_cli_with_advisor_writes_advisory_json_and_passes_verify_manifest(tmp_path: Path) -> None:
    scope_file = tmp_path / "scope.yaml"
    scope_file.write_text(
        "\n".join(
            [
                "default_action: deny",
                "allowed_schemes:",
                "  - http",
                "allowed_hosts:",
                "  - 127.0.0.1",
                "allowed_ports:",
                "  - 3000",
                "max_redirects: 2",
                "timeout_seconds: 5",
            ]
        ),
        encoding="utf-8",
    )

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.url = "http://127.0.0.1:3000/"
    mock_response.headers = {
        "Content-Type": "text/html",
        "Authorization": "Bearer super-secret-jwt",
        "Set-Cookie": "session=secretCookieVal; Path=/",
    }
    mock_response.text = "<html><body>Hello</body></html>"
    mock_response.raw = None

    mock_session = MagicMock()
    mock_session.request.return_value = mock_response

    evidence_dir = tmp_path / "evidence_store"
    with patch("src.app.requests.Session", return_value=mock_session):
        exit_code = main(
            [
                "--target",
                "http://127.0.0.1:3000",
                "--scope",
                str(scope_file),
                "--evidence-dir",
                str(evidence_dir),
                "--assessment-id",
                "cli-advisor-01",
                "--with-advisor",
            ]
        )

    assert exit_code == 0

    assessment_dir = evidence_dir / "cli-advisor-01"
    advisory_path = assessment_dir / "advisory.json"
    manifest_path = assessment_dir / "manifest.json"
    report_path = assessment_dir / "report.md"

    assert advisory_path.is_file()
    assert manifest_path.is_file()
    assert report_path.is_file()

    advisory_data = json.loads(advisory_path.read_text(encoding="utf-8"))
    assert advisory_data["advisory_only"] is True
    assert "super-secret-jwt" not in advisory_path.read_text(encoding="utf-8")
    assert "secretCookieVal" not in advisory_path.read_text(encoding="utf-8")

    verification = verify_manifest(manifest_path)
    assert verification.valid is True
    assert "advisory.json" in verification.verified_files

    report_text = report_path.read_text(encoding="utf-8")
    assert "Advisory Triage Notes (Non-Authoritative)" in report_text
    assert "advisory_only=True" in report_text

    # Default run without --with-advisor does not write advisory.json
    no_adv_result = run_assessment(
        target_url="http://127.0.0.1:3000",
        scope_path=scope_file,
        evidence_dir=evidence_dir,
        assessment_id="cli-no-advisor-01",
        session=mock_session,
    )
    assert no_adv_result.advisory is None
    assert no_adv_result.advisory_path is None
    assert not (evidence_dir / "cli-no-advisor-01" / "advisory.json").exists()
