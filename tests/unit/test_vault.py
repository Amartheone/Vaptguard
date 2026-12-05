"""Unit tests for EvidenceVault, SHA-256 manifest verification, and reporting."""

import hashlib
import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from src.app import run_assessment
from src.core.exceptions import EvidenceVaultError
from src.evidence.sanitizer import REDACTED
from src.evidence.vault import EvidenceVault, verify_manifest


def test_vault_saves_sanitized_artifacts_and_verifies_manifest(tmp_path: Path) -> None:
    vault = EvidenceVault(base_dir=tmp_path, assessment_id="run-001")

    record = vault.save_json(
        "nested/observation.json",
        {
            "headers": {"Authorization": "Bearer secret-token-xyz"},
            "status_code": 200,
        },
    )
    manifest_path = vault.write_manifest()

    assert manifest_path == tmp_path.resolve() / "run-001" / "manifest.json"
    saved_file = tmp_path / "run-001" / "nested" / "observation.json"
    assert saved_file.is_file()

    saved_bytes = saved_file.read_bytes()
    assert hashlib.sha256(saved_bytes).hexdigest() == record.sha256
    assert "secret-token-xyz" not in saved_bytes.decode("utf-8")
    assert REDACTED in saved_bytes.decode("utf-8")

    result = verify_manifest(manifest_path)
    assert result.valid is True
    assert result.assessment_id == "run-001"
    assert result.verified_files == ["nested/observation.json"]
    assert result.modified_files == []
    assert result.missing_files == []


def test_verify_manifest_detects_modified_and_missing_files(tmp_path: Path) -> None:
    vault = EvidenceVault(base_dir=tmp_path, assessment_id="run-tamper")
    vault.save_text("a.txt", "original content")
    vault.save_text("b.txt", "second file")
    manifest_path = vault.write_manifest()

    # Tamper with a.txt and remove b.txt
    (tmp_path / "run-tamper" / "a.txt").write_text("tampered content", encoding="utf-8")
    (tmp_path / "run-tamper" / "b.txt").unlink()

    result = verify_manifest(tmp_path / "run-tamper")
    assert result.valid is False
    assert result.modified_files == ["a.txt"]
    assert result.missing_files == ["b.txt"]
    assert result.verified_files == []

    # Verify manifest_path directly also fails
    assert verify_manifest(manifest_path).valid is False


@pytest.mark.parametrize(
    "bad_assessment_id",
    ["", ".", "..", "../escape", "a/b", "a\\b", "bad\x00id", "space id"],
)
def test_vault_rejects_unsafe_assessment_ids(tmp_path: Path, bad_assessment_id: str) -> None:
    with pytest.raises(EvidenceVaultError):
        EvidenceVault(base_dir=tmp_path, assessment_id=bad_assessment_id)


@pytest.mark.parametrize(
    "bad_rel_path",
    [
        "",
        "   ",
        "../outside.json",
        "sub/../../outside.json",
        "/etc/passwd",
        "sub\\file.json",
        "manifest.json",
        "bad\x00.json",
    ],
)
def test_vault_prevents_path_traversal_on_artifacts(tmp_path: Path, bad_rel_path: str) -> None:
    vault = EvidenceVault(base_dir=tmp_path, assessment_id="run-safe")
    with pytest.raises(EvidenceVaultError):
        vault.save_text(bad_rel_path, "hello")


def test_verify_manifest_rejects_tampered_manifest_with_traversal(tmp_path: Path) -> None:
    assessment_dir = tmp_path / "run-bad-manifest"
    assessment_dir.mkdir(parents=True)
    manifest_path = assessment_dir / "manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "assessment_id": "run-bad-manifest",
                "hash_algorithm": "sha256",
                "artifacts": [
                    {
                        "path": "../../etc/passwd",
                        "sha256": "0" * 64,
                        "size_bytes": 10,
                        "content_type": "text/plain",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    result = verify_manifest(manifest_path)
    assert result.valid is False
    assert result.errors


def test_end_to_end_pipeline_generates_sanitized_evidence_and_report(tmp_path: Path) -> None:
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

    result = run_assessment(
        target_url="http://127.0.0.1:3000",
        scope_path=scope_file,
        evidence_dir=tmp_path / "evidence_store",
        assessment_id="e2e-test",
        session=mock_session,
    )

    assert result.verification.valid is True
    assert result.manifest_path.is_file()
    assert result.report_path.is_file()
    assert len(result.findings) > 0

    report_text = result.report_path.read_text(encoding="utf-8")
    assert "SHA-256" in report_text
    assert "PASS" in report_text
    assert "Cryptographic Limitations of Local SHA-256 Hashing" in report_text
    assert "super-secret-jwt" not in report_text
    assert "secretCookieVal" not in report_text
