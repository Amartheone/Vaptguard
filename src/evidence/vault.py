"""Tamper-evident local evidence vault with SHA-256 manifest verification."""

from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path, PurePosixPath
import re
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from src.core.exceptions import EvidenceVaultError
from src.evidence.sanitizer import sanitize_text, sanitize_value

_ASSESSMENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class ArtifactRecord(BaseModel):
    """Metadata and SHA-256 digest for a single stored evidence artifact."""

    model_config = ConfigDict(frozen=True)

    path: str
    sha256: str
    size_bytes: int
    content_type: str
    recorded_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class EvidenceManifest(BaseModel):
    """Manifest describing all artifacts stored for an assessment."""

    model_config = ConfigDict(frozen=True)

    assessment_id: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    hash_algorithm: str = "sha256"
    artifacts: list[ArtifactRecord] = Field(default_factory=list)


class ManifestVerificationResult(BaseModel):
    """Result of verifying an assessment's manifest.json against files on disk."""

    model_config = ConfigDict(frozen=True)

    valid: bool
    assessment_id: str
    manifest_path: str
    verified_files: list[str] = Field(default_factory=list)
    modified_files: list[str] = Field(default_factory=list)
    missing_files: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


def compute_sha256_bytes(data: bytes) -> str:
    """Compute lowercase hexadecimal SHA-256 digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def compute_sha256_file(path: Path) -> str:
    """Compute lowercase hexadecimal SHA-256 digest of a file using streaming reads."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def generate_assessment_id() -> str:
    """Generate a safe, unique assessment identifier."""
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"assessment-{timestamp}-{uuid4().hex[:8]}"


def _validate_assessment_id(assessment_id: str) -> str:
    """Ensure assessment_id is a safe single directory name without traversal."""
    if not isinstance(assessment_id, str) or not assessment_id:
        raise EvidenceVaultError("assessment_id must be a non-empty string.")
    if ".." in assessment_id or "/" in assessment_id or "\\" in assessment_id or "\x00" in assessment_id:
        raise EvidenceVaultError(f"Unsafe assessment_id rejected: {assessment_id!r}")
    if not _ASSESSMENT_ID_RE.match(assessment_id):
        raise EvidenceVaultError(
            f"Invalid assessment_id {assessment_id!r}; expected alphanumeric, '.', '_', or '-'."
        )
    return assessment_id


def _resolve_safe_artifact_path(assessment_dir: Path, relative_path: str) -> tuple[Path, str]:
    """Validate and resolve an artifact relative path strictly inside assessment_dir."""
    if not isinstance(relative_path, str) or not relative_path.strip():
        raise EvidenceVaultError("Artifact relative_path must be a non-empty string.")
    if "\\" in relative_path or "\x00" in relative_path:
        raise EvidenceVaultError(f"Unsafe artifact path rejected: {relative_path!r}")

    posix_path = PurePosixPath(relative_path)
    if posix_path.is_absolute():
        raise EvidenceVaultError(f"Absolute artifact path is not allowed: {relative_path!r}")

    parts = posix_path.parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise EvidenceVaultError(f"Path traversal or empty segment rejected: {relative_path!r}")

    normalized_rel = posix_path.as_posix()
    if normalized_rel == "manifest.json":
        raise EvidenceVaultError("Artifacts cannot overwrite manifest.json.")

    resolved_root = assessment_dir.resolve()
    candidate = (resolved_root / normalized_rel).resolve()
    if not candidate.is_relative_to(resolved_root) or candidate == resolved_root:
        raise EvidenceVaultError(f"Artifact path escapes assessment directory: {relative_path!r}")

    return candidate, normalized_rel


class EvidenceVault:
    """Stores sanitized assessment artifacts and generates SHA-256 manifests."""

    def __init__(
        self,
        base_dir: str | Path = "evidence_store",
        assessment_id: str | None = None,
    ) -> None:
        self.base_dir = Path(base_dir).resolve()
        self.assessment_id = _validate_assessment_id(
            assessment_id if assessment_id is not None else generate_assessment_id()
        )
        candidate_dir = (self.base_dir / self.assessment_id).resolve()
        if not candidate_dir.is_relative_to(self.base_dir) or candidate_dir == self.base_dir:
            raise EvidenceVaultError("Assessment directory escapes base evidence store.")
        self.assessment_dir = candidate_dir
        self.assessment_dir.mkdir(parents=True, exist_ok=True)
        self._artifacts: dict[str, ArtifactRecord] = {}

    @property
    def manifest_path(self) -> Path:
        """Path to the assessment's manifest.json file."""
        return self.assessment_dir / "manifest.json"

    def save_json(
        self,
        relative_path: str,
        data: Any,
        *,
        sanitize: bool = True,
    ) -> ArtifactRecord:
        """Sanitize (by default) and save JSON data as a UTF-8 artifact."""
        payload = sanitize_value(data) if sanitize else data
        serialized = json.dumps(payload, indent=2, sort_keys=True, default=str) + "\n"
        return self._write_bytes(
            relative_path,
            serialized.encode("utf-8"),
            content_type="application/json",
        )

    def save_text(
        self,
        relative_path: str,
        content: str,
        *,
        sanitize: bool = True,
        content_type: str = "text/plain",
    ) -> ArtifactRecord:
        """Sanitize (by default) and save UTF-8 text as an artifact."""
        text = sanitize_text(content) if sanitize else content
        return self._write_bytes(
            relative_path,
            text.encode("utf-8"),
            content_type=content_type,
        )

    def _write_bytes(
        self,
        relative_path: str,
        raw_bytes: bytes,
        *,
        content_type: str,
    ) -> ArtifactRecord:
        """Write raw bytes to a validated path inside assessment_dir and record its SHA-256."""
        target_path, normalized_rel = _resolve_safe_artifact_path(
            self.assessment_dir, relative_path
        )
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_bytes(raw_bytes)

        record = ArtifactRecord(
            path=normalized_rel,
            sha256=compute_sha256_bytes(raw_bytes),
            size_bytes=len(raw_bytes),
            content_type=content_type,
        )
        self._artifacts[normalized_rel] = record
        return record

    def write_manifest(self) -> Path:
        """Write manifest.json containing SHA-256 digests for all saved artifacts."""
        manifest = EvidenceManifest(
            assessment_id=self.assessment_id,
            artifacts=[self._artifacts[k] for k in sorted(self._artifacts)],
        )
        self.manifest_path.write_text(
            manifest.model_dump_json(indent=2) + "\n",
            encoding="utf-8",
        )
        return self.manifest_path

    def verify_manifest(self) -> ManifestVerificationResult:
        """Verify all files listed in this vault's manifest.json."""
        return verify_manifest(self.manifest_path)


def verify_manifest(manifest_or_dir: str | Path) -> ManifestVerificationResult:
    """Verify SHA-256 hashes of all artifacts listed in a manifest.json file.

    Args:
        manifest_or_dir: Path to manifest.json or to the assessment directory containing it.

    Returns:
        ManifestVerificationResult detailing verified, modified, and missing files.
    """
    input_path = Path(manifest_or_dir)
    manifest_path = input_path / "manifest.json" if input_path.is_dir() else input_path
    assessment_dir = manifest_path.parent.resolve()

    if not manifest_path.is_file():
        return ManifestVerificationResult(
            valid=False,
            assessment_id=assessment_dir.name,
            manifest_path=str(manifest_path),
            errors=[f"Manifest file not found: {manifest_path}"],
        )

    try:
        raw_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest = EvidenceManifest.model_validate(raw_manifest)
    except Exception as exc:
        return ManifestVerificationResult(
            valid=False,
            assessment_id=assessment_dir.name,
            manifest_path=str(manifest_path),
            errors=[f"Failed to parse manifest.json: {exc}"],
        )

    verified_files: list[str] = []
    modified_files: list[str] = []
    missing_files: list[str] = []
    errors: list[str] = []

    for artifact in manifest.artifacts:
        try:
            target_path, normalized_rel = _resolve_safe_artifact_path(
                assessment_dir, artifact.path
            )
        except EvidenceVaultError as exc:
            errors.append(str(exc))
            continue

        if not target_path.is_file():
            missing_files.append(normalized_rel)
            continue

        actual_hash = compute_sha256_file(target_path)
        if hmac.compare_digest(actual_hash.lower(), artifact.sha256.lower()):
            verified_files.append(normalized_rel)
        else:
            modified_files.append(normalized_rel)

    is_valid = not modified_files and not missing_files and not errors
    return ManifestVerificationResult(
        valid=is_valid,
        assessment_id=manifest.assessment_id,
        manifest_path=str(manifest_path),
        verified_files=verified_files,
        modified_files=modified_files,
        missing_files=missing_files,
        errors=errors,
    )
