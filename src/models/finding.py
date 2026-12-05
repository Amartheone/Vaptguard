"""Normalized Finding model with deterministic SHA-256 fingerprinting."""

from datetime import datetime, timezone
import hashlib
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from src.core.enums import Confidence, Severity


def compute_finding_fingerprint(
    rule_id: str,
    scheme: str,
    host: str,
    port: int,
    path: str,
) -> str:
    """Compute a deterministic SHA-256 fingerprint for a finding location and rule.

    Using (rule_id, scheme, host, port, path) ensures repeated scans of the
    same endpoint and rule produce the exact same identifier.
    """
    normalized_path = path if path else "/"
    canonical = f"{rule_id.strip()}|{scheme.strip().lower()}|{host.strip().lower()}|{port}|{normalized_path}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class Finding(BaseModel):
    """Normalized security finding emitted by deterministic rules."""

    model_config = ConfigDict(frozen=True)

    rule_id: str = Field(..., min_length=1, description="Stable rule identifier.")
    title: str = Field(..., min_length=1, description="Short human-readable finding title.")
    description: str = Field(..., min_length=1, description="Detailed explanation of the issue.")
    severity: Severity = Field(..., description="Impact severity rating.")
    confidence: Confidence = Field(..., description="Confidence in the detection.")

    target_url: str = Field(..., min_length=1, description="Full target URL evaluated.")
    scheme: str = Field(..., min_length=1, description="URL scheme (e.g., http, https).")
    host: str = Field(..., min_length=1, description="Target hostname or IP.")
    port: int = Field(..., ge=1, le=65535, description="Target TCP port.")
    path: str = Field(default="/", description="Normalized URL path.")

    cwe_ids: list[str] = Field(default_factory=list, description="Related CWE identifiers.")
    remediation: str = Field(..., min_length=1, description="Actionable remediation guidance.")
    evidence: dict[str, Any] = Field(
        default_factory=dict,
        description="Structured evidence supporting the finding.",
    )

    fingerprint: str | None = Field(
        default=None,
        description="Deterministic SHA-256 hex digest computed from rule and target tuple.",
    )
    discovered_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp when the finding was generated.",
    )

    @model_validator(mode="after")
    def _ensure_fingerprint(self) -> "Finding":
        """Populate deterministic SHA-256 fingerprint if not explicitly supplied."""
        if not self.fingerprint:
            object.__setattr__(
                self,
                "fingerprint",
                compute_finding_fingerprint(
                    rule_id=self.rule_id,
                    scheme=self.scheme,
                    host=self.host,
                    port=self.port,
                    path=self.path,
                ),
            )
        return self
