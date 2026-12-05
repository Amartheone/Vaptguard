"""Advisory-only triage guidance over sanitized security findings.

Boundary rules:
- Accepts ONLY already-sanitized Finding objects (never raw HTTP responses or secrets).
- Never mutates finding severity, confidence, fingerprint, ScopeGuard, or EvidenceVault.
- `advisory_only` is strictly enforced to True.
"""

from collections import Counter
from datetime import datetime, timezone
from typing import Any, Protocol, Sequence, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, field_validator

from src.collectors.http_collector import HttpObservation
from src.core.enums import Confidence, Severity
from src.evidence.sanitizer import sanitize_value
from src.models.finding import Finding

_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

_CONFIDENCE_ORDER: dict[Confidence, int] = {
    Confidence.HIGH: 0,
    Confidence.MEDIUM: 1,
    Confidence.LOW: 2,
}


class FindingAdvisory(BaseModel):
    """Non-authoritative remediation and verification guidance for a single finding."""

    model_config = ConfigDict(frozen=True)

    rule_id: str
    fingerprint: str | None = None
    title: str
    priority_rank: int = Field(..., ge=1)
    observed_severity: Severity
    observed_confidence: Confidence
    triage_rationale: str
    remediation_steps: list[str] = Field(default_factory=list)
    verification_checks: list[str] = Field(default_factory=list)


class AdvisoryReport(BaseModel):
    """Structured advisory-only triage report."""

    model_config = ConfigDict(frozen=True)

    advisory_only: bool = True
    provider_name: str
    assessment_id: str
    target_url: str
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    executive_summary: str
    prioritized_findings: list[FindingAdvisory] = Field(default_factory=list)
    general_verification_commands: list[str] = Field(default_factory=list)

    @field_validator("advisory_only")
    @classmethod
    def _enforce_advisory_only(cls, value: bool) -> bool:
        """Ensure advisory_only can never be disabled."""
        if value is not True:
            raise ValueError("advisory_only must always be True.")
        return True


@runtime_checkable
class AdvisorProvider(Protocol):
    """Interface for pluggable advisory providers (offline or optional LLM)."""

    provider_name: str

    def generate_advisory(
        self,
        *,
        assessment_id: str,
        target_url: str,
        findings: Sequence[Finding],
    ) -> AdvisoryReport:
        """Generate non-authoritative triage guidance from sanitized findings."""
        ...


def _validate_sanitized_findings(findings: Sequence[Any]) -> list[Finding]:
    """Ensure inputs are Finding instances and never raw HTTP observations or responses."""
    if isinstance(findings, (HttpObservation, bytes, str, dict)):
        raise TypeError(
            "ai_advisor accepts only a sequence of sanitized Finding objects, "
            "never raw HTTP observations or responses."
        )

    validated: list[Finding] = []
    for item in findings:
        if isinstance(item, HttpObservation):
            raise TypeError(
                "ai_advisor cannot process raw HttpObservation objects; pass sanitized Findings."
            )
        if not isinstance(item, Finding):
            raise TypeError(
                f"Expected Finding instance, got {type(item).__name__}."
            )
        # Re-sanitize evidence defensively to guarantee no secret material propagates.
        sanitized_evidence = sanitize_value(item.evidence)
        if sanitized_evidence != item.evidence:
            validated.append(item.model_copy(update={"evidence": sanitized_evidence}))
        else:
            validated.append(item)
    return validated


def _build_rule_guidance(finding: Finding, target_url: str) -> tuple[str, list[str], list[str]]:
    """Return deterministic (triage_rationale, remediation_steps, verification_checks)."""
    rule_id = finding.rule_id
    url = finding.target_url or target_url

    if rule_id == "HDR-CSP-MISSING":
        return (
            "Missing Content-Security-Policy increases XSS blast radius; prioritize if the endpoint renders HTML.",
            [
                "Define a baseline Content-Security-Policy header (e.g., \"default-src 'self'; object-src 'none'; base-uri 'self'\").",
                "Roll out in Content-Security-Policy-Report-Only mode first if third-party scripts are present, then enforce.",
            ],
            [f"curl -sI {url} | grep -i '^content-security-policy:'"],
        )

    if rule_id == "HDR-XCTO-MISSING":
        return (
            "Low-complexity hardening header; prevents MIME-sniffing of user-supplied or ambiguous content.",
            [
                "Add 'X-Content-Type-Options: nosniff' to all HTTP responses at the application or reverse-proxy layer.",
            ],
            [f"curl -sI {url} | grep -i '^x-content-type-options:'"],
        )

    if rule_id == "HDR-FRAME-PROTECTION-MISSING":
        return (
            "Absence of X-Frame-Options and CSP frame-ancestors allows framing in clickjacking scenarios.",
            [
                "Add \"Content-Security-Policy: frame-ancestors 'none'\" (or 'self' if framing is required).",
                "Optionally include 'X-Frame-Options: DENY' (or 'SAMEORIGIN') for legacy browser compatibility.",
            ],
            [f"curl -sI {url} | grep -iE '^(x-frame-options|content-security-policy):'"],
        )

    if rule_id.startswith("COOKIE-"):
        cookie_name = str(finding.evidence.get("cookie_name", "<cookie>"))
        return (
            f"Cookie '{cookie_name}' lacks a defensive attribute; review whether it carries session or auth state.",
            [
                finding.remediation,
                "Verify cookie attributes across all Set-Cookie responses (login, refresh, and session renewal).",
            ],
            [f"curl -sI {url} | grep -i '^set-cookie:'"],
        )

    return (
        f"Deterministic rule '{rule_id}' triggered with {finding.severity.value} severity and {finding.confidence.value} confidence.",
        [finding.remediation],
        [f"curl -sI {url}"],
    )


class OfflineTemplateAdvisor:
    """Deterministic, zero-network heuristic advisor for sanitized findings."""

    provider_name = "offline-template-v1"

    def generate_advisory(
        self,
        *,
        assessment_id: str,
        target_url: str,
        findings: Sequence[Finding],
    ) -> AdvisoryReport:
        """Produce prioritized triage notes and verification checks offline."""
        safe_findings = _validate_sanitized_findings(findings)
        ordered = sorted(
            safe_findings,
            key=lambda f: (
                _SEVERITY_ORDER.get(f.severity, 99),
                _CONFIDENCE_ORDER.get(f.confidence, 99),
                f.rule_id,
                f.path,
            ),
        )

        counts = Counter(f.severity for f in ordered)
        if not ordered:
            summary = (
                f"Advisory-only summary for {target_url} (assessment {assessment_id}): "
                "0 findings were emitted by deterministic rules; no remediation actions required."
            )
        else:
            breakdown = ", ".join(
                f"{counts[sev]} {sev.value}"
                for sev in (
                    Severity.CRITICAL,
                    Severity.HIGH,
                    Severity.MEDIUM,
                    Severity.LOW,
                    Severity.INFO,
                )
                if counts.get(sev, 0) > 0
            )
            top = ordered[0]
            summary = (
                f"Advisory-only summary for {target_url} (assessment {assessment_id}): "
                f"{len(ordered)} finding(s) detected ({breakdown}). "
                f"Top triage priority is '{top.rule_id}' ({top.severity.value} severity, "
                f"{top.confidence.value} confidence). Original deterministic ratings remain authoritative."
            )

        advisories: list[FindingAdvisory] = []
        for rank, finding in enumerate(ordered, start=1):
            rationale, steps, checks = _build_rule_guidance(finding, target_url)
            advisories.append(
                FindingAdvisory(
                    rule_id=finding.rule_id,
                    fingerprint=finding.fingerprint,
                    title=finding.title,
                    priority_rank=rank,
                    observed_severity=finding.severity,
                    observed_confidence=finding.confidence,
                    triage_rationale=rationale,
                    remediation_steps=steps,
                    verification_checks=checks,
                )
            )

        general_checks = [
            f"curl -sI {target_url}",
            f"python -m src.app --target {target_url}",
        ]

        return AdvisoryReport(
            advisory_only=True,
            provider_name=self.provider_name,
            assessment_id=assessment_id,
            target_url=target_url,
            executive_summary=summary,
            prioritized_findings=advisories,
            general_verification_commands=general_checks,
        )


def generate_advisory(
    *,
    assessment_id: str,
    target_url: str,
    findings: Sequence[Finding],
    provider: AdvisorProvider | None = None,
) -> AdvisoryReport:
    """Generate an AdvisoryReport using the supplied provider or OfflineTemplateAdvisor."""
    active_provider = provider if provider is not None else OfflineTemplateAdvisor()
    return active_provider.generate_advisory(
        assessment_id=assessment_id,
        target_url=target_url,
        findings=findings,
    )
