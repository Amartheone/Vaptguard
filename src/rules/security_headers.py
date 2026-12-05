"""Deterministic rules for HTTP response security headers."""

import re

from src.collectors.http_collector import HttpObservation
from src.core.enums import Confidence, Severity
from src.models.finding import Finding

_FRAME_ANCESTORS_RE = re.compile(r"(?:^|;)\s*frame-ancestors\b", re.IGNORECASE)


def _build_finding(
    observation: HttpObservation,
    *,
    rule_id: str,
    title: str,
    description: str,
    severity: Severity,
    confidence: Confidence,
    cwe_ids: list[str],
    remediation: str,
    evidence: dict[str, object],
) -> Finding:
    """Construct a normalized Finding anchored to an HttpObservation."""
    return Finding(
        rule_id=rule_id,
        title=title,
        description=description,
        severity=severity,
        confidence=confidence,
        target_url=observation.final_url,
        scheme=observation.scheme,
        host=observation.host,
        port=observation.port,
        path=observation.path,
        cwe_ids=cwe_ids,
        remediation=remediation,
        evidence=evidence,
    )


def evaluate_security_headers(observation: HttpObservation) -> list[Finding]:
    """Evaluate an HttpObservation for missing or misconfigured security headers."""
    headers = {k.lower(): v.strip() for k, v in observation.headers.items()}
    findings: list[Finding] = []

    csp = headers.get("content-security-policy", "")
    if not csp:
        findings.append(
            _build_finding(
                observation,
                rule_id="HDR-CSP-MISSING",
                title="Missing Content-Security-Policy Header",
                description=(
                    "The HTTP response does not include a Content-Security-Policy (CSP) header, "
                    "increasing exposure to Cross-Site Scripting (XSS) and unauthorized resource loading."
                ),
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                cwe_ids=["CWE-693", "CWE-79"],
                remediation=(
                    "Configure a strict Content-Security-Policy header (for example, "
                    "\"default-src 'self'; object-src 'none'; base-uri 'self'\") tailored to application assets."
                ),
                evidence={
                    "header": "Content-Security-Policy",
                    "status_code": observation.status_code,
                },
            )
        )

    xcto = headers.get("x-content-type-options", "")
    if xcto.lower() != "nosniff":
        findings.append(
            _build_finding(
                observation,
                rule_id="HDR-XCTO-MISSING",
                title="Missing or Invalid X-Content-Type-Options Header",
                description=(
                    "The HTTP response does not set 'X-Content-Type-Options: nosniff', "
                    "allowing browsers to MIME-sniff responses away from the declared Content-Type."
                ),
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                cwe_ids=["CWE-693", "CWE-16"],
                remediation="Add the response header 'X-Content-Type-Options: nosniff'.",
                evidence={
                    "header": "X-Content-Type-Options",
                    "observed_value": xcto or None,
                    "status_code": observation.status_code,
                },
            )
        )

    xfo = headers.get("x-frame-options", "")
    has_frame_ancestors = bool(csp and _FRAME_ANCESTORS_RE.search(csp))
    if not xfo and not has_frame_ancestors:
        findings.append(
            _build_finding(
                observation,
                rule_id="HDR-FRAME-PROTECTION-MISSING",
                title="Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)",
                description=(
                    "The HTTP response lacks both 'X-Frame-Options' and a CSP 'frame-ancestors' "
                    "directive, leaving the endpoint potentially embeddable in third-party frames."
                ),
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                cwe_ids=["CWE-1021", "CWE-693"],
                remediation=(
                    "Set 'Content-Security-Policy: frame-ancestors 'none'' (or 'self') and/or "
                    "'X-Frame-Options: DENY' (or 'SAMEORIGIN')."
                ),
                evidence={
                    "x_frame_options": None,
                    "csp_has_frame_ancestors": False,
                    "status_code": observation.status_code,
                },
            )
        )

    return findings
