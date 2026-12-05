"""Markdown audit report generator with SHA-256 verification status."""

from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Sequence

from src.ai_advisor.advisor import AdvisoryReport
from src.core.enums import Severity
from src.evidence.sanitizer import sanitize_value
from src.evidence.vault import ArtifactRecord, ManifestVerificationResult
from src.models.finding import Finding

_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def render_markdown_report(
    *,
    assessment_id: str,
    target_url: str,
    findings: Sequence[Finding],
    verification: ManifestVerificationResult,
    artifacts: Sequence[ArtifactRecord] | None = None,
    generated_at: datetime | None = None,
    advisory: AdvisoryReport | None = None,
) -> str:
    """Render a Markdown VAPT audit report from normalized findings and manifest verification."""
    timestamp = (generated_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    ordered_findings = sorted(
        findings,
        key=lambda f: (_SEVERITY_ORDER.get(f.severity, 99), f.rule_id, f.path),
    )

    counts = Counter(f.severity for f in ordered_findings)
    lines: list[str] = [
        "# VAPT Evidence Workbench — Security Audit Report",
        "",
        "## Assessment Metadata",
        "",
        f"- **Assessment ID:** `{assessment_id}`",
        f"- **Target URL:** `{target_url}`",
        f"- **Generated At (UTC):** `{timestamp.isoformat()}`",
        f"- **Total Findings:** {len(ordered_findings)}",
        "",
        "## Severity Summary",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
    ]

    for severity in (
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.LOW,
        Severity.INFO,
    ):
        lines.append(f"| {severity.value.upper()} | {counts.get(severity, 0)} |")

    lines.extend(["", "## Findings", ""])

    if not ordered_findings:
        lines.append("No security findings were triggered by the evaluated rules.")
        lines.append("")
    else:
        for idx, finding in enumerate(ordered_findings, start=1):
            cwe_display = ", ".join(finding.cwe_ids) if finding.cwe_ids else "N/A"
            sanitized_evidence = sanitize_value(finding.evidence)
            evidence_json = json.dumps(sanitized_evidence, indent=2, sort_keys=True, default=str)

            lines.extend(
                [
                    f"### {idx}. [{finding.severity.value.upper()}] {finding.title}",
                    "",
                    f"- **Rule ID:** `{finding.rule_id}`",
                    f"- **Severity:** `{finding.severity.value}`",
                    f"- **Confidence:** `{finding.confidence.value}`",
                    f"- **Target:** `{finding.target_url}`",
                    f"- **CWE:** {cwe_display}",
                    f"- **Fingerprint (SHA-256):** `{finding.fingerprint or 'N/A'}`",
                    "",
                    "**Description**",
                    "",
                    finding.description,
                    "",
                    "**Remediation**",
                    "",
                    finding.remediation,
                    "",
                    "**Sanitized Evidence**",
                    "",
                    "```json",
                    evidence_json,
                    "```",
                    "",
                ]
            )

    status_label = "PASS" if verification.valid else "FAIL"
    lines.extend(
        [
            "## Evidence Integrity & SHA-256 Verification",
            "",
            f"- **Verification Status:** **{status_label}**",
            f"- **Manifest Path:** `{verification.manifest_path}`",
            f"- **Verified Files:** {len(verification.verified_files)}",
            f"- **Modified Files:** {len(verification.modified_files)}",
            f"- **Missing Files:** {len(verification.missing_files)}",
        ]
    )

    if verification.modified_files:
        lines.append(
            f"- **Modified File List:** {', '.join(f'`{p}`' for p in verification.modified_files)}"
        )
    if verification.missing_files:
        lines.append(
            f"- **Missing File List:** {', '.join(f'`{p}`' for p in verification.missing_files)}"
        )
    if verification.errors:
        lines.append(f"- **Verification Errors:** {'; '.join(verification.errors)}")

    if artifacts:
        lines.extend(
            [
                "",
                "| Artifact Path | Size (bytes) | SHA-256 |",
                "| --- | ---: | --- |",
            ]
        )
        for artifact in artifacts:
            lines.append(
                f"| `{artifact.path}` | {artifact.size_bytes} | `{artifact.sha256}` |"
            )

    lines.extend(
        [
            "",
            "## Cryptographic Limitations of Local SHA-256 Hashing",
            "",
            (
                "> **Notice:** Local `SHA-256` hashing in `manifest.json` detects accidental "
                "file corruption and uncoordinated post-collection edits to evidence files, "
                "but it does **not** provide cryptographic non-repudiation or tamper-proof "
                "chain-of-custody. Any actor with write access to the local filesystem can "
                "modify an evidence artifact and recompute its `SHA-256` digest in "
                "`manifest.json`. For high-assurance audits, sign `manifest.json` with an "
                "external key (e.g., KMS/HSM or GPG) or store artifacts in append-only / "
                "WORM object storage."
            ),
            "",
        ]
    )

    if advisory is not None:
        lines.extend(
            [
                "## Advisory Triage Notes (Non-Authoritative)",
                "",
                (
                    f"> **Advisory Only (`advisory_only={advisory.advisory_only}`):** "
                    f"Generated by `{advisory.provider_name}`. These notes do not alter "
                    "deterministic finding severity, confidence, or fingerprints."
                ),
                "",
                advisory.executive_summary,
                "",
            ]
        )
        if advisory.prioritized_findings:
            for item in advisory.prioritized_findings:
                lines.extend(
                    [
                        f"### Priority {item.priority_rank}: `{item.rule_id}` — {item.title}",
                        "",
                        f"- **Observed Rating:** `{item.observed_severity.value}` severity / `{item.observed_confidence.value}` confidence",
                        f"- **Triage Rationale:** {item.triage_rationale}",
                        "- **Recommended Steps:**",
                    ]
                )
                for step in item.remediation_steps:
                    lines.append(f"  - {step}")
                if item.verification_checks:
                    lines.append("- **Verification Checks:**")
                    for check in item.verification_checks:
                        lines.append(f"  - `{check}`")
                lines.append("")

    return "\n".join(lines)


def write_markdown_report(
    output_path: str | Path,
    *,
    assessment_id: str,
    target_url: str,
    findings: Sequence[Finding],
    verification: ManifestVerificationResult,
    artifacts: Sequence[ArtifactRecord] | None = None,
    generated_at: datetime | None = None,
    advisory: AdvisoryReport | None = None,
) -> Path:
    """Render and write the Markdown audit report to disk."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    content = render_markdown_report(
        assessment_id=assessment_id,
        target_url=target_url,
        findings=findings,
        verification=verification,
        artifacts=artifacts,
        generated_at=generated_at,
        advisory=advisory,
    )
    path.write_text(content, encoding="utf-8")
    return path
