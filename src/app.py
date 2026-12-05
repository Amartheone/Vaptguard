"""CLI entrypoint connecting ScopeGuard, HttpCollector, Rules, EvidenceVault, and MarkdownReport."""

import argparse
from dataclasses import dataclass
from pathlib import Path
import sys
from typing import Sequence

import requests

from src.ai_advisor.advisor import AdvisorProvider, AdvisoryReport, generate_advisory
from src.collectors.http_collector import HttpCollector, HttpObservation
from src.core.exceptions import (
    EvidenceVaultError,
    OutOfScopeError,
    ScopeConfigurationError,
    VaptWorkbenchError,
)
from src.evidence.sanitizer import sanitize_value
from src.evidence.vault import ArtifactRecord, EvidenceVault, ManifestVerificationResult
from src.models.finding import Finding
from src.reporting.markdown_report import write_markdown_report
from src.rules.cookie_security import evaluate_cookie_security
from src.rules.security_headers import evaluate_security_headers
from src.scope.policy import load_scope_policy
from src.scope.scope_guard import AuthorizedHttpClient, ScopeGuard


@dataclass(frozen=True)
class AssessmentResult:
    """Summary of a completed CLI assessment run."""

    assessment_id: str
    target_url: str
    observation: HttpObservation
    findings: list[Finding]
    manifest_path: Path
    report_path: Path
    verification: ManifestVerificationResult
    advisory_path: Path | None = None
    advisory: AdvisoryReport | None = None


def run_assessment(
    *,
    target_url: str,
    scope_path: str | Path = Path("config/scope.example.yaml"),
    evidence_dir: str | Path = Path("evidence_store"),
    assessment_id: str | None = None,
    method: str = "GET",
    report_out: str | Path | None = None,
    session: requests.Session | None = None,
    with_advisor: bool = False,
    advisor_provider: AdvisorProvider | None = None,
) -> AssessmentResult:
    """Execute the full assessment pipeline for an authorized target URL."""
    policy = load_scope_policy(scope_path)
    scope_guard = ScopeGuard(policy)
    http_client = AuthorizedHttpClient(scope_guard, session=session)
    collector = HttpCollector(http_client)

    observation = collector.collect(target_url, method=method)

    findings: list[Finding] = []
    findings.extend(evaluate_security_headers(observation))
    findings.extend(evaluate_cookie_security(observation))

    vault = EvidenceVault(base_dir=evidence_dir, assessment_id=assessment_id)
    obs_record = vault.save_json("observation.json", observation)
    findings_record = vault.save_json(
        "findings.json",
        [finding.model_dump(mode="json") for finding in findings],
    )
    artifacts: list[ArtifactRecord] = [obs_record, findings_record]

    advisory: AdvisoryReport | None = None
    advisory_path: Path | None = None
    if with_advisor:
        sanitized_findings = [
            finding.model_copy(update={"evidence": sanitize_value(finding.evidence)})
            for finding in findings
        ]
        advisory = generate_advisory(
            assessment_id=vault.assessment_id,
            target_url=observation.final_url,
            findings=sanitized_findings,
            provider=advisor_provider,
        )
        advisory_record = vault.save_json("advisory.json", advisory)
        artifacts.append(advisory_record)
        advisory_path = vault.assessment_dir / "advisory.json"

    manifest_path = vault.write_manifest()
    verification = vault.verify_manifest()

    target_report_path = (
        Path(report_out)
        if report_out is not None
        else vault.assessment_dir / "report.md"
    )
    report_path = write_markdown_report(
        target_report_path,
        assessment_id=vault.assessment_id,
        target_url=observation.final_url,
        findings=findings,
        verification=verification,
        artifacts=artifacts,
        advisory=advisory,
    )

    return AssessmentResult(
        assessment_id=vault.assessment_id,
        target_url=observation.final_url,
        observation=observation,
        findings=findings,
        manifest_path=manifest_path,
        report_path=report_path,
        verification=verification,
        advisory_path=advisory_path,
        advisory=advisory,
    )


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser for the VAPT Evidence Workbench CLI."""
    parser = argparse.ArgumentParser(
        prog="python -m src.app",
        description="Run a scope-enforced passive HTTP security assessment and export evidence.",
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Authorized target URL (e.g. http://127.0.0.1:3000).",
    )
    parser.add_argument(
        "--scope",
        default="config/scope.example.yaml",
        help="Path to the YAML scope policy file (default: config/scope.example.yaml).",
    )
    parser.add_argument(
        "--evidence-dir",
        default="evidence_store",
        help="Base directory for the evidence vault (default: evidence_store).",
    )
    parser.add_argument(
        "--assessment-id",
        default=None,
        help="Optional explicit assessment identifier (auto-generated if omitted).",
    )
    parser.add_argument(
        "--method",
        default="GET",
        help="HTTP method to use for collection (default: GET).",
    )
    parser.add_argument(
        "--report-out",
        default=None,
        help="Optional output path for the Markdown report (default: <evidence-dir>/<assessment-id>/report.md).",
    )
    parser.add_argument(
        "--with-advisor",
        action="store_true",
        default=False,
        help="Run the optional advisory-only triage module and include advisory.json and report notes.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning a process exit code."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        result = run_assessment(
            target_url=args.target,
            scope_path=args.scope,
            evidence_dir=args.evidence_dir,
            assessment_id=args.assessment_id,
            method=args.method,
            report_out=args.report_out,
            with_advisor=args.with_advisor,
        )
    except (ScopeConfigurationError, OutOfScopeError) as exc:
        print(f"Scope error: {exc}", file=sys.stderr)
        return 2
    except EvidenceVaultError as exc:
        print(f"Evidence vault error: {exc}", file=sys.stderr)
        return 1
    except requests.RequestException as exc:
        print(f"HTTP collection failed: {exc}", file=sys.stderr)
        return 1
    except VaptWorkbenchError as exc:
        print(f"Workbench error: {exc}", file=sys.stderr)
        return 1

    print(f"Assessment ID: {result.assessment_id}")
    print(f"Target URL:    {result.target_url}")
    print(f"Findings:      {len(result.findings)}")
    print(f"Manifest:      {result.manifest_path}")
    print(f"Integrity:     {'PASS' if result.verification.valid else 'FAIL'}")
    print(f"Report:        {result.report_path}")
    return 0 if result.verification.valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
