"""Deterministic rules for Set-Cookie security attributes."""

from dataclasses import dataclass

from src.collectors.http_collector import HttpObservation
from src.core.enums import Confidence, Severity
from src.models.finding import Finding


@dataclass(frozen=True)
class _ParsedCookie:
    """Minimal representation of a Set-Cookie header without exposing its value."""

    name: str
    has_httponly: bool
    has_secure: bool
    samesite_value: str | None


def _parse_set_cookie(raw_header: str) -> _ParsedCookie | None:
    """Parse cookie name and security attributes from a Set-Cookie header."""
    parts = [part.strip() for part in raw_header.split(";") if part.strip()]
    if not parts or "=" not in parts[0]:
        return None

    cookie_name = parts[0].split("=", 1)[0].strip()
    if not cookie_name:
        return None

    has_httponly = False
    has_secure = False
    samesite_value: str | None = None

    for attr in parts[1:]:
        lower_attr = attr.lower()
        if lower_attr == "httponly":
            has_httponly = True
        elif lower_attr == "secure":
            has_secure = True
        elif lower_attr.startswith("samesite="):
            value = attr.split("=", 1)[1].strip().lower()
            if value:
                samesite_value = value

    return _ParsedCookie(
        name=cookie_name,
        has_httponly=has_httponly,
        has_secure=has_secure,
        samesite_value=samesite_value,
    )


def evaluate_cookie_security(observation: HttpObservation) -> list[Finding]:
    """Evaluate Set-Cookie headers for missing HttpOnly, Secure (HTTPS), and SameSite."""
    findings: list[Finding] = []

    for raw_cookie in observation.set_cookie_headers:
        cookie = _parse_set_cookie(raw_cookie)
        if cookie is None:
            continue

        if not cookie.has_httponly:
            findings.append(
                Finding(
                    rule_id="COOKIE-HTTPONLY-MISSING",
                    title=f"Cookie '{cookie.name}' Missing HttpOnly Attribute",
                    description=(
                        f"The cookie '{cookie.name}' is set without the HttpOnly flag, "
                        "allowing client-side scripts to read it via document.cookie."
                    ),
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    target_url=observation.final_url,
                    scheme=observation.scheme,
                    host=observation.host,
                    port=observation.port,
                    path=observation.path,
                    cwe_ids=["CWE-1004"],
                    remediation=(
                        f"Add the 'HttpOnly' attribute to the '{cookie.name}' Set-Cookie header "
                        "unless client-side JavaScript explicitly requires access."
                    ),
                    evidence={"cookie_name": cookie.name, "missing_attribute": "HttpOnly"},
                )
            )

        if observation.scheme == "https" and not cookie.has_secure:
            findings.append(
                Finding(
                    rule_id="COOKIE-SECURE-MISSING",
                    title=f"Cookie '{cookie.name}' Missing Secure Attribute on HTTPS",
                    description=(
                        f"The cookie '{cookie.name}' was issued over HTTPS without the Secure flag, "
                        "risking transmission over unencrypted HTTP connections."
                    ),
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    target_url=observation.final_url,
                    scheme=observation.scheme,
                    host=observation.host,
                    port=observation.port,
                    path=observation.path,
                    cwe_ids=["CWE-614"],
                    remediation=f"Add the 'Secure' attribute to the '{cookie.name}' Set-Cookie header.",
                    evidence={
                        "cookie_name": cookie.name,
                        "scheme": observation.scheme,
                        "missing_attribute": "Secure",
                    },
                )
            )

        if cookie.samesite_value not in {"strict", "lax", "none"}:
            findings.append(
                Finding(
                    rule_id="COOKIE-SAMESITE-MISSING",
                    title=f"Cookie '{cookie.name}' Missing SameSite Attribute",
                    description=(
                        f"The cookie '{cookie.name}' does not specify a valid SameSite attribute "
                        "(Lax, Strict, or None), weakening CSRF defense-in-depth."
                    ),
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    target_url=observation.final_url,
                    scheme=observation.scheme,
                    host=observation.host,
                    port=observation.port,
                    path=observation.path,
                    cwe_ids=["CWE-1275"],
                    remediation=(
                        f"Set 'SameSite=Lax' or 'SameSite=Strict' on the '{cookie.name}' cookie "
                        "(or 'SameSite=None; Secure' if cross-site delivery is required)."
                    ),
                    evidence={
                        "cookie_name": cookie.name,
                        "observed_samesite": cookie.samesite_value,
                        "missing_attribute": "SameSite",
                    },
                )
            )

    return findings
