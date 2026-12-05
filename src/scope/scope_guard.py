"""Scope validation and redirect-safe HTTP client for authorized targets."""

from typing import Any
from urllib.parse import urljoin, urlsplit

import requests

from src.core.enums import ScopeViolationReason
from src.core.exceptions import OutOfScopeError
from src.scope.policy import ScopePolicy

# Standard default ports used when a URL omits an explicit :<port>.
_DEFAULT_PORTS: dict[str, int] = {
    "http": 80,
    "https": 443,
}

# HTTP status codes that trigger a Location-based redirect.
_REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})


class ScopeGuard:
    """Validates URLs against an immutable ScopePolicy (default-deny)."""

    def __init__(self, policy: ScopePolicy) -> None:
        self.policy = policy

    def validate_url(self, url: str) -> str:
        """Verify that a URL is well-formed and explicitly permitted by the policy.

        Args:
            url: Target URL string to validate.

        Returns:
            The validated URL string.

        Raises:
            OutOfScopeError: If the URL fails any scope or safety check.
        """
        if not isinstance(url, str) or not url.strip():
            raise OutOfScopeError(
                "Target URL must be a non-empty string.",
                url=str(url),
                reason=ScopeViolationReason.INVALID_URL,
            )

        try:
            parsed = urlsplit(url)
        except ValueError as exc:
            raise OutOfScopeError(
                f"Malformed URL: {url}",
                url=url,
                reason=ScopeViolationReason.INVALID_URL,
            ) from exc

        scheme = parsed.scheme.lower()
        if not scheme or scheme not in self.policy.allowed_schemes:
            raise OutOfScopeError(
                f"Scheme {scheme!r} is not allowed for URL: {url}",
                url=url,
                reason=ScopeViolationReason.UNSUPPORTED_SCHEME,
            )

        # Reject embedded userinfo (e.g., http://user:pass@localhost:8000) to prevent
        # credential leakage and parser-confusion attacks.
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            raise OutOfScopeError(
                f"Embedded URL credentials are not allowed: {url}",
                url=url,
                reason=ScopeViolationReason.EMBEDDED_CREDENTIALS,
            )

        hostname = parsed.hostname
        if not hostname:
            raise OutOfScopeError(
                f"URL is missing a hostname: {url}",
                url=url,
                reason=ScopeViolationReason.INVALID_URL,
            )

        if hostname.lower() not in self.policy.allowed_hosts:
            raise OutOfScopeError(
                f"Host {hostname!r} is outside the authorized scope: {url}",
                url=url,
                reason=ScopeViolationReason.HOST_NOT_ALLOWED,
            )

        try:
            explicit_port = parsed.port
        except ValueError as exc:
            raise OutOfScopeError(
                f"Invalid port in URL: {url}",
                url=url,
                reason=ScopeViolationReason.INVALID_URL,
            ) from exc

        effective_port = explicit_port if explicit_port is not None else _DEFAULT_PORTS.get(scheme)
        if effective_port is None or effective_port not in self.policy.allowed_ports:
            raise OutOfScopeError(
                f"Port {effective_port!r} is outside the authorized scope: {url}",
                url=url,
                reason=ScopeViolationReason.PORT_NOT_ALLOWED,
            )

        return url


class AuthorizedHttpClient:
    """HTTP client wrapper that enforces ScopeGuard on every request and redirect hop."""

    def __init__(
        self,
        scope_guard: ScopeGuard,
        session: requests.Session | None = None,
    ) -> None:
        self.scope_guard = scope_guard
        self.session = session if session is not None else requests.Session()

    def request(self, method: str, url: str, **kwargs: Any) -> requests.Response:
        """Send an HTTP request after validating the target and every redirect hop.

        Automatic redirects in `requests` are always disabled so each `Location`
        target can be resolved and revalidated against ScopeGuard before following.
        """
        current_url = self.scope_guard.validate_url(url)
        current_method = method.upper()

        # Never allow requests to follow redirects behind ScopeGuard's back.
        request_kwargs = dict(kwargs)
        request_kwargs.pop("allow_redirects", None)
        timeout = request_kwargs.pop("timeout", self.scope_guard.policy.timeout_seconds)

        redirects_followed = 0

        while True:
            response = self.session.request(
                current_method,
                current_url,
                allow_redirects=False,
                timeout=timeout,
                **request_kwargs,
            )

            if response.status_code not in _REDIRECT_STATUS_CODES:
                return response

            location = response.headers.get("Location")
            response.close()

            if redirects_followed >= self.scope_guard.policy.max_redirects:
                raise OutOfScopeError(
                    f"Redirect limit ({self.scope_guard.policy.max_redirects}) exceeded.",
                    url=current_url,
                    reason=ScopeViolationReason.REDIRECT_LIMIT_EXCEEDED,
                )

            if not location or not location.strip():
                raise OutOfScopeError(
                    f"Redirect response ({response.status_code}) missing Location header.",
                    url=current_url,
                    reason=ScopeViolationReason.MISSING_REDIRECT_LOCATION,
                )

            # Resolve relative redirects (e.g., '/dashboard') against the current URL,
            # then validate the resolved target before making the next request.
            next_url = urljoin(current_url, location.strip())
            self.scope_guard.validate_url(next_url)

            # Match standard HTTP redirect method semantics:
            # 303 always becomes GET; 301/302 convert POST to GET; 307/308 preserve method.
            if response.status_code == 303 or (
                response.status_code in (301, 302) and current_method == "POST"
            ):
                current_method = "GET"
                request_kwargs.pop("data", None)
                request_kwargs.pop("json", None)

            current_url = next_url
            redirects_followed += 1

    def get(self, url: str, **kwargs: Any) -> requests.Response:
        """Send an authorized HTTP GET request."""
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> requests.Response:
        """Send an authorized HTTP POST request."""
        return self.request("POST", url, **kwargs)

    def put(self, url: str, **kwargs: Any) -> requests.Response:
        """Send an authorized HTTP PUT request."""
        return self.request("PUT", url, **kwargs)

    def patch(self, url: str, **kwargs: Any) -> requests.Response:
        """Send an authorized HTTP PATCH request."""
        return self.request("PATCH", url, **kwargs)

    def delete(self, url: str, **kwargs: Any) -> requests.Response:
        """Send an authorized HTTP DELETE request."""
        return self.request("DELETE", url, **kwargs)

    def head(self, url: str, **kwargs: Any) -> requests.Response:
        """Send an authorized HTTP HEAD request."""
        return self.request("HEAD", url, **kwargs)

    def options(self, url: str, **kwargs: Any) -> requests.Response:
        """Send an authorized HTTP OPTIONS request."""
        return self.request("OPTIONS", url, **kwargs)
