"""HTTP collector that gathers response metadata via AuthorizedHttpClient."""

from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field

from src.scope.scope_guard import AuthorizedHttpClient

_DEFAULT_PORTS: dict[str, int] = {
    "http": 80,
    "https": 443,
}


class HttpObservation(BaseModel):
    """Raw HTTP observation collected from an authorized target.

    Collectors only record facts (status, headers, cookies, bounded preview)
    and never assign severity or persist data.
    """

    model_config = ConfigDict(frozen=True)

    target_url: str
    final_url: str
    scheme: str
    host: str
    port: int
    path: str
    status_code: int
    headers: dict[str, str] = Field(default_factory=dict)
    set_cookie_headers: list[str] = Field(default_factory=list)
    body_preview: str = ""
    body_truncated: bool = False


def _extract_set_cookie_headers(response: object) -> list[str]:
    """Extract all Set-Cookie header values from a requests-like response."""
    raw = getattr(response, "raw", None)
    raw_headers = getattr(raw, "headers", None)
    if raw_headers is not None and hasattr(raw_headers, "getlist"):
        cookies = raw_headers.getlist("Set-Cookie")
        if cookies:
            return [str(c) for c in cookies if str(c).strip()]

    headers = getattr(response, "headers", {}) or {}
    for key, value in headers.items():
        if str(key).lower() == "set-cookie" and value:
            return [str(value)]
    return []


def _extract_body_preview(response: object, max_preview_chars: int) -> tuple[str, bool]:
    """Return a bounded text preview of the response body and whether it was truncated."""
    text = getattr(response, "text", None)
    if not isinstance(text, str):
        content = getattr(response, "content", b"")
        if isinstance(content, (bytes, bytearray)):
            text = bytes(content).decode("utf-8", errors="replace")
        else:
            text = ""

    if len(text) > max_preview_chars:
        return text[:max_preview_chars], True
    return text, False


class HttpCollector:
    """Collects HTTP status, headers, Set-Cookie headers, and a bounded body preview."""

    def __init__(
        self,
        http_client: AuthorizedHttpClient,
        *,
        max_preview_chars: int = 2048,
    ) -> None:
        if max_preview_chars < 0:
            raise ValueError("max_preview_chars must be non-negative.")
        self.http_client = http_client
        self.max_preview_chars = max_preview_chars

    def collect(self, url: str, *, method: str = "GET") -> HttpObservation:
        """Fetch an authorized URL and return an HttpObservation."""
        response = self.http_client.request(method, url)
        try:
            final_url = getattr(response, "url", None) or url
            parsed = urlsplit(final_url)
            scheme = parsed.scheme.lower()
            host = (parsed.hostname or "").lower()
            port = parsed.port if parsed.port is not None else _DEFAULT_PORTS.get(scheme, 80)
            path = parsed.path or "/"

            raw_headers = getattr(response, "headers", {}) or {}
            headers = {str(k): str(v) for k, v in raw_headers.items()}
            set_cookie_headers = _extract_set_cookie_headers(response)
            body_preview, body_truncated = _extract_body_preview(
                response, self.max_preview_chars
            )

            return HttpObservation(
                target_url=url,
                final_url=final_url,
                scheme=scheme,
                host=host,
                port=port,
                path=path,
                status_code=int(response.status_code),
                headers=headers,
                set_cookie_headers=set_cookie_headers,
                body_preview=body_preview,
                body_truncated=body_truncated,
            )
        finally:
            close_fn = getattr(response, "close", None)
            if callable(close_fn):
                close_fn()
