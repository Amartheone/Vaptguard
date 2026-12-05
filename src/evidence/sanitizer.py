"""Evidence sanitization utilities to redact secrets before persistence."""

import re
from typing import Any

from pydantic import BaseModel

REDACTED = "[REDACTED]"

_AUTH_HEADER_KEYS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
    }
)

_SET_COOKIE_KEYS: frozenset[str] = frozenset(
    {
        "set-cookie",
        "set_cookie",
        "set_cookie_headers",
    }
)

_COOKIE_HEADER_KEYS: frozenset[str] = frozenset(
    {
        "cookie",
    }
)

_SENSITIVE_KEY_NAMES: frozenset[str] = frozenset(
    {
        "api_key",
        "apikey",
        "x_api_key",
        "x_auth_token",
        "x_access_token",
        "access_token",
        "refresh_token",
        "id_token",
        "client_secret",
        "secret_key",
        "private_key",
        "x_amz_security_token",
        "x_functions_key",
    }
)

_AUTH_LINE_RE = re.compile(
    r"(?im)^([ \t]*(?:proxy-)?authorization[ \t]*:[ \t]*)(.+)$"
)
_SET_COOKIE_LINE_RE = re.compile(
    r"(?im)^([ \t]*set-cookie[ \t]*:[ \t]*)(.+)$"
)
_BEARER_TOKEN_RE = re.compile(
    r"(?i)\b(bearer)\s+([A-Za-z0-9\-._~+/]+=*)"
)
_API_KEY_ASSIGN_RE = re.compile(
    r"(?i)(?:[\"'])?\b((?:x[-_])?api[-_]?key|access[-_]?token|secret[-_]?key|client[-_]?secret|x[-_]auth[-_]token)\b(?:[\"'])?"
    r"(\s*[:=]\s*)"
    r"(?:\"[^\"]*\"|'[^']*'|[^\s,;&]+)"
)
_KNOWN_TOKEN_PREFIX_RE = re.compile(
    r"\b(?:"
    r"sk-[A-Za-z0-9_-]{16,}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|xox[baprs]-[0-9A-Za-z-]{10,}"
    r")\b"
)


def _normalize_key(key: str) -> str:
    """Normalize a dictionary or header key for case-insensitive matching."""
    return key.strip().lower().replace("-", "_")


def sanitize_set_cookie(header_value: str) -> str:
    """Redact the cookie value in a Set-Cookie header while preserving attributes."""
    if not isinstance(header_value, str):
        return REDACTED

    parts = [part.strip() for part in header_value.split(";") if part.strip()]
    if not parts or "=" not in parts[0]:
        return REDACTED

    cookie_name, _ = parts[0].split("=", 1)
    cookie_name = cookie_name.strip()
    if not cookie_name:
        return REDACTED

    sanitized_first = f"{cookie_name}={REDACTED}"
    if len(parts) == 1:
        return sanitized_first
    return "; ".join([sanitized_first, *parts[1:]])


def sanitize_cookie_header(header_value: str) -> str:
    """Redact all cookie values in a Cookie request header."""
    if not isinstance(header_value, str):
        return REDACTED

    parts = [part.strip() for part in header_value.split(";") if part.strip()]
    if not parts:
        return REDACTED

    redacted_parts: list[str] = []
    for part in parts:
        if "=" in part:
            name, _ = part.split("=", 1)
            name = name.strip()
            redacted_parts.append(f"{name}={REDACTED}" if name else REDACTED)
        else:
            redacted_parts.append(REDACTED)
    return "; ".join(redacted_parts)


def sanitize_text(text: str) -> str:
    """Redact Authorization headers, Set-Cookie values, bearer tokens, and API keys from text."""
    if not text:
        return text

    result = _AUTH_LINE_RE.sub(rf"\1{REDACTED}", text)
    result = _SET_COOKIE_LINE_RE.sub(
        lambda m: f"{m.group(1)}{sanitize_set_cookie(m.group(2))}",
        result,
    )
    result = _BEARER_TOKEN_RE.sub(rf"\1 {REDACTED}", result)
    result = _API_KEY_ASSIGN_RE.sub(rf"\1\2{REDACTED}", result)
    result = _KNOWN_TOKEN_PREFIX_RE.sub(REDACTED, result)
    return result


def sanitize_value(value: Any, *, key_name: str | None = None) -> Any:
    """Recursively sanitize evidence values (dicts, lists, models, and strings)."""
    if isinstance(value, BaseModel):
        value = value.model_dump(mode="json")

    if key_name is not None:
        lower_key = key_name.strip().lower()
        norm_key = _normalize_key(key_name)

        if lower_key in _AUTH_HEADER_KEYS or norm_key in _SENSITIVE_KEY_NAMES:
            return REDACTED

        if lower_key in _SET_COOKIE_KEYS:
            if isinstance(value, str):
                return sanitize_set_cookie(value)
            if isinstance(value, list):
                return [sanitize_set_cookie(str(item)) for item in value]
            return REDACTED

        if lower_key in _COOKIE_HEADER_KEYS:
            if isinstance(value, str):
                return sanitize_cookie_header(value)
            return REDACTED

    if isinstance(value, dict):
        return {
            str(k): sanitize_value(v, key_name=str(k))
            for k, v in value.items()
        }

    if isinstance(value, list):
        return [sanitize_value(item) for item in value]

    if isinstance(value, tuple):
        return [sanitize_value(item) for item in value]

    if isinstance(value, str):
        return sanitize_text(value)

    return value
