"""Unit tests for evidence sanitization."""

from src.collectors.http_collector import HttpObservation
from src.evidence.sanitizer import (
    REDACTED,
    sanitize_set_cookie,
    sanitize_text,
    sanitize_value,
)


def test_sanitize_authorization_headers_and_bearer_tokens() -> None:
    payload = {
        "headers": {
            "Authorization": "Bearer super.secret.jwt",
            "Proxy-Authorization": "Basic dXNlcjpwYXNz",
            "Content-Type": "application/json",
        },
        "body_preview": "Token is Bearer my-secret-token-123 and Authorization: Basic xyz",
    }

    sanitized = sanitize_value(payload)

    assert sanitized["headers"]["Authorization"] == REDACTED
    assert sanitized["headers"]["Proxy-Authorization"] == REDACTED
    assert sanitized["headers"]["Content-Type"] == "application/json"
    assert "super.secret.jwt" not in str(sanitized)
    assert "dXNlcjpwYXNz" not in str(sanitized)
    assert "my-secret-token-123" not in sanitized["body_preview"]
    assert f"Bearer {REDACTED}" in sanitized["body_preview"]


def test_sanitize_set_cookie_preserves_attributes_and_redacts_value() -> None:
    raw = "session_id=s3cr3tValue123; Path=/; HttpOnly; Secure; SameSite=Lax"
    sanitized = sanitize_set_cookie(raw)

    assert sanitized == f"session_id={REDACTED}; Path=/; HttpOnly; Secure; SameSite=Lax"
    assert "s3cr3tValue123" not in sanitized


def test_sanitize_http_observation_redacts_headers_cookies_and_api_keys() -> None:
    observation = HttpObservation(
        target_url="http://127.0.0.1:3000/login",
        final_url="http://127.0.0.1:3000/login",
        scheme="http",
        host="127.0.0.1",
        port=3000,
        path="/login",
        status_code=200,
        headers={
            "Authorization": "Bearer topsecret-jwt",
            "Set-Cookie": "sid=cookieSecret99; HttpOnly",
            "X-API-Key": "my-api-key-value",
            "Server": "Werkzeug/3.0",
        },
        set_cookie_headers=[
            "sid=cookieSecret99; HttpOnly",
            "csrf=csrfSecret88; SameSite=Strict",
        ],
        body_preview='{"api_key": "inline-secret-key", "token": "sk-test1234567890abcdef"}',
        body_truncated=False,
    )

    sanitized = sanitize_value(observation)

    assert sanitized["headers"]["Authorization"] == REDACTED
    assert sanitized["headers"]["Set-Cookie"] == f"sid={REDACTED}; HttpOnly"
    assert sanitized["headers"]["X-API-Key"] == REDACTED
    assert sanitized["headers"]["Server"] == "Werkzeug/3.0"
    assert sanitized["set_cookie_headers"] == [
        f"sid={REDACTED}; HttpOnly",
        f"csrf={REDACTED}; SameSite=Strict",
    ]
    assert "topsecret-jwt" not in str(sanitized)
    assert "cookieSecret99" not in str(sanitized)
    assert "csrfSecret88" not in str(sanitized)
    assert "my-api-key-value" not in str(sanitized)
    assert "inline-secret-key" not in sanitized["body_preview"]
    assert "sk-test1234567890abcdef" not in sanitized["body_preview"]


def test_sanitize_text_redacts_multiline_headers_and_known_key_prefixes() -> None:
    raw_text = (
        "Authorization: Bearer abc.def.ghi\n"
        "Set-Cookie: auth=secretVal; Path=/; HttpOnly\n"
        "X-API-Key: key_12345\n"
        "aws=AKIAIOSFODNN7EXAMPLE\n"
        "google=AIzaSyDummyKeyValue1234567890\n"
        "github=ghp_1234567890abcdefghij123456\n"
    )

    cleaned = sanitize_text(raw_text)

    for secret in (
        "abc.def.ghi",
        "secretVal",
        "key_12345",
        "AKIAIOSFODNN7EXAMPLE",
        "AIzaSyDummyKeyValue1234567890",
        "ghp_1234567890abcdefghij123456",
    ):
        assert secret not in cleaned

    assert f"Set-Cookie: auth={REDACTED}; Path=/; HttpOnly" in cleaned
