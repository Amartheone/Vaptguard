"""Core enumerations for scope validation and enforcement."""

from enum import Enum


class ScopeDecision(str, Enum):
    """Default policy decision when a target is evaluated against scope rules."""

    ALLOW = "allow"
    DENY = "deny"


class ScopeViolationReason(str, Enum):
    """Structured reason codes explaining why a URL was blocked by ScopeGuard."""

    INVALID_URL = "invalid_url"
    UNSUPPORTED_SCHEME = "unsupported_scheme"
    EMBEDDED_CREDENTIALS = "embedded_credentials"
    HOST_NOT_ALLOWED = "host_not_allowed"
    PORT_NOT_ALLOWED = "port_not_allowed"
    REDIRECT_LIMIT_EXCEEDED = "redirect_limit_exceeded"
    MISSING_REDIRECT_LOCATION = "missing_redirect_location"


class Severity(str, Enum):
    """Normalized finding severity levels."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Confidence(str, Enum):
    """Confidence level in a deterministic rule or collector observation."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
