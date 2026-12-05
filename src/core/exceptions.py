"""Custom exceptions for VAPT Evidence Workbench."""

from src.core.enums import ScopeViolationReason


class VaptWorkbenchError(Exception):
    """Base exception for all workbench errors."""


class ScopeConfigurationError(VaptWorkbenchError):
    """Raised when a scope policy file cannot be loaded or fails validation."""


class EvidenceVaultError(VaptWorkbenchError):
    """Raised when an evidence vault operation fails or violates path safety."""


class OutOfScopeError(VaptWorkbenchError):
    """Raised when a target URL or redirect destination violates the scope policy."""

    def __init__(
        self,
        message: str,
        *,
        url: str,
        reason: ScopeViolationReason,
    ) -> None:
        super().__init__(message)
        self.url = url
        self.reason = reason
