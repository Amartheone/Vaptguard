"""Load and validate YAML scope policy files into an immutable ScopePolicy."""

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from src.core.enums import ScopeDecision
from src.core.exceptions import ScopeConfigurationError


@dataclass(frozen=True)
class ScopePolicy:
    """Immutable representation of an authorized target scope policy."""

    default_action: ScopeDecision
    allowed_schemes: frozenset[str]
    allowed_hosts: frozenset[str]
    allowed_ports: frozenset[int]
    max_redirects: int
    timeout_seconds: float


def _parse_str_set(raw: Any, field_name: str) -> frozenset[str]:
    """Validate and normalize a list of non-empty strings to lowercase."""
    if not isinstance(raw, list) or not raw:
        raise ScopeConfigurationError(f"'{field_name}' must be a non-empty list of strings.")

    normalized: set[str] = set()
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise ScopeConfigurationError(f"All entries in '{field_name}' must be non-empty strings.")
        normalized.add(item.strip().lower())
    return frozenset(normalized)


def _parse_port_set(raw: Any) -> frozenset[int]:
    """Validate a list of TCP port numbers (1..65535)."""
    if not isinstance(raw, list) or not raw:
        raise ScopeConfigurationError("'allowed_ports' must be a non-empty list of integers.")

    ports: set[int] = set()
    for item in raw:
        # Reject bools explicitly because bool subclasses int in Python.
        if isinstance(item, bool) or not isinstance(item, int) or not (1 <= item <= 65535):
            raise ScopeConfigurationError(
                f"Invalid port {item!r} in 'allowed_ports'; expected integer between 1 and 65535."
            )
        ports.add(item)
    return frozenset(ports)


def load_scope_policy(path: str | Path) -> ScopePolicy:
    """Load and validate a ScopePolicy from a YAML file.

    Args:
        path: Path to the YAML scope configuration file.

    Returns:
        A validated, immutable ScopePolicy instance.

    Raises:
        ScopeConfigurationError: If the file is missing, unreadable, or invalid.
    """
    policy_path = Path(path)
    if not policy_path.is_file():
        raise ScopeConfigurationError(f"Scope policy file not found: {policy_path}")

    try:
        raw_text = policy_path.read_text(encoding="utf-8")
        data = yaml.safe_load(raw_text)
    except (OSError, yaml.YAMLError) as exc:
        raise ScopeConfigurationError(f"Failed to parse scope policy '{policy_path}': {exc}") from exc

    if not isinstance(data, dict):
        raise ScopeConfigurationError(f"Scope policy '{policy_path}' must be a YAML mapping.")

    raw_default = data.get("default_action", ScopeDecision.DENY.value)
    if not isinstance(raw_default, str):
        raise ScopeConfigurationError("'default_action' must be 'deny' or 'allow'.")
    try:
        default_action = ScopeDecision(raw_default.strip().lower())
    except ValueError as exc:
        raise ScopeConfigurationError(
            f"Unsupported 'default_action' value: {raw_default!r}. Expected 'deny' or 'allow'."
        ) from exc

    allowed_schemes = _parse_str_set(data.get("allowed_schemes"), "allowed_schemes")
    allowed_hosts = _parse_str_set(data.get("allowed_hosts"), "allowed_hosts")
    allowed_ports = _parse_port_set(data.get("allowed_ports"))

    max_redirects = data.get("max_redirects")
    if isinstance(max_redirects, bool) or not isinstance(max_redirects, int) or max_redirects < 0:
        raise ScopeConfigurationError("'max_redirects' must be a non-negative integer.")

    timeout_seconds = data.get("timeout_seconds")
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or timeout_seconds <= 0
    ):
        raise ScopeConfigurationError("'timeout_seconds' must be a positive number.")

    return ScopePolicy(
        default_action=default_action,
        allowed_schemes=allowed_schemes,
        allowed_hosts=allowed_hosts,
        allowed_ports=allowed_ports,
        max_redirects=max_redirects,
        timeout_seconds=float(timeout_seconds),
    )
