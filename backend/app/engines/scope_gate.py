"""Deterministic Authorisation & Passive Scope Gate.

Enforces signed/configured target allowlist rules before any discovery collector runs.
Logs both permitted and blocked requests to the persistent audit trail.
"""

import ipaddress
import re
from dataclasses import dataclass
from typing import Optional

from ..db import list_allowlist, log_audit_event

DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


class ScopeViolationError(PermissionError):
    """Raised when a scan target is outside the authorised allowlist."""


@dataclass
class ScopeCheckResult:
    target_domain: str
    matched_root: str
    mode: str
    owner: str


def normalize_domain(raw: str) -> str:
    cleaned = raw.strip().lower()
    cleaned = re.sub(r"^https?://", "", cleaned)
    cleaned = cleaned.split("/")[0].split("?")[0].split("#")[0].split(":")[0].strip(".")
    return cleaned


def is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def validate_domain_format(raw: str) -> str:
    """Normalize a domain and strictly validate against DOMAIN_RE (rejects IPs, paths, whitespace)."""
    target = normalize_domain(raw)
    if not target or len(target) > 253 or is_ip_literal(target) or not DOMAIN_RE.match(target):
        raise ValueError(f"Malformed domain format: {raw!r}")
    return target


def is_private_or_reserved_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
        )
    except ValueError:
        return False


def enforce_scope(raw_target: str, action: str = "scan") -> ScopeCheckResult:
    try:
        target = validate_domain_format(raw_target)
    except ValueError:
        log_audit_event(raw_target or "<empty>", action, False, "Malformed domain format")
        raise ScopeViolationError(f"Invalid domain format: {raw_target!r}")

    allowlist = list_allowlist()
    matched: Optional[dict] = None
    for entry in allowlist:
        root = entry["domain"].lower()
        if target == root or target.endswith(f".{root}"):
            matched = entry
            break

    if not matched:
        reason = f"Target '{target}' is not in the authorised allowlist."
        log_audit_event(target, action, False, reason)
        raise ScopeViolationError(reason)

    log_audit_event(
        target,
        action,
        True,
        f"Authorised under allowlist root '{matched['domain']}' (mode={matched['mode']})",
    )
    return ScopeCheckResult(
        target_domain=target,
        matched_root=matched["domain"],
        mode=matched["mode"],
        owner=matched["owner"],
    )
