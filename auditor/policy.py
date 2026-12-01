"""Helpers for reading IAM-style resource policies (bucket policies, key policies)."""

from __future__ import annotations


def is_wildcard_allow(stmt: dict) -> bool:
    """True for an Allow statement open to everyone (Principal "*") without a Condition."""
    if stmt.get("Effect") != "Allow" or stmt.get("Condition"):
        return False
    principal = stmt.get("Principal")
    if principal == "*":
        return True
    if isinstance(principal, dict):
        aws = principal.get("AWS")
        return aws == "*" or (isinstance(aws, list) and "*" in aws)
    return False


def wildcard_statements(policy: dict) -> list[str]:
    """Return the Sid (or position) of every statement that allows everyone."""
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    return [s.get("Sid", f"#{i}") for i, s in enumerate(statements) if is_wildcard_allow(s)]
