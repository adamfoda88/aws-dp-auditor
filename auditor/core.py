"""Core: finding schema, check contract and the runner.

Every check extends :class:`BaseCheck`. The runner calls each check, turns what it yields into
:class:`Finding` objects, attaches framework controls and never lets one broken check stop the audit.
"""

from __future__ import annotations

import datetime as dt
import logging
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field

import yaml

log = logging.getLogger("auditor")

TOOL_VERSION = "0.3.0"
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


@dataclass
class Finding:
    """One result of one check on one resource."""

    id: str
    service: str
    resource: str
    check: str
    severity: str
    status: str  # PASS | FAIL
    frameworks: dict = field(default_factory=dict)  # {"PCI-DSS": ["3.5.1"], ...}
    remediation: str = ""
    evidence: dict = field(default_factory=dict)


class BaseCheck:
    """Subclass this, set the class attributes and implement :meth:`run`."""

    id: str = ""  # unique, UPPER_SNAKE_CASE, e.g. S3_BLOCK_PUBLIC_ACCESS
    service: str = ""  # e.g. S3
    severity: str = "MEDIUM"  # default severity of the check
    remediation: str = ""

    def run(self, session) -> Iterable[tuple]:
        """Yield ``(resource, passed, evidence)`` or ``(resource, passed, evidence, severity)``.

        The optional fourth item overrides the severity for that one finding (used when the severity
        comes from the data, for example a GuardDuty finding). Only read-only AWS calls are allowed.
        """
        raise NotImplementedError


def check_metadata(checks: list[BaseCheck]) -> dict[str, dict]:
    """Return ``{check_id: {service, severity, remediation}}`` for a list of checks."""
    return {
        c.id: {"service": c.service, "severity": c.severity, "remediation": c.remediation} for c in checks
    }


def load_mapping(path: str) -> dict:
    """Load and validate the check-to-control mapping file."""
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    if not isinstance(data, dict):
        raise ValueError("mapping file must contain a dictionary of check ids")
    for check_id, frameworks in data.items():
        if not isinstance(frameworks, dict):
            raise ValueError(f"mapping for {check_id}: expected framework -> list of controls")
        for fw, controls in frameworks.items():
            if not isinstance(controls, list) or not all(isinstance(c, str) for c in controls):
                raise ValueError(f"mapping for {check_id}/{fw}: controls must be a list of strings")
    return data


def run_checks(
    session, checks: list[BaseCheck], mapping: dict, account: str = "unknown", region: str | None = None
) -> dict:
    """Run every check and return ``{account, scanned_at, tool_version, findings, errors}``."""
    findings: list[dict] = []
    errors: list[dict] = []
    for chk in checks:
        count = 0
        try:
            for item in chk.run(session):
                resource, passed, evidence, *override = item
                severity = override[0] if override else chk.severity
                if severity not in SEVERITIES:
                    raise ValueError(f"invalid severity {severity!r} from {chk.id}")
                evidence = dict(evidence or {})
                if region:
                    evidence.setdefault("region", region)
                findings.append(
                    asdict(
                        Finding(
                            id=f"{chk.id}:{resource}",
                            service=chk.service,
                            resource=resource,
                            check=chk.id,
                            severity=severity,
                            status="PASS" if passed else "FAIL",
                            frameworks=mapping.get(chk.id, {}),
                            remediation=chk.remediation,
                            evidence=evidence,
                        )
                    )
                )
                count += 1
            log.debug("%s: %d result(s)", chk.id, count)
        except Exception as exc:  # one broken check must never stop the audit
            log.warning("%s failed: %s: %s", chk.id, type(exc).__name__, exc)
            errors.append(
                {
                    "check": chk.id,
                    "error": f"{type(exc).__name__}: {exc}",
                    **({"region": region} if region else {}),
                }
            )
    return {
        "account": account,
        "scanned_at": dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool_version": TOOL_VERSION,
        "findings": findings,
        "errors": errors,
    }
