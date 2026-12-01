"""Week 2 - KMS checks (read-only). Keys are regional: the session region is audited."""

from __future__ import annotations

import json

from auditor.checks._util import pages, region_of
from auditor.core import BaseCheck
from auditor.policy import wildcard_statements


def _aliases(kms) -> dict[str, list[str]]:
    """Map key id -> alias names."""
    out: dict[str, list[str]] = {}
    for page in pages(kms, "list_aliases"):
        for alias in page["Aliases"]:
            if alias.get("TargetKeyId"):
                out.setdefault(alias["TargetKeyId"], []).append(alias["AliasName"])
    return out


def customer_keys(kms):
    """Yield metadata of enabled, customer-managed symmetric encryption keys created by KMS itself.

    Keys with an ``alias/aws/...`` alias belong to AWS services (AWS managed) and are skipped.
    """
    aliases = _aliases(kms)
    for page in pages(kms, "list_keys"):
        for key in page["Keys"]:
            meta = kms.describe_key(KeyId=key["KeyId"])["KeyMetadata"]
            names = aliases.get(meta["KeyId"], [])
            if any(n.startswith("alias/aws/") for n in names):
                continue
            if (
                meta.get("KeyManager") == "CUSTOMER"
                and meta.get("KeyState") == "Enabled"
                and meta.get("KeyUsage", "ENCRYPT_DECRYPT") == "ENCRYPT_DECRYPT"
                and meta.get("Origin", "AWS_KMS") == "AWS_KMS"
            ):
                meta["Aliases"] = names
                yield meta


class KeyRotation(BaseCheck):
    id, service, severity = "KMS_ROTATION_ENABLED", "KMS", "MEDIUM"
    remediation = "Enable automatic rotation on the customer-managed key."

    def run(self, session):
        kms = session.client("kms")
        for meta in customer_keys(kms):
            if meta.get("KeySpec", "SYMMETRIC_DEFAULT") != "SYMMETRIC_DEFAULT":
                continue  # rotation is only supported for symmetric keys
            enabled = kms.get_key_rotation_status(KeyId=meta["KeyId"])["KeyRotationEnabled"]
            yield (
                meta["KeyId"],
                enabled,
                {
                    "observed": enabled,
                    "arn": meta["Arn"],
                    "aliases": meta["Aliases"],
                    "region": region_of(session),
                },
            )


class KeyPolicyNoWildcard(BaseCheck):
    id, service, severity = "KMS_POLICY_NO_WILDCARD", "KMS", "HIGH"
    remediation = (
        "Remove Allow statements for Principal '*' from the key policy (or add a restricting Condition)."
    )

    def run(self, session):
        kms = session.client("kms")
        for meta in customer_keys(kms):
            doc = json.loads(kms.get_key_policy(KeyId=meta["KeyId"], PolicyName="default")["Policy"])
            bad = wildcard_statements(doc)
            yield (
                meta["KeyId"],
                not bad,
                {
                    "observed": "wildcard principal" if bad else "no wildcard principal",
                    "statements": bad,
                    "arn": meta["Arn"],
                    "aliases": meta["Aliases"],
                    "region": region_of(session),
                },
            )


KMS_CHECKS = [KeyRotation(), KeyPolicyNoWildcard()]
