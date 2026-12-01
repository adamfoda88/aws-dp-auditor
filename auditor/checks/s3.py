"""Week 1 - S3 checks (read-only). One class per check; add a new check = add a new class."""

import json

from botocore.exceptions import ClientError

from auditor.checks._util import error_code as _code
from auditor.core import BaseCheck
from auditor.policy import wildcard_statements

_LEGACY_REGIONS = {None: "us-east-1", "": "us-east-1", "EU": "eu-west-1"}


class S3Check(BaseCheck):
    service = "S3"

    def evaluate(self, s3, bucket: str):
        """Return (passed, evidence) for one bucket using a client in the bucket's own region."""
        raise NotImplementedError

    def run(self, session):
        home = session.client("s3")
        for b in home.list_buckets().get("Buckets", []):
            name = b["Name"]
            loc = home.get_bucket_location(Bucket=name).get("LocationConstraint")
            region = _LEGACY_REGIONS.get(loc, loc)
            s3 = session.client("s3", region_name=region)
            passed, evidence = self.evaluate(s3, name)
            evidence["region"] = region
            yield name, passed, evidence


class BlockPublicAccess(S3Check):
    id, severity = "S3_BLOCK_PUBLIC_ACCESS", "HIGH"
    remediation = "Enable all four Block Public Access settings on the bucket (or at account level)."

    def evaluate(self, s3, bucket):
        try:
            cfg = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
        except ClientError as e:
            if _code(e) == "NoSuchPublicAccessBlockConfiguration":
                return False, {"observed": "no Block Public Access configuration"}
            raise
        return all(cfg.values()) and len(cfg) == 4, {"observed": cfg}


class Versioning(S3Check):
    id, severity = "S3_VERSIONING_ENABLED", "MEDIUM"
    remediation = "Enable bucket versioning (and consider MFA Delete for critical buckets)."

    def evaluate(self, s3, bucket):
        status = s3.get_bucket_versioning(Bucket=bucket).get("Status", "Disabled")
        return status == "Enabled", {"observed": status}


class Encryption(S3Check):
    id, severity = "S3_ENCRYPTION_ENABLED", "HIGH"
    remediation = "Set default encryption to SSE-KMS with a customer-managed key (see Week 2 key design)."

    def evaluate(self, s3, bucket):
        try:
            rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
        except ClientError as e:
            if _code(e) == "ServerSideEncryptionConfigurationNotFoundError":
                return False, {"observed": "no default encryption"}
            raise
        algo = rules[0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] if rules else None
        return bool(rules), {"observed": algo, "uses_kms": algo in ("aws:kms", "aws:kms:dsse")}


class PolicyNoWildcardPrincipal(S3Check):
    id, severity = "S3_POLICY_NO_WILDCARD_PRINCIPAL", "CRITICAL"
    remediation = (
        "Remove Allow statements with Principal '*' "
        "(or restrict them with a Condition such as aws:PrincipalOrgID)."
    )

    def evaluate(self, s3, bucket):
        try:
            doc = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
        except ClientError as e:
            if _code(e) == "NoSuchBucketPolicy":
                return True, {"observed": "no bucket policy"}
            raise
        bad = wildcard_statements(doc)
        return not bad, {
            "observed": "wildcard principal" if bad else "no wildcard principal",
            "statements": bad,
        }


class Lifecycle(S3Check):
    id, severity = "S3_LIFECYCLE_CONFIGURED", "LOW"
    remediation = "Add a lifecycle rule (transition to cheaper storage / Glacier, expire old versions)."

    def evaluate(self, s3, bucket):
        try:
            rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket).get("Rules", [])
        except ClientError as e:
            if _code(e) == "NoSuchLifecycleConfiguration":
                return False, {"observed": "no lifecycle rules"}
            raise
        enabled = [r.get("ID", "?") for r in rules if r.get("Status") == "Enabled"]
        return bool(enabled), {"observed": f"{len(enabled)} enabled rule(s)", "rules": enabled}


class ClassificationTag(S3Check):
    """Every bucket should carry a data classification tag (Week 1 classification scheme)."""

    id, severity = "S3_CLASSIFICATION_TAG", "LOW"
    tag_key = "DataClassification"
    allowed = ("Public", "Internal", "Confidential", "Restricted")
    remediation = "Tag the bucket DataClassification = Public | Internal | Confidential | Restricted."

    def evaluate(self, s3, bucket):
        try:
            tags = {t["Key"]: t["Value"] for t in s3.get_bucket_tagging(Bucket=bucket)["TagSet"]}
        except ClientError as e:
            if _code(e) == "NoSuchTagSet":
                return False, {"observed": "no tags"}
            raise
        value = tags.get(self.tag_key)
        return value in self.allowed, {
            "observed": value or f"no {self.tag_key} tag",
            "allowed": list(self.allowed),
        }


class PolicyRequireTls(S3Check):
    """Require an explicit deny for insecure transport in every bucket policy."""

    id, severity = "S3_POLICY_REQUIRE_TLS", "HIGH"
    remediation = "Add a bucket-policy Deny for s3:* when aws:SecureTransport is false."

    def evaluate(self, s3, bucket):
        try:
            doc = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
        except ClientError as e:
            if _code(e) == "NoSuchBucketPolicy":
                return False, {"observed": "no bucket policy; HTTPS-only enforcement not confirmed"}
            raise
        statements = doc.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        protected = []
        for statement in statements:
            if statement.get("Effect") != "Deny":
                continue
            condition = statement.get("Condition", {})
            for operator, values in condition.items():
                if operator.lower() != "bool":
                    continue
                for key, value in values.items():
                    if key.lower() == "aws:securetransport" and str(value).lower() == "false":
                        protected.append(statement.get("Sid", "DenyInsecureTransport"))
        return bool(protected), {
            "observed": "HTTPS-only deny found" if protected else "no aws:SecureTransport deny",
            "statements": protected,
        }


S3_CHECKS = [
    BlockPublicAccess(),
    Versioning(),
    Encryption(),
    PolicyNoWildcardPrincipal(),
    PolicyRequireTls(),
    Lifecycle(),
    ClassificationTag(),
]
