"""Week 2 - encryption at rest for RDS, DynamoDB and EBS (read-only, regional)."""

from __future__ import annotations

from auditor.checks._util import pages, region_of
from auditor.core import BaseCheck


class RdsEncrypted(BaseCheck):
    id, service, severity = "RDS_ENCRYPTED", "RDS", "HIGH"
    remediation = "Snapshot the instance, copy the snapshot with encryption enabled and restore from it."

    def run(self, session):
        rds = session.client("rds")
        for page in pages(rds, "describe_db_instances"):
            for db in page["DBInstances"]:
                enc = bool(db.get("StorageEncrypted"))
                yield (
                    db["DBInstanceIdentifier"],
                    enc,
                    {
                        "observed": enc,
                        "engine": db.get("Engine"),
                        "kms_key": db.get("KmsKeyId"),
                        "region": region_of(session),
                    },
                )


class DynamoDbKmsEncryption(BaseCheck):
    id, service, severity = "DYNAMODB_KMS_ENCRYPTION", "DynamoDB", "MEDIUM"
    remediation = "Switch the table to KMS encryption (AWS managed or, better, a customer-managed key)."

    def run(self, session):
        ddb = session.client("dynamodb")
        for page in pages(ddb, "list_tables"):
            for name in page["TableNames"]:
                sse = ddb.describe_table(TableName=name)["Table"].get("SSEDescription", {})
                uses_kms = sse.get("Status") == "ENABLED" and sse.get("SSEType") == "KMS"
                yield (
                    name,
                    uses_kms,
                    {
                        "observed": "KMS" if uses_kms else "AWS owned key (default)",
                        "kms_key": sse.get("KMSMasterKeyArn"),
                        "region": region_of(session),
                    },
                )


class EbsEncrypted(BaseCheck):
    id, service, severity = "EBS_ENCRYPTED", "EBS", "HIGH"
    remediation = (
        "Create an encrypted copy through a snapshot and replace the volume; enable EBS default encryption."
    )

    def run(self, session):
        ec2 = session.client("ec2")
        for page in pages(ec2, "describe_volumes"):
            for vol in page["Volumes"]:
                enc = bool(vol.get("Encrypted"))
                yield (
                    vol["VolumeId"],
                    enc,
                    {
                        "observed": enc,
                        "state": vol.get("State"),
                        "kms_key": vol.get("KmsKeyId"),
                        "region": region_of(session),
                    },
                )


ENCRYPTION_CHECKS = [RdsEncrypted(), DynamoDbKmsEncryption(), EbsEncrypted()]
