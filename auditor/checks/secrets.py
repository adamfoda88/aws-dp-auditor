"""Week 3 - secrets: Secrets Manager rotation and Parameter Store types (read-only, regional)."""

from __future__ import annotations

import re

from auditor.checks._util import pages, region_of
from auditor.core import BaseCheck

_SECRET_NAME = re.compile(
    r"(password|passwd|secret|token|api[-_]?key|credential|private[-_]?key)", re.IGNORECASE
)


class SecretRotation(BaseCheck):
    id, service, severity = "SECRET_ROTATION_ENABLED", "SecretsManager", "MEDIUM"
    remediation = "Enable automatic rotation for the secret with a rotation function."

    def run(self, session):
        sm = session.client("secretsmanager")
        for page in pages(sm, "list_secrets"):
            for secret in page["SecretList"]:
                if secret.get("OwningService"):
                    continue  # rotation is managed by the owning AWS service
                enabled = bool(secret.get("RotationEnabled"))
                yield (
                    secret["Name"],
                    enabled,
                    {
                        "observed": enabled,
                        "last_rotated": str(secret.get("LastRotatedDate")),
                        "region": region_of(session),
                    },
                )


class ParameterSecureString(BaseCheck):
    id, service, severity = "SSM_PARAM_SECURESTRING", "SSM", "MEDIUM"
    remediation = "Store secret-looking parameters as SecureString encrypted with a KMS key."

    def run(self, session):
        ssm = session.client("ssm")
        for page in pages(ssm, "describe_parameters"):
            for param in page["Parameters"]:
                if not _SECRET_NAME.search(param["Name"]):
                    continue  # only parameters whose name suggests a secret are judged
                yield (
                    param["Name"],
                    param.get("Type") == "SecureString",
                    {"observed": param.get("Type"), "region": region_of(session)},
                )


SECRET_CHECKS = [SecretRotation(), ParameterSecureString()]
