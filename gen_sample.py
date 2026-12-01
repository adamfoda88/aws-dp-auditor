"""Creates sample_findings.json with the same schema the CLI runner must output."""

import json
import random

random.seed(7)
C = [  # check, service, severity, frameworks, remediation, resources
    (
        "S3_BLOCK_PUBLIC_ACCESS",
        "S3",
        "CRITICAL",
        {"PCI-DSS": ["1.4"], "GDPR": ["Art. 32"], "HIPAA": ["164.312(a)(1)"]},
        "Enable Block Public Access on the bucket.",
        "bucket",
    ),
    (
        "S3_VERSIONING_ENABLED",
        "S3",
        "MEDIUM",
        {"HIPAA": ["164.312(c)(1)"], "GDPR": ["Art. 32"]},
        "Enable versioning.",
        "bucket",
    ),
    (
        "S3_ENCRYPTION_ENABLED",
        "S3",
        "HIGH",
        {"PCI-DSS": ["3.5"], "HIPAA": ["164.312(a)(2)(iv)"], "GDPR": ["Art. 32"]},
        "Enable SSE-KMS default encryption.",
        "bucket",
    ),
    (
        "S3_POLICY_NO_WILDCARD_PRINCIPAL",
        "S3",
        "CRITICAL",
        {"PCI-DSS": ["7.2"], "GDPR": ["Art. 25"]},
        "Remove Principal * from the bucket policy.",
        "bucket",
    ),
    (
        "KMS_ROTATION_ENABLED",
        "KMS",
        "MEDIUM",
        {"PCI-DSS": ["3.6"], "HIPAA": ["164.312(a)(2)(iv)"]},
        "Enable automatic key rotation.",
        "key",
    ),
    (
        "KMS_POLICY_NO_WILDCARD",
        "KMS",
        "HIGH",
        {"PCI-DSS": ["7.2"], "GDPR": ["Art. 32"]},
        "Restrict key policy principals.",
        "key",
    ),
    (
        "RDS_ENCRYPTED",
        "RDS",
        "HIGH",
        {"PCI-DSS": ["3.5"], "HIPAA": ["164.312(a)(2)(iv)"]},
        "Recreate instance with encryption enabled.",
        "db",
    ),
    (
        "DYNAMODB_CMK_ENCRYPTION",
        "DynamoDB",
        "MEDIUM",
        {"GDPR": ["Art. 32"], "HIPAA": ["164.312(a)(2)(iv)"]},
        "Switch to a customer-managed KMS key.",
        "table",
    ),
    (
        "EBS_ENCRYPTED",
        "EBS",
        "HIGH",
        {"PCI-DSS": ["3.5"], "HIPAA": ["164.312(a)(2)(iv)"]},
        "Encrypt the volume via snapshot copy.",
        "vol",
    ),
    (
        "ACM_CERT_NOT_EXPIRING",
        "ACM",
        "MEDIUM",
        {"PCI-DSS": ["4.2"], "HIPAA": ["164.312(e)(1)"]},
        "Renew or re-issue the certificate.",
        "cert",
    ),
    (
        "ELB_TLS12_MIN",
        "ELB",
        "HIGH",
        {"PCI-DSS": ["4.2"], "HIPAA": ["164.312(e)(1)"], "GDPR": ["Art. 32"]},
        "Use a TLS 1.2+ security policy.",
        "lb",
    ),
    (
        "SECRET_ROTATION_ENABLED",
        "SecretsManager",
        "MEDIUM",
        {"PCI-DSS": ["8.3"], "GDPR": ["Art. 32"]},
        "Enable rotation on the secret.",
        "secret",
    ),
    (
        "SSM_PARAM_SECURESTRING",
        "SSM",
        "LOW",
        {"PCI-DSS": ["8.3"], "HIPAA": ["164.312(a)(2)(iv)"]},
        "Convert parameter to SecureString.",
        "param",
    ),
    (
        "MACIE_NO_SENSITIVE_PUBLIC",
        "Macie",
        "CRITICAL",
        {"GDPR": ["Art. 5", "Art. 32"], "PCI-DSS": ["3.4"], "HIPAA": ["164.502"]},
        "Move or encrypt objects with sensitive data.",
        "object",
    ),
    (
        "GUARDDUTY_NO_HIGH_FINDINGS",
        "GuardDuty",
        "HIGH",
        {"PCI-DSS": ["10.7"], "HIPAA": ["164.308(a)(1)(ii)(D)"]},
        "Investigate and resolve the finding.",
        "detector",
    ),
]
out = []
for chk, svc, sev, fw, rem, kind in C:
    for _ in range(random.randint(3, 6)):
        fail = random.random() < (0.4 if sev in ("CRITICAL", "HIGH") else 0.3)
        res = f"{kind}-{random.randint(100, 999)}"
        out.append(
            {
                "id": f"{chk}-{res}",
                "service": svc,
                "resource": res,
                "check": chk,
                "severity": sev,
                "status": "FAIL" if fail else "PASS",
                "frameworks": fw,
                "remediation": rem,
                "evidence": {
                    "api_call": f"{svc.lower()}.describe/get",
                    "observed": "non-compliant" if fail else "compliant",
                    "region": "eu-west-1",
                },
            }
        )
json.dump(
    {"account": "123456789012 (sandbox)", "scanned_at": "2026-10-08T10:00:00Z", "findings": out},
    open("sample_findings.json", "w"),
    indent=1,
)
print(len(out), "findings")
