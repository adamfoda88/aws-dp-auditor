"""Account identity baseline checks (read-only)."""

from auditor.core import BaseCheck


class RootMfaEnabled(BaseCheck):
    id, service, severity = "IAM_ROOT_MFA_ENABLED", "IAM", "CRITICAL"
    remediation = "Enable MFA on the AWS account root user; prefer a hardware security key or passkey."

    def run(self, session):
        iam = session.client("iam")
        summary = iam.get_account_summary()["SummaryMap"]
        enabled = bool(summary.get("AccountMFAEnabled", 0))
        yield (
            "AWS account root user",
            enabled,
            {
                "observed": "MFA enabled" if enabled else "root MFA is not enabled",
                "account_mfa_enabled": enabled,
            },
        )


IDENTITY_CHECKS = [RootMfaEnabled()]
