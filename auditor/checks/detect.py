"""Weeks 1 and 4 - detection services: Access Analyzer, GuardDuty and Macie (read-only, regional).

These checks ingest findings from the AWS services and convert them into the common finding format.
Each service returns at most the first 50 findings per detector or analyzer (see ``truncated``).
"""

from __future__ import annotations

from botocore.exceptions import ClientError

from auditor.checks._util import pages, region_of
from auditor.core import BaseCheck

LIMIT = 50


def guardduty_severity(score: float) -> str:
    """Map a GuardDuty score (0 to 10) to the tool's severity scale."""
    return "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW"


class AccessAnalyzerEnabled(BaseCheck):
    id, service, severity = "ACCESS_ANALYZER_ENABLED", "AccessAnalyzer", "HIGH"
    remediation = "Create an account-level IAM Access Analyzer in every region that is used."

    def run(self, session):
        aa = session.client("accessanalyzer")
        active = [
            a
            for page in pages(aa, "list_analyzers", type="ACCOUNT")
            for a in page["analyzers"]
            if a["status"] == "ACTIVE"
        ]
        yield (
            region_of(session),
            bool(active),
            {"observed": f"{len(active)} active analyzer(s)", "region": region_of(session)},
        )


class AccessAnalyzerFindings(BaseCheck):
    id, service, severity = "ACCESS_ANALYZER_ACTIVE_FINDING", "AccessAnalyzer", "MEDIUM"
    remediation = "Review the finding; remove the external access or archive it if the access is intended."

    def run(self, session):
        aa = session.client("accessanalyzer")
        for page in pages(aa, "list_analyzers", type="ACCOUNT"):
            for analyzer in page["analyzers"]:
                if analyzer["status"] != "ACTIVE":
                    continue
                found = 0
                for fpage in pages(
                    aa, "list_findings_v2", analyzerArn=analyzer["arn"], filter={"status": {"eq": ["ACTIVE"]}}
                ):
                    for f in fpage["findings"]:
                        found += 1
                        sev = "HIGH" if f.get("resourceType") == "AWS::S3::Bucket" else "MEDIUM"
                        yield (
                            f["resource"],
                            False,
                            {
                                "observed": f.get("findingType"),
                                "resource_type": f.get("resourceType"),
                                "finding_id": f["id"],
                                "region": region_of(session),
                            },
                            sev,
                        )
                if not found:
                    yield (
                        analyzer["name"],
                        True,
                        {"observed": "no active findings", "region": region_of(session)},
                    )


class GuardDutyEnabled(BaseCheck):
    id, service, severity = "GUARDDUTY_ENABLED", "GuardDuty", "HIGH"
    remediation = "Enable GuardDuty in the region."

    def run(self, session):
        gd = session.client("guardduty")
        ids = gd.list_detectors()["DetectorIds"]
        enabled = [d for d in ids if gd.get_detector(DetectorId=d)["Status"] == "ENABLED"]
        yield (
            region_of(session),
            bool(enabled),
            {"observed": f"{len(enabled)} enabled detector(s)", "region": region_of(session)},
        )


class GuardDutyFindings(BaseCheck):
    id, service, severity = "GUARDDUTY_ACTIVE_FINDING", "GuardDuty", "MEDIUM"
    remediation = (
        "Investigate the finding in GuardDuty, contain the resource and archive the finding when resolved."
    )

    def run(self, session):
        gd = session.client("guardduty")
        for detector in gd.list_detectors()["DetectorIds"]:
            resp = gd.list_findings(
                DetectorId=detector,
                FindingCriteria={"Criterion": {"service.archived": {"Eq": ["false"]}}},
                MaxResults=LIMIT,
            )
            ids = resp["FindingIds"]
            if not ids:
                yield detector, True, {"observed": "no active findings", "region": region_of(session)}
                continue
            for f in gd.get_findings(DetectorId=detector, FindingIds=ids)["Findings"]:
                yield (
                    f["Id"],
                    False,
                    {
                        "observed": f["Type"],
                        "title": f.get("Title"),
                        "score": f["Severity"],
                        "resource_type": f["Resource"].get("ResourceType"),
                        "truncated": bool(resp.get("NextToken")),
                        "region": region_of(session),
                    },
                    guardduty_severity(f["Severity"]),
                )


def _macie_enabled(macie) -> bool:
    """True if Macie is enabled; False if it is not; other API errors are raised."""
    try:
        return macie.get_macie_session()["status"] == "ENABLED"
    except ClientError as exc:
        if "not enabled" in exc.response.get("Error", {}).get("Message", "").lower():
            return False
        raise


class MacieEnabled(BaseCheck):
    id, service, severity = "MACIE_ENABLED", "Macie", "MEDIUM"
    remediation = "Enable Amazon Macie and schedule sensitive data discovery jobs for important buckets."

    def run(self, session):
        enabled = _macie_enabled(session.client("macie2"))
        yield (
            region_of(session),
            enabled,
            {"observed": "enabled" if enabled else "not enabled", "region": region_of(session)},
        )


class MacieSensitiveData(BaseCheck):
    id, service, severity = "MACIE_SENSITIVE_DATA_FINDING", "Macie", "HIGH"
    remediation = "Review the object, encrypt or move the sensitive data, and restrict access to the bucket."
    _SEVERITY = {"High": "HIGH", "Medium": "MEDIUM", "Low": "LOW"}

    def run(self, session):
        macie = session.client("macie2")
        if not _macie_enabled(macie):
            return
        criteria = {"criterion": {"category": {"eq": ["CLASSIFICATION"]}, "archived": {"eq": ["false"]}}}
        resp = macie.list_findings(findingCriteria=criteria, maxResults=LIMIT)
        ids = resp["findingIds"]
        if not ids:
            yield (
                region_of(session),
                True,
                {"observed": "no sensitive data findings", "region": region_of(session)},
            )
            return
        for f in macie.get_findings(findingIds=ids)["findings"]:
            res = f.get("resourcesAffected", {})
            name = res.get("s3Bucket", {}).get("name", "unknown")
            key = res.get("s3Object", {}).get("key")
            yield (
                f"{name}/{key}" if key else name,
                False,
                {
                    "observed": f.get("type"),
                    "title": f.get("title"),
                    "count": f.get("count"),
                    "finding_id": f["id"],
                    "truncated": bool(resp.get("nextToken")),
                    "region": region_of(session),
                },
                self._SEVERITY.get(f.get("severity", {}).get("description"), "MEDIUM"),
            )


DETECT_CHECKS = [
    AccessAnalyzerEnabled(),
    AccessAnalyzerFindings(),
    GuardDutyEnabled(),
    GuardDutyFindings(),
    MacieEnabled(),
    MacieSensitiveData(),
]
