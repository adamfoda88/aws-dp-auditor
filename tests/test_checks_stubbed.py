"""Checks that moto cannot simulate (or needs special data for), tested with stubbed AWS responses."""

import datetime as dt

import pytest
from botocore.exceptions import ClientError
from conftest import FakeSession, now

from auditor.checks.detect import (
    AccessAnalyzerEnabled,
    AccessAnalyzerFindings,
    GuardDutyEnabled,
    GuardDutyFindings,
    MacieEnabled,
    MacieSensitiveData,
    guardduty_severity,
)
from auditor.checks.transit import CertificateExpiry, ElbNoPlainHttp, ElbTlsPolicy


def run(check, **clients):
    return list(check.run(FakeSession(clients)))


# ----------------------------------------------------------------------------- ACM
def acm_with(stub, days):
    acm, s = stub("acm")
    arn = "arn:aws:acm:us-east-1:123456789012:certificate/abc"
    s.add_response("list_certificates", {"CertificateSummaryList": [{"CertificateArn": arn}]})
    s.add_response(
        "describe_certificate",
        {
            "Certificate": {
                "CertificateArn": arn,
                "DomainName": "example.com",
                "Status": "ISSUED",
                "NotAfter": now() + dt.timedelta(days=days),
            }
        },
    )
    return acm


def test_certificate_close_to_expiry_fails(stub):
    ((resource, passed, evidence),) = run(CertificateExpiry(), acm=acm_with(stub, 10))
    assert passed is False and evidence["days_left"] in (9, 10)


def test_certificate_with_time_left_passes(stub):
    ((_, passed, _),) = run(CertificateExpiry(), acm=acm_with(stub, 200))
    assert passed is True


# ----------------------------------------------------------------------------- ELB
def elb_with(stub, listeners):
    elb, s = stub("elbv2")
    s.add_response(
        "describe_load_balancers",
        {"LoadBalancers": [{"LoadBalancerArn": "arn:lb", "LoadBalancerName": "web"}]},
    )
    s.add_response("describe_listeners", {"Listeners": listeners})
    return elb


def test_weak_and_strong_tls_policies(stub):
    listeners = [
        {"ListenerArn": "l1", "Port": 443, "Protocol": "HTTPS", "SslPolicy": "ELBSecurityPolicy-2016-08"},
        {
            "ListenerArn": "l2",
            "Port": 8443,
            "Protocol": "HTTPS",
            "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-2021-06",
        },
    ]
    result = {r: p for r, p, _ in run(ElbTlsPolicy(), elbv2=elb_with(stub, listeners))}
    assert result == {"web:443": False, "web:8443": True}


def test_http_listener_redirecting_to_https_passes(stub):
    redirect = [{"Type": "redirect", "RedirectConfig": {"Protocol": "HTTPS", "StatusCode": "HTTP_301"}}]
    listeners = [
        {"ListenerArn": "l1", "Port": 80, "Protocol": "HTTP", "DefaultActions": redirect},
        {"ListenerArn": "l2", "Port": 8080, "Protocol": "HTTP", "DefaultActions": [{"Type": "forward"}]},
    ]
    result = {r: p for r, p, _ in run(ElbNoPlainHttp(), elbv2=elb_with(stub, listeners))}
    assert result == {"web:80": True, "web:8080": False}


# ----------------------------------------------------------------------------- GuardDuty
def guardduty_finding(score):
    return {
        "AccountId": "1",
        "Arn": "arn",
        "CreatedAt": "2026-01-01",
        "Id": "f1",
        "Region": "us-east-1",
        "Resource": {"ResourceType": "Instance"},
        "SchemaVersion": "2.0",
        "Severity": score,
        "Type": "Recon:EC2/PortProbeUnprotectedPort",
        "UpdatedAt": "2026-01-01",
        "Title": "Port probe",
    }


def test_guardduty_finding_becomes_failing_result_with_mapped_severity(stub):
    gd, s = stub("guardduty")
    s.add_response("list_detectors", {"DetectorIds": ["d1"]})
    s.add_response("list_findings", {"FindingIds": ["f1"]})
    s.add_response("get_findings", {"Findings": [guardduty_finding(8.0)]})
    ((resource, passed, evidence, severity),) = run(GuardDutyFindings(), guardduty=gd)
    assert (resource, passed, severity) == ("f1", False, "HIGH") and evidence["score"] == 8.0


def test_guardduty_without_findings_passes(stub):
    gd, s = stub("guardduty")
    s.add_response("list_detectors", {"DetectorIds": ["d1"]})
    s.add_response("list_findings", {"FindingIds": []})
    ((resource, passed, _),) = run(GuardDutyFindings(), guardduty=gd)
    assert (resource, passed) == ("d1", True)


def test_guardduty_enabled(stub):
    gd, s = stub("guardduty")
    s.add_response("list_detectors", {"DetectorIds": ["d1"]})
    s.add_response(
        "get_detector", {"Status": "ENABLED", "ServiceRole": "r", "CreatedAt": "x", "UpdatedAt": "x"}
    )
    ((_, passed, _),) = run(GuardDutyEnabled(), guardduty=gd)
    assert passed is True


@pytest.mark.parametrize("score, expected", [(9.5, "CRITICAL"), (7.0, "HIGH"), (5.0, "MEDIUM"), (2.0, "LOW")])
def test_guardduty_severity_scale(score, expected):
    assert guardduty_severity(score) == expected


# ----------------------------------------------------------------------------- Macie
def test_macie_findings_are_converted(stub):
    macie, s = stub("macie2")
    s.add_response("get_macie_session", {"status": "ENABLED"})
    s.add_response("list_findings", {"findingIds": ["m1"]})
    s.add_response(
        "get_findings",
        {
            "findings": [
                {
                    "id": "m1",
                    "type": "SensitiveData:S3Object/Personal",
                    "title": "PII found",
                    "count": 3,
                    "severity": {"description": "High", "score": 3},
                    "resourcesAffected": {"s3Bucket": {"name": "data"}, "s3Object": {"key": "a.csv"}},
                }
            ]
        },
    )
    ((resource, passed, evidence, severity),) = run(MacieSensitiveData(), macie2=macie)
    assert (resource, passed, severity) == ("data/a.csv", False, "HIGH") and evidence["count"] == 3


def test_macie_not_enabled(stub):
    macie, s = stub("macie2")
    s.add_client_error("get_macie_session", "AccessDeniedException", "Macie is not enabled.", 403)
    ((_, passed, _),) = run(MacieEnabled(), macie2=macie)
    assert passed is False
    macie2, s2 = stub("macie2")
    s2.add_client_error("get_macie_session", "AccessDeniedException", "Macie is not enabled.", 403)
    assert run(MacieSensitiveData(), macie2=macie2) == []  # nothing to report when Macie is off


def test_macie_real_access_denied_is_not_hidden(stub):
    macie, s = stub("macie2")
    s.add_client_error(
        "get_macie_session",
        "AccessDeniedException",
        "User is not authorized to perform macie2:GetMacieSession",
        403,
    )
    with pytest.raises(ClientError):
        run(MacieEnabled(), macie2=macie)


# ----------------------------------------------------------------------------- Access Analyzer
def analyzer():
    return {
        "arn": "arn:aa",
        "name": "acct",
        "status": "ACTIVE",
        "type": "ACCOUNT",
        "createdAt": dt.datetime(2026, 1, 1),
    }


def test_access_analyzer_active_finding(stub):
    aa, s = stub("accessanalyzer")
    s.add_response("list_analyzers", {"analyzers": [analyzer()]})
    s.add_response(
        "list_findings_v2",
        {
            "findings": [
                {
                    "analyzedAt": dt.datetime(2026, 1, 1),
                    "createdAt": dt.datetime(2026, 1, 1),
                    "id": "x1",
                    "resource": "arn:aws:s3:::open-bucket",
                    "resourceType": "AWS::S3::Bucket",
                    "resourceOwnerAccount": "1",
                    "status": "ACTIVE",
                    "updatedAt": dt.datetime(2026, 1, 1),
                    "findingType": "ExternalAccess",
                }
            ]
        },
    )
    ((resource, passed, _, severity),) = run(AccessAnalyzerFindings(), accessanalyzer=aa)
    assert (resource, passed, severity) == ("arn:aws:s3:::open-bucket", False, "HIGH")


def test_access_analyzer_missing_fails_enabled_check(stub):
    aa, s = stub("accessanalyzer")
    s.add_response("list_analyzers", {"analyzers": []})
    ((_, passed, _),) = run(AccessAnalyzerEnabled(), accessanalyzer=aa)
    assert passed is False
