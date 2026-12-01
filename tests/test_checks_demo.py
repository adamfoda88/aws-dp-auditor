"""Checks against the simulated AWS (moto): each flawed resource FAILs, each secure one PASSes."""

from conftest import status_of


def by_check(result, check):
    return {f["resource"]: f["status"] for f in result["findings"] if f["check"] == check}


def test_demo_audit_has_no_errors(demo_result):
    assert demo_result["errors"] == []
    assert {f["service"] for f in demo_result["findings"]} >= {
        "S3",
        "KMS",
        "RDS",
        "DynamoDB",
        "EBS",
        "ELB",
        "ACM",
        "SSM",
    }


def test_s3_public_bucket_fails_secure_passes(demo_result):
    for check in (
        "S3_BLOCK_PUBLIC_ACCESS",
        "S3_VERSIONING_ENABLED",
        "S3_POLICY_NO_WILDCARD_PRINCIPAL",
        "S3_LIFECYCLE_CONFIGURED",
        "S3_CLASSIFICATION_TAG",
    ):
        assert status_of(demo_result, check, "demo-public-bucket") == "FAIL", check
        assert status_of(demo_result, check, "demo-secure-bucket") == "PASS", check
    assert status_of(demo_result, "S3_ENCRYPTION_ENABLED", "demo-secure-bucket") == "PASS"


def test_kms_rotation_and_policy(demo_result):
    rotation = by_check(demo_result, "KMS_ROTATION_ENABLED")
    policy = by_check(demo_result, "KMS_POLICY_NO_WILDCARD")
    assert sorted(rotation.values()) == ["FAIL", "PASS"]
    assert sorted(policy.values()) == ["FAIL", "PASS"]
    weak = next(
        f for f in demo_result["findings"] if f["check"] == "KMS_ROTATION_ENABLED" and f["status"] == "FAIL"
    )
    assert weak["evidence"]["aliases"] == ["alias/demo-weak-key"]


def test_encryption_at_rest(demo_result):
    assert status_of(demo_result, "RDS_ENCRYPTED", "demo-db-plain") == "FAIL"
    assert status_of(demo_result, "RDS_ENCRYPTED", "demo-db-encrypted") == "PASS"
    assert status_of(demo_result, "DYNAMODB_KMS_ENCRYPTION", "demo-table-default") == "FAIL"
    assert status_of(demo_result, "DYNAMODB_KMS_ENCRYPTION", "demo-table-kms") == "PASS"
    assert sorted(by_check(demo_result, "EBS_ENCRYPTED").values()) == ["FAIL", "PASS"]


def test_transit_and_secrets(demo_result):
    assert status_of(demo_result, "ELB_NO_PLAIN_HTTP", "demo-web:80") == "FAIL"
    assert list(by_check(demo_result, "ACM_CERT_NOT_EXPIRING").values()) == ["PASS"]
    assert status_of(demo_result, "SECRET_ROTATION_ENABLED", "demo/app-db") == "FAIL"
    assert status_of(demo_result, "SSM_PARAM_SECURESTRING", "/demo/db_password") == "FAIL"
    assert status_of(demo_result, "SSM_PARAM_SECURESTRING", "/demo/api_token") == "PASS"


def test_detection_services_in_demo(demo_result):
    assert list(by_check(demo_result, "GUARDDUTY_ENABLED").values()) == [
        "FAIL"
    ]  # no detector in the simulator
    assert list(by_check(demo_result, "MACIE_ENABLED").values()) == ["PASS"]


def test_findings_follow_the_schema(demo_result):
    keys = {
        "id",
        "service",
        "resource",
        "check",
        "severity",
        "status",
        "frameworks",
        "remediation",
        "evidence",
    }
    assert all(set(f) == keys for f in demo_result["findings"])
    assert all(f["frameworks"] for f in demo_result["findings"]), (
        "every demo finding must be mapped to a framework"
    )
    assert all("region" in f["evidence"] for f in demo_result["findings"])
