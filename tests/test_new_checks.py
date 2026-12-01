"""Regression tests for the additional data-protection baseline checks."""

import json

from conftest import FakeSession

from auditor.checks.identity import RootMfaEnabled
from auditor.checks.s3 import PolicyRequireTls


def test_root_mfa_check_passes_when_account_summary_reports_mfa(stub):
    iam, st = stub("iam")
    st.add_response("get_account_summary", {"SummaryMap": {"AccountMFAEnabled": 1}})
    result = list(RootMfaEnabled().run(FakeSession({"iam": iam})))
    assert result[0][1] is True


def test_root_mfa_check_fails_when_account_summary_reports_no_mfa(stub):
    iam, st = stub("iam")
    st.add_response("get_account_summary", {"SummaryMap": {"AccountMFAEnabled": 0}})
    result = list(RootMfaEnabled().run(FakeSession({"iam": iam})))
    assert result[0][1] is False


def test_s3_policy_tls_check_passes_with_secure_transport_deny(stub):
    s3, st = stub("s3")
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DenyInsecureTransport",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": ["arn:aws:s3:::example", "arn:aws:s3:::example/*"],
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            }
        ],
    }
    st.add_response("get_bucket_policy", {"Policy": json.dumps(policy)}, {"Bucket": "example"})
    passed, evidence = PolicyRequireTls().evaluate(s3, "example")
    assert passed is True and evidence["statements"]


def test_s3_policy_tls_check_fails_without_secure_transport_deny(stub):
    s3, st = stub("s3")
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*"}],
    }
    st.add_response("get_bucket_policy", {"Policy": json.dumps(policy)}, {"Bucket": "example"})
    passed, _ = PolicyRequireTls().evaluate(s3, "example")
    assert passed is False
