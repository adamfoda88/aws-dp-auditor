"""Demo mode: create deliberately flawed and secure resources in a simulated AWS (moto).

Lets you see real findings without an AWS account. Requires the ``moto`` package.
"""

from __future__ import annotations

import json
import os
from contextlib import contextmanager

import boto3

from auditor.checks import ALL_CHECKS
from auditor.core import BaseCheck

# moto does not implement these APIs, so they are skipped in demo mode (they work on real AWS).
UNSUPPORTED_IN_DEMO = {
    "ACCESS_ANALYZER_ENABLED",
    "ACCESS_ANALYZER_ACTIVE_FINDING",
    "MACIE_SENSITIVE_DATA_FINDING",
    "IAM_ROOT_MFA_ENABLED",
}
REGION = "us-east-1"


def demo_checks() -> list[BaseCheck]:
    """Checks that can run against the simulator."""
    return [c for c in ALL_CHECKS if c.id not in UNSUPPORTED_IN_DEMO]


@contextmanager
def fake_credentials():
    """Temporarily use dummy credentials so demo mode never touches (or uses) real ones."""
    names = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE")
    saved = {n: os.environ.get(n) for n in names}
    os.environ.update(AWS_ACCESS_KEY_ID="testing", AWS_SECRET_ACCESS_KEY="testing")  # nosec B106
    for n in ("AWS_SESSION_TOKEN", "AWS_PROFILE"):
        os.environ.pop(n, None)
    try:
        yield
    finally:
        for n, v in saved.items():
            if v is None:
                os.environ.pop(n, None)
            else:
                os.environ[n] = v


def _s3() -> None:
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="demo-public-bucket")
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "PublicRead",
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::demo-public-bucket/*",
            }
        ],
    }
    s3.put_bucket_policy(Bucket="demo-public-bucket", Policy=json.dumps(policy))
    s3.create_bucket(Bucket="demo-secure-bucket")
    s3.put_public_access_block(
        Bucket="demo-secure-bucket",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    s3.put_bucket_versioning(Bucket="demo-secure-bucket", VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(
        Bucket="demo-secure-bucket",
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
        },
    )
    s3.put_bucket_lifecycle_configuration(
        Bucket="demo-secure-bucket",
        LifecycleConfiguration={
            "Rules": [
                {
                    "ID": "archive",
                    "Status": "Enabled",
                    "Filter": {"Prefix": ""},
                    "Transitions": [{"Days": 90, "StorageClass": "GLACIER"}],
                }
            ]
        },
    )
    s3.put_bucket_tagging(
        Bucket="demo-secure-bucket",
        Tagging={"TagSet": [{"Key": "DataClassification", "Value": "Confidential"}]},
    )


def _kms() -> None:
    kms = boto3.client("kms", region_name=REGION)
    weak = kms.create_key(Description="demo key: no rotation, open policy")["KeyMetadata"]["KeyId"]
    kms.create_alias(AliasName="alias/demo-weak-key", TargetKeyId=weak)
    open_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Open", "Effect": "Allow", "Principal": "*", "Action": "kms:*", "Resource": "*"}
        ],
    }
    kms.put_key_policy(KeyId=weak, PolicyName="default", Policy=json.dumps(open_policy))
    good = kms.create_key(Description="demo key: rotation on")["KeyMetadata"]["KeyId"]
    kms.create_alias(AliasName="alias/demo-good-key", TargetKeyId=good)
    kms.enable_key_rotation(KeyId=good)


def _data_stores() -> None:
    rds = boto3.client("rds", region_name=REGION)
    common = {
        "DBInstanceClass": "db.t3.micro",
        "Engine": "postgres",
        "MasterUsername": "demo",
        "MasterUserPassword": "demo-password-123",
        "AllocatedStorage": 20,
    }
    rds.create_db_instance(DBInstanceIdentifier="demo-db-plain", **common)
    rds.create_db_instance(DBInstanceIdentifier="demo-db-encrypted", StorageEncrypted=True, **common)
    ddb = boto3.client("dynamodb", region_name=REGION)
    schema = {
        "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}],
        "AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}],
        "BillingMode": "PAY_PER_REQUEST",
    }
    ddb.create_table(TableName="demo-table-default", **schema)
    ddb.create_table(
        TableName="demo-table-kms", SSESpecification={"Enabled": True, "SSEType": "KMS"}, **schema
    )
    ec2 = boto3.client("ec2", region_name=REGION)
    ec2.create_volume(AvailabilityZone=f"{REGION}a", Size=8)
    ec2.create_volume(AvailabilityZone=f"{REGION}a", Size=8, Encrypted=True)


def _transit_and_secrets() -> None:
    ec2 = boto3.client("ec2", region_name=REGION)
    subnets = [s["SubnetId"] for s in ec2.describe_subnets()["Subnets"]][:2]
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    elb = boto3.client("elbv2", region_name=REGION)
    lb = elb.create_load_balancer(Name="demo-web", Subnets=subnets, Type="application")["LoadBalancers"][0]
    tg = elb.create_target_group(Name="demo-tg", Protocol="HTTP", Port=80, VpcId=vpc)["TargetGroups"][0]
    elb.create_listener(
        LoadBalancerArn=lb["LoadBalancerArn"],
        Protocol="HTTP",
        Port=80,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg["TargetGroupArn"]}],
    )
    boto3.client("acm", region_name=REGION).request_certificate(DomainName="demo.example.com")
    boto3.client("secretsmanager", region_name=REGION).create_secret(
        Name="demo/app-db", SecretString="not-a-real-secret"
    )
    ssm = boto3.client("ssm", region_name=REGION)
    ssm.put_parameter(Name="/demo/db_password", Value="not-a-real-secret", Type="String")
    ssm.put_parameter(Name="/demo/api_token", Value="not-a-real-secret", Type="SecureString")


def demo_setup() -> None:
    """Create the demo resources. Call inside ``moto.mock_aws()``."""
    _s3()
    _kms()
    _data_stores()
    _transit_and_secrets()
