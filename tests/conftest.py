"""Shared test helpers: stubbed boto3 clients, a fake session and a one-time demo audit."""

import datetime as dt

import boto3
import pytest
from botocore.stub import Stubber

from auditor.service import run_audit
from auditor.settings import resource_path

MAPPING = resource_path("mappings/compliance.yaml")


class FakeSession:
    """Looks like a boto3.Session but hands out the clients it was given."""

    def __init__(self, clients: dict, region_name: str = "us-east-1"):
        self._clients = clients
        self.region_name = region_name

    def client(self, name, **_kwargs):
        return self._clients[name]


@pytest.fixture(autouse=True)
def fake_aws_credentials(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")


@pytest.fixture
def stub():
    """``make(service)`` returns (client, stubber); every queued response must be consumed."""
    stubbers = []

    def make(service):
        client = boto3.client(
            service, region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="x"
        )
        stubber = Stubber(client)
        stubber.activate()
        stubbers.append(stubber)
        return client, stubber

    yield make
    for s in stubbers:
        s.assert_no_pending_responses()


@pytest.fixture(scope="session")
def demo_result():
    """One full audit against the simulated AWS, shared by all tests that need real-looking findings."""
    return run_audit(demo=True, region="us-east-1", profile=None, mapping_path=MAPPING)


def status_of(result: dict, check: str, resource: str) -> str:
    """PASS or FAIL of one check on one resource."""
    return next(f["status"] for f in result["findings"] if f["check"] == check and f["resource"] == resource)


def now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)
