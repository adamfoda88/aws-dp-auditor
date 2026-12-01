"""REST API: full flow through FastAPI's test client with a temporary database."""

import pytest
from conftest import MAPPING
from fastapi.testclient import TestClient

from auditor import service
from auditor.api import create_app
from auditor.settings import Settings


@pytest.fixture
def client(tmp_path):
    return TestClient(
        create_app(
            Settings(
                db_path=str(tmp_path / "api.db"),
                api_key=None,
                allow_unauthenticated=True,
                mapping_path=MAPPING,
                cors_origins=[],
            )
        )
    )


@pytest.fixture
def demo_scan(client):
    r = client.post("/api/v1/scans", json={"demo": True})
    assert r.status_code == 202
    return r.json()["scan_id"]


def test_health_and_checks(client):
    assert client.get("/health").json()["status"] == "ok"
    checks = client.get("/api/v1/checks").json()
    assert len(checks) >= 20 and all(c["frameworks"] for c in checks)


def test_demo_scan_end_to_end(client, demo_scan):
    scan = client.get(f"/api/v1/scans/{demo_scan}").json()
    assert scan["status"] == "COMPLETED" and scan["mode"] == "demo" and scan["findings"] > 20
    s = client.get(f"/api/v1/scans/{demo_scan}/summary").json()
    assert s["open_findings"] > 0 and s["services_scanned"] >= 8
    page = client.get(
        f"/api/v1/scans/{demo_scan}/findings", params={"severity": "CRITICAL", "status": "FAIL"}
    ).json()
    assert page["total"] == len(page["items"]) > 0
    assert (
        client.get(f"/api/v1/scans/{demo_scan}/findings", params={"limit": 2}).json()["items"].__len__() == 2
    )
    assert [f["framework"] for f in client.get(f"/api/v1/scans/{demo_scan}/compliance").json()] == [
        "GDPR",
        "HIPAA",
        "PCI-DSS",
    ]
    assert client.get(f"/api/v1/scans/{demo_scan}/compliance/PCI-DSS").status_code == 200
    assert client.get(f"/api/v1/scans/{demo_scan}/compliance/NOPE").status_code == 404
    assert client.get(f"/api/v1/scans/{demo_scan}/export").json()["findings"]


def test_risk_register_update(client, demo_scan):
    risks = client.get(f"/api/v1/scans/{demo_scan}/risk-register").json()
    check = risks[0]["check_id"]
    r = client.patch(
        f"/api/v1/scans/{demo_scan}/risks/{check}", json={"owner": "Sara", "status": "MITIGATED"}
    )
    assert r.status_code == 200 and r.json()["status"] == "MITIGATED" and r.json()["owner"] == "Sara"
    assert (
        client.patch(f"/api/v1/scans/{demo_scan}/risks/{check}", json={"status": "DONE"}).status_code == 422
    )
    assert client.patch(f"/api/v1/scans/{demo_scan}/risks/NO_SUCH", json={"owner": "x"}).status_code == 404


def test_csv_export_is_safe_and_complete(client, demo_scan):
    r = client.get(f"/api/v1/scans/{demo_scan}/findings.csv")
    assert r.headers["content-type"].startswith("text/csv") and r.text.splitlines()[0].startswith(
        "id,service"
    )
    assert len(r.text.splitlines()) > 20


def test_import_and_diff(client, demo_scan):
    exported = client.get(f"/api/v1/scans/{demo_scan}/export").json()
    exported["findings"][0]["status"] = "PASS" if exported["findings"][0]["status"] == "FAIL" else "FAIL"
    new_id = client.post("/api/v1/scans/import", json=exported).json()["scan_id"]
    d = client.get(f"/api/v1/scans/{demo_scan}/diff/{new_id}").json()
    assert sum(d["counts"][k] for k in ("fixed", "regressed")) == 1


def test_import_rejects_bad_data(client):
    bad = {
        "findings": [
            {
                "id": "x",
                "service": "S3",
                "resource": "r",
                "check": "C",
                "severity": "URGENT",
                "status": "FAIL",
            }
        ]
    }
    assert client.post("/api/v1/scans/import", json=bad).status_code == 422


def test_validation_and_not_found(client):
    assert client.post("/api/v1/scans", json={"region": "not a region"}).status_code == 422
    assert client.get("/api/v1/scans/999").status_code == 404
    assert client.get("/api/v1/scans/abc").status_code == 422


def test_only_one_scan_at_a_time(client):
    service.acquire_scan_slot()
    try:
        assert client.post("/api/v1/scans", json={"demo": True}).status_code == 409
    finally:
        service.release_scan_slot()


def test_delete_scan(client, demo_scan):
    assert client.delete(f"/api/v1/scans/{demo_scan}").status_code == 204
    assert client.get(f"/api/v1/scans/{demo_scan}").status_code == 404


def test_failed_scan_is_recorded(client, monkeypatch):
    def boom(**_kwargs):
        raise RuntimeError("no credentials")

    monkeypatch.setattr(service, "run_audit", boom)
    scan_id = client.post("/api/v1/scans", json={"demo": False}).json()["scan_id"]
    scan = client.get(f"/api/v1/scans/{scan_id}").json()
    assert scan["status"] == "FAILED" and "no credentials" in scan["error_message"]
    assert client.post("/api/v1/scans", json={"demo": True}).status_code == 202  # slot was released


def test_api_key_protects_the_api(tmp_path):
    secure = TestClient(
        create_app(
            Settings(db_path=str(tmp_path / "k.db"), api_key="s3cret", mapping_path=MAPPING, cors_origins=[])
        )
    )
    assert secure.get("/health").status_code == 200
    assert secure.get("/api/v1/scans").status_code == 401
    assert secure.get("/api/v1/scans", headers={"X-API-Key": "wrong"}).status_code == 401
    assert secure.get("/api/v1/scans", headers={"X-API-Key": "s3cret"}).status_code == 200


def test_mapping_validation_endpoint(client):
    result = client.get("/api/v1/mapping-validation").json()
    assert result["total_checks"] >= 22
    assert result["mapped_checks"] == result["total_checks"]
    assert result["legal_accuracy_verified"] is False


def test_pdf_report_from_imported_scan(client):
    payload = {
        "account": "123456789012",
        "findings": [
            {
                "id": "S3_TEST:bucket",
                "service": "S3",
                "resource": "bucket",
                "check": "S3_TEST",
                "severity": "HIGH",
                "status": "FAIL",
                "frameworks": {},
                "remediation": "Enable encryption",
                "evidence": {},
            }
        ],
        "errors": [{"check": "S3_TEST", "error": "AccessDenied", "region": "us-east-1"}],
    }
    scan_id = client.post("/api/v1/scans/import", json=payload).json()["scan_id"]
    report = client.get(f"/api/v1/scans/{scan_id}/report.pdf")
    assert report.status_code == 200
    assert report.headers["content-type"] == "application/pdf"
    assert report.content.startswith(b"%PDF")
    exported = client.get(f"/api/v1/scans/{scan_id}/export").json()
    assert exported["errors"][0]["region"] == "us-east-1"


def test_api_fails_closed_when_key_not_configured(tmp_path):
    secure = TestClient(
        create_app(
            Settings(db_path=str(tmp_path / "closed.db"), api_key=None, mapping_path=MAPPING, cors_origins=[])
        )
    )
    assert secure.get("/api/v1/scans").status_code == 503
