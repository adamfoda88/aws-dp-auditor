"""SQLite store: import/export round trip, compliance matrix, risk register, comparison."""

import copy

import pytest

from auditor.store import Store, rating


@pytest.fixture
def store(tmp_path):
    return Store(str(tmp_path / "t.db"))


@pytest.fixture
def scan_id(store, demo_result):
    return store.import_result(demo_result, "demo")


def test_import_and_export_round_trip(store, scan_id, demo_result):
    scan = store.get_scan(scan_id)
    assert scan["status"] == "COMPLETED" and scan["findings"] == len(demo_result["findings"])
    exported = store.export_result(scan_id)
    assert {f["id"] for f in exported["findings"]} == {f["id"] for f in demo_result["findings"]}
    sample = next(f for f in exported["findings"] if f["id"].startswith("KMS_ROTATION_ENABLED"))
    original = next(f for f in demo_result["findings"] if f["id"] == sample["id"])
    assert sample["evidence"] == original["evidence"] and sample["frameworks"] == original["frameworks"]


def test_filters_and_paging(store, scan_id):
    total, items = store.get_findings(scan_id, status="FAIL", severity="CRITICAL")
    assert total == len(items) > 0 and all(f["severity"] == "CRITICAL" for f in items)
    total_all, page = store.get_findings(scan_id, limit=3, offset=0)
    assert len(page) == 3 and total_all > 3
    assert store.get_findings(scan_id, service="S3")[0] > 0


def test_summary_and_pass_rates(store, scan_id):
    s = store.summary(scan_id)
    assert s["open_findings"] == sum(s["open_by_severity"].values())
    assert set(s["framework_pass_rate"]) == {"PCI-DSS", "HIPAA", "GDPR"}
    assert all(0 <= v <= 100 for v in s["framework_pass_rate"].values())


def test_compliance_matrix_marks_failing_controls(store, scan_id):
    rows = store.compliance_matrix(scan_id, "PCI-DSS")
    assert rows and all(
        set(r) >= {"control", "check", "status", "resources_failing", "verified"} for r in rows
    )
    assert any(r["status"] == "FAIL" for r in rows) and any(r["status"] == "PASS" for r in rows)
    assert all(r["verified"] is False for r in rows)  # nothing is verified automatically
    assert store.compliance_matrix(scan_id, "NOPE") == []


def test_risk_register_and_update(store, scan_id):
    risks = store.risk_register(scan_id)
    assert risks and all(r["resources_failing"] > 0 and r["status"] == "OPEN" for r in risks)
    assert [r["score"] for r in risks] == sorted((r["score"] for r in risks), reverse=True)
    check = risks[0]["check_id"]
    updated = store.update_risk(scan_id, check, owner="Sara", status="IN_PROGRESS", likelihood=5)
    assert (updated["owner"], updated["status"], updated["likelihood"]) == ("Sara", "IN_PROGRESS", 5)
    assert updated["score"] == 5 * updated["impact"]
    with pytest.raises(ValueError):
        store.update_risk(scan_id, check, status="DONE")
    with pytest.raises(ValueError):
        store.update_risk(scan_id, check, impact=9)
    with pytest.raises(LookupError):
        store.update_risk(scan_id, "NO_SUCH_CHECK", owner="x")


def test_rating_thresholds():
    assert (rating(4), rating(9), rating(16)) == ("Low", "Medium", "High")


def test_diff_between_scans(store, scan_id, demo_result):
    better = copy.deepcopy(demo_result)
    fixed = next(f for f in better["findings"] if f["status"] == "FAIL")
    fixed["status"] = "PASS"
    better["findings"].append(
        {
            **fixed,
            "id": "NEW:r",
            "check": "S3_VERSIONING_ENABLED",
            "resource": "brand-new-bucket",
            "status": "FAIL",
        }
    )
    new_id = store.import_result(better, "import")
    d = store.diff(scan_id, new_id)
    assert d["counts"]["fixed"] == 1 and d["fixed"][0]["check"] == fixed["check"]
    assert d["counts"]["new_failures"] == 1 and d["new_failures"][0]["resource"] == "brand-new-bucket"
    assert d["counts"]["regressed"] == 0


def test_failed_and_interrupted_scans(store):
    sid = store.create_scan("aws")
    assert store.get_scan(sid)["status"] == "RUNNING"
    assert store.fail_running() == 1
    assert store.get_scan(sid)["status"] == "FAILED"
    store.fail_scan(sid, "boom")
    assert store.get_scan(sid)["error_message"] == "boom"


def test_delete_scan_removes_its_data(store, scan_id):
    assert store.delete_scan(scan_id) is True
    assert (
        store.get_scan(scan_id) is None
        and store.get_findings(scan_id)[0] == 0
        and store.risk_register(scan_id) == []
    )
