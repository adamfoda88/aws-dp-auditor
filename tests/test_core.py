"""Runner behaviour: error isolation, severity override, mapping validation."""

import pytest
from conftest import MAPPING

from auditor.checks import ALL_CHECKS
from auditor.core import BaseCheck, load_mapping, run_checks


class Good(BaseCheck):
    id, service, severity, remediation = "GOOD_CHECK", "TEST", "LOW", "fix it"

    def run(self, session):
        yield "r1", True, {"observed": 1}
        yield "r2", False, {"observed": 2}, "CRITICAL"  # severity override


class Broken(BaseCheck):
    id, service = "BROKEN_CHECK", "TEST"

    def run(self, session):
        raise RuntimeError("boom")


class BadSeverity(BaseCheck):
    id, service = "BAD_SEVERITY", "TEST"

    def run(self, session):
        yield "r", True, {}, "URGENT"


def test_one_broken_check_does_not_stop_the_audit():
    result = run_checks(None, [Broken(), Good()], {"GOOD_CHECK": {"GDPR": ["Art. 32"]}}, "123")
    assert [f["resource"] for f in result["findings"]] == ["r1", "r2"]
    assert result["errors"] == [{"check": "BROKEN_CHECK", "error": "RuntimeError: boom"}]


def test_severity_override_mapping_and_ids():
    result = run_checks(None, [Good()], {"GOOD_CHECK": {"GDPR": ["Art. 32"]}}, "123")
    first, second = result["findings"]
    assert (first["severity"], second["severity"]) == ("LOW", "CRITICAL")
    assert first["frameworks"] == {"GDPR": ["Art. 32"]} and first["id"] == "GOOD_CHECK:r1"
    assert (first["status"], second["status"]) == ("PASS", "FAIL")


def test_invalid_severity_is_reported_as_an_error():
    result = run_checks(None, [BadSeverity()], {}, "123")
    assert result["findings"] == [] and "invalid severity" in result["errors"][0]["error"]


def test_every_check_is_mapped_to_a_framework():
    mapping = load_mapping(MAPPING)
    assert [c.id for c in ALL_CHECKS if not mapping.get(c.id)] == []
    assert set(mapping) <= {c.id for c in ALL_CHECKS}, "mapping has entries for unknown checks"


def test_every_check_has_required_metadata():
    for c in ALL_CHECKS:
        assert c.id and c.service and c.remediation and c.severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"), c


@pytest.mark.parametrize("content", ["- just a list", "CHECK:\n  GDPR: Art. 32", "CHECK:\n  GDPR: [1]"])
def test_bad_mapping_files_are_rejected(tmp_path, content):
    path = tmp_path / "m.yaml"
    path.write_text(content)
    with pytest.raises(ValueError):
        load_mapping(str(path))
