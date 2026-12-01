"""Service layer: runs an audit (real or demo) and stores the result. Used by the CLI and the API."""

from __future__ import annotations

import logging
import threading

import boto3

from auditor.checks import ALL_CHECKS
from auditor.core import TOOL_VERSION, check_metadata, load_mapping, run_checks
from auditor.store import Store

log = logging.getLogger("auditor")
_scan_lock = threading.Lock()  # one scan at a time: demo mode patches boto3 for the whole process


class ScanBusyError(Exception):
    """Another scan is already running."""


class DemoUnavailableError(Exception):
    """Demo mode needs the optional moto package."""


def run_audit(
    *, demo: bool, region: str, profile: str | None, mapping_path: str, regions: list[str] | None = None
) -> dict:
    """Run checks in one or more regions and merge results into one findings document."""
    mapping = load_mapping(mapping_path)
    if demo:
        try:
            from moto import mock_aws
        except ImportError as exc:
            raise DemoUnavailableError("Demo mode needs moto: pip install -r requirements.txt") from exc
        from auditor.demo import REGION, demo_checks, demo_setup, fake_credentials

        with fake_credentials(), mock_aws():
            demo_setup()
            session = boto3.Session(region_name=REGION)
            result = run_checks(
                session,
                demo_checks(),
                mapping,
                session.client("sts").get_caller_identity()["Account"],
                REGION,
            )
        result["account"] += " (DEMO - moto)"
        return result

    selected_regions = list(dict.fromkeys(regions or [region]))
    if not selected_regions or len(selected_regions) > 10:
        raise ValueError("select between 1 and 10 AWS regions")
    merged = {
        "account": "unknown",
        "scanned_at": None,
        "tool_version": TOOL_VERSION,
        "findings": [],
        "errors": [],
        "regions": selected_regions,
    }
    for index, current_region in enumerate(selected_regions):
        session = boto3.Session(profile_name=profile, region_name=current_region)
        try:
            account = session.client("sts").get_caller_identity()["Account"]
            if merged["account"] == "unknown":
                merged["account"] = account
            elif account != merged["account"]:
                raise RuntimeError("AWS profile resolved to different account IDs between regions")
        except Exception as exc:
            log.warning("Could not verify account in %s (%s: %s)", current_region, type(exc).__name__, exc)
            if merged["account"] == "unknown":
                merged["account"] = "unknown"
        # S3 buckets are account-global; run S3 checks once to avoid duplicate findings.
        checks = ALL_CHECKS if index == 0 else [c for c in ALL_CHECKS if c.service not in ("S3", "IAM")]
        result = run_checks(session, checks, mapping, merged["account"], current_region)
        merged["findings"].extend(result["findings"])
        merged["errors"].extend(result["errors"])
        merged["scanned_at"] = result["scanned_at"]
    return merged


def acquire_scan_slot() -> None:
    """Reserve the single scan slot or raise :class:`ScanBusyError`. Released by :func:`execute_scan`."""
    if not _scan_lock.acquire(blocking=False):
        raise ScanBusyError("another scan is already running")


def release_scan_slot() -> None:
    if _scan_lock.locked():
        _scan_lock.release()


def execute_scan(
    store: Store,
    scan_id: int,
    *,
    demo: bool,
    region: str,
    profile: str | None,
    mapping_path: str,
    regions: list[str] | None = None,
) -> None:
    """Run an audit for an existing RUNNING scan, store the result, release the slot. Never raises."""
    try:
        result = run_audit(
            demo=demo, region=region, profile=profile, mapping_path=mapping_path, regions=regions
        )
        store.save_result(scan_id, result, check_metadata(ALL_CHECKS))
        log.info(
            "scan %s finished: %d results, %d errors", scan_id, len(result["findings"]), len(result["errors"])
        )
    except Exception as exc:
        log.exception("scan %s failed", scan_id)
        store.fail_scan(scan_id, f"{type(exc).__name__}: {exc}")
    finally:
        release_scan_slot()


def new_scan(store: Store, *, demo: bool) -> int:
    """Create the RUNNING scan row (call after :func:`acquire_scan_slot`)."""
    return store.create_scan("demo" if demo else "aws", tool_version=TOOL_VERSION)
