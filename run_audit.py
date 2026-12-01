"""Command-line runner for the AWS Data Protection Auditor (read-only).

Examples:
    python run_audit.py --demo                       # simulated AWS (moto), no credentials needed
    python run_audit.py --profile sandbox            # real AWS account, read-only calls only
    python run_audit.py --demo --db auditor.db       # also store the scan in the backend database

Exit codes: 0 = audit finished, 2 = bad input or missing optional dependency.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import sys

from auditor.checks import ALL_CHECKS
from auditor.core import check_metadata
from auditor.service import DemoUnavailableError, run_audit
from auditor.settings import resource_path
from auditor.store import Store

log = logging.getLogger("auditor")
REGION_PATTERN = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d$")  # e.g. eu-west-1


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse and validate command-line arguments."""
    ap = argparse.ArgumentParser(description="AWS Data Protection Auditor (read-only)")
    ap.add_argument("--profile", help="AWS named profile (default: standard credential chain)")
    ap.add_argument(
        "--region", default="us-east-1", help="region to audit for regional services, e.g. eu-west-1"
    )
    ap.add_argument("--output", default="findings.json", help="findings file to write")
    ap.add_argument(
        "--db", help="also store the scan in this SQLite database (the backend reads the same file)"
    )
    ap.add_argument("--mapping", default=resource_path(os.path.join("mappings", "compliance.yaml")))
    ap.add_argument("--demo", action="store_true", help="run against simulated AWS (needs moto)")
    ap.add_argument("-v", "--verbose", action="store_true", help="show debug logging")
    args = ap.parse_args(argv)
    if not REGION_PATTERN.match(args.region):
        ap.error(f"invalid region name: {args.region!r}")
    if not os.path.isfile(args.mapping):
        ap.error(f"mapping file not found: {args.mapping}")
    return args


def main(argv: list[str] | None = None) -> int:
    """Entry point. Returns the process exit code."""
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO, format="%(levelname)s %(message)s"
    )
    logging.getLogger("botocore").setLevel(logging.WARNING)  # hide credential-source noise

    try:
        result = run_audit(
            demo=args.demo, region=args.region, profile=args.profile, mapping_path=args.mapping
        )
    except DemoUnavailableError as exc:
        log.error("%s (not bundled in the .exe)", exc)
        return 2

    with open(args.output, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=1)
    fails = sum(1 for f in result["findings"] if f["status"] == "FAIL")
    print(f"{len(result['findings'])} results, {fails} FAIL, {len(result['errors'])} errors -> {args.output}")
    for err in result["errors"]:
        print(f"  ERROR: {err['check']} {err['error']}")
    if args.db:
        scan_id = Store(args.db).import_result(
            result, "demo" if args.demo else "aws", check_metadata(ALL_CHECKS)
        )
        print(f"stored as scan {scan_id} in {args.db}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
