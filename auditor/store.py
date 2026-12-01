"""SQLite persistence: scan history, findings, compliance matrix, risk register and scan comparison.

One short-lived connection is opened per operation, so the store is safe to use from web workers
and background threads.
"""

from __future__ import annotations

import datetime as dt
import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path

SCHEMA = Path(__file__).with_name("schema.sql")
SEVERITY_ORDER = "CASE f.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END"
LIKELIHOOD = {"CRITICAL": 4, "HIGH": 4, "MEDIUM": 3, "LOW": 2}
IMPACT = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2}
RISK_STATUSES = ("OPEN", "IN_PROGRESS", "MITIGATED", "ACCEPTED")


def rating(score: int) -> str:
    """Risk rating from likelihood x impact."""
    return "Low" if score <= 6 else "Medium" if score <= 12 else "High"


def now_iso() -> str:
    return dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class Store:
    """Database access layer."""

    def __init__(self, path: str):
        self.path = path
        with self.tx() as db:
            db.executescript(SCHEMA.read_text(encoding="utf-8"))
            columns = {row[1] for row in db.execute("PRAGMA table_info(scan_error)")}
            if "region" not in columns:
                db.execute("ALTER TABLE scan_error ADD COLUMN region TEXT NOT NULL DEFAULT ''")

    @contextmanager
    def tx(self):
        """Yield a connection inside a transaction (commit on success, rollback on error)."""
        db = sqlite3.connect(self.path, timeout=30)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    # ------------------------------------------------------------------ scans
    def create_scan(
        self, mode: str, account: str = "pending", scanned_at: str | None = None, tool_version: str = ""
    ) -> int:
        """Insert a scan in RUNNING state and return its id."""
        with self.tx() as db:
            cur = db.execute(
                "INSERT INTO scan(account_id, scanned_at, tool_version, mode) VALUES (?,?,?,?)",
                (account, scanned_at or now_iso(), tool_version, mode),
            )
            return cur.lastrowid

    def fail_scan(self, scan_id: int, message: str) -> None:
        with self.tx() as db:
            db.execute(
                "UPDATE scan SET status='FAILED', error_message=? WHERE scan_id=?", (message[:500], scan_id)
            )

    def fail_running(self) -> int:
        """Mark scans left RUNNING by a crashed process as FAILED; return how many."""
        with self.tx() as db:
            cur = db.execute(
                "UPDATE scan SET status='FAILED', error_message='interrupted (server restarted)' WHERE status='RUNNING'"
            )
            return cur.rowcount

    def save_result(self, scan_id: int, result: dict, registry: dict | None = None) -> None:
        """Store a finished audit (the findings-file dictionary) under an existing scan id."""
        findings, errors = result["findings"], result.get("errors", [])
        meta = dict(registry or {})
        for f in findings:
            meta.setdefault(
                f["check"],
                {"service": f["service"], "severity": f["severity"], "remediation": f["remediation"]},
            )
        for e in errors:
            meta.setdefault(e["check"], {"service": "UNKNOWN", "severity": "LOW", "remediation": ""})
        account = result.get("account", "unknown")
        with self.tx() as db:
            for check_id, m in meta.items():
                db.execute(
                    "INSERT INTO check_def(check_id, service, severity, remediation) VALUES (?,?,?,?) "
                    "ON CONFLICT(check_id) DO UPDATE SET service=excluded.service, severity=excluded.severity, "
                    "remediation=excluded.remediation",
                    (check_id, m["service"], m["severity"], m.get("remediation", "")),
                )
            resources: dict[tuple, int] = {}
            mapped: set[str] = set()
            failing_severity: dict[str, str] = {}
            order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
            for f in findings:
                region = (f.get("evidence") or {}).get("region", "") or ""
                key = (f["service"], f["resource"], region)
                if key not in resources:
                    db.execute(
                        "INSERT OR IGNORE INTO resource(account_id, service, name, region) VALUES (?,?,?,?)",
                        (account, f["service"], f["resource"], region),
                    )
                    resources[key] = db.execute(
                        "SELECT resource_id FROM resource WHERE account_id=? AND service=? AND name=? AND region=?",
                        (account, f["service"], f["resource"], region),
                    ).fetchone()[0]
                db.execute(
                    "INSERT OR REPLACE INTO finding(scan_id, check_id, resource_id, severity, status, evidence) VALUES (?,?,?,?,?,?)",
                    (
                        scan_id,
                        f["check"],
                        resources[key],
                        f["severity"],
                        f["status"],
                        json.dumps(f.get("evidence") or {}),
                    ),
                )
                if f["check"] not in mapped:
                    mapped.add(f["check"])
                    for fw, controls in (f.get("frameworks") or {}).items():
                        db.execute("INSERT OR IGNORE INTO framework(name) VALUES (?)", (fw,))
                        fw_id = db.execute(
                            "SELECT framework_id FROM framework WHERE name=?", (fw,)
                        ).fetchone()[0]
                        for ref in controls:
                            db.execute(
                                "INSERT OR IGNORE INTO control(framework_id, reference) VALUES (?,?)",
                                (fw_id, ref),
                            )
                            cid = db.execute(
                                "SELECT control_id FROM control WHERE framework_id=? AND reference=?",
                                (fw_id, ref),
                            ).fetchone()[0]
                            db.execute(
                                "INSERT OR IGNORE INTO check_control(check_id, control_id) VALUES (?,?)",
                                (f["check"], cid),
                            )
                if f["status"] == "FAIL":
                    cur = failing_severity.get(f["check"])
                    if cur is None or order.index(f["severity"]) < order.index(cur):
                        failing_severity[f["check"]] = f["severity"]
            for e in errors:
                db.execute(
                    "INSERT INTO scan_error(scan_id, check_id, message, region) VALUES (?,?,?,?)",
                    (scan_id, e["check"], e["error"], e.get("region", "")),
                )
            for check_id, sev in failing_severity.items():
                db.execute(
                    "INSERT OR IGNORE INTO risk_entry(scan_id, check_id, likelihood, impact) VALUES (?,?,?,?)",
                    (scan_id, check_id, LIKELIHOOD[sev], IMPACT[sev]),
                )
            db.execute(
                "UPDATE scan SET account_id=?, scanned_at=?, tool_version=?, status=?, error_message=NULL WHERE scan_id=?",
                (
                    account,
                    result.get("scanned_at") or now_iso(),
                    result.get("tool_version", ""),
                    "COMPLETED_WITH_ERRORS" if errors else "COMPLETED",
                    scan_id,
                ),
            )

    def import_result(self, result: dict, mode: str = "import", registry: dict | None = None) -> int:
        """Create a scan from a findings-file dictionary and store it."""
        scan_id = self.create_scan(
            mode,
            result.get("account", "unknown"),
            result.get("scanned_at") or now_iso(),
            result.get("tool_version", ""),
        )
        try:
            self.save_result(scan_id, result, registry)
        except Exception:
            self.delete_scan(scan_id)
            raise
        return scan_id

    _SCAN_SQL = (
        "SELECT s.*, (SELECT COUNT(*) FROM finding WHERE scan_id=s.scan_id) AS findings, "
        "(SELECT COUNT(*) FROM finding WHERE scan_id=s.scan_id AND status='FAIL') AS failures, "
        "(SELECT COUNT(*) FROM scan_error WHERE scan_id=s.scan_id) AS errors FROM scan s"
    )

    def list_scans(self, limit: int = 100) -> list[dict]:
        with self.tx() as db:
            return [
                dict(r) for r in db.execute(f"{self._SCAN_SQL} ORDER BY s.scan_id DESC LIMIT ?", (limit,))
            ]

    def get_scan(self, scan_id: int) -> dict | None:
        with self.tx() as db:
            row = db.execute(f"{self._SCAN_SQL} WHERE s.scan_id=?", (scan_id,)).fetchone()
            return dict(row) if row else None

    def delete_scan(self, scan_id: int) -> bool:
        with self.tx() as db:
            return db.execute("DELETE FROM scan WHERE scan_id=?", (scan_id,)).rowcount > 0

    # --------------------------------------------------------------- findings
    def get_findings(
        self, scan_id: int, service=None, severity=None, status=None, check=None, limit=None, offset=0
    ) -> tuple[int, list[dict]]:
        """Return (total matching, one page of findings) in the findings-file format."""
        where, args = ["f.scan_id=?"], [scan_id]
        for col, val in (
            ("cd.service", service),
            ("f.severity", severity),
            ("f.status", status),
            ("f.check_id", check),
        ):
            if val:
                where.append(f"{col}=?")
                args.append(val)
        cond = " AND ".join(where)
        with self.tx() as db:
            total = db.execute(
                f"SELECT COUNT(*) FROM finding f JOIN check_def cd ON cd.check_id=f.check_id WHERE {cond}",  # nosec B608
                args,
            ).fetchone()[0]
            # Column names in `cond` come from a fixed whitelist above; every value is a bound parameter.
            sql = (
                "SELECT f.check_id, cd.service, r.name AS resource, f.severity, f.status, f.evidence, cd.remediation "
                "FROM finding f JOIN check_def cd ON cd.check_id=f.check_id JOIN resource r ON r.resource_id=f.resource_id "
                f"WHERE {cond} ORDER BY {SEVERITY_ORDER}, f.check_id, r.name"  # nosec B608
            )
            if limit is not None:
                sql += " LIMIT ? OFFSET ?"
                args += [limit, offset]
            rows = db.execute(sql, args).fetchall()
            fw: dict[str, dict] = {}
            for r in db.execute(
                "SELECT cc.check_id, fw.name AS framework, c.reference FROM check_control cc "
                "JOIN control c ON c.control_id=cc.control_id JOIN framework fw ON fw.framework_id=c.framework_id "
                "ORDER BY fw.name, c.reference"
            ):
                fw.setdefault(r["check_id"], {}).setdefault(r["framework"], []).append(r["reference"])
        items = [
            {
                "id": f"{r['check_id']}:{r['resource']}",
                "service": r["service"],
                "resource": r["resource"],
                "check": r["check_id"],
                "severity": r["severity"],
                "status": r["status"],
                "frameworks": fw.get(r["check_id"], {}),
                "remediation": r["remediation"],
                "evidence": json.loads(r["evidence"]),
            }
            for r in rows
        ]
        return total, items

    def export_result(self, scan_id: int) -> dict | None:
        """Rebuild the findings-file dictionary of a stored scan."""
        scan = self.get_scan(scan_id)
        if not scan:
            return None
        _, items = self.get_findings(scan_id)
        with self.tx() as db:
            errors = [
                {"check": r["check_id"], "error": r["message"], "region": r["region"]}
                for r in db.execute(
                    "SELECT check_id, message, region FROM scan_error WHERE scan_id=? ORDER BY error_id",
                    (scan_id,),
                )
            ]
        return {
            "account": scan["account_id"],
            "scanned_at": scan["scanned_at"],
            "tool_version": scan["tool_version"],
            "findings": items,
            "errors": errors,
        }

    def summary(self, scan_id: int) -> dict:
        """KPIs of a scan: totals, open findings by severity and service, pass rate per framework."""
        with self.tx() as db:
            total = db.execute("SELECT COUNT(*) FROM finding WHERE scan_id=?", (scan_id,)).fetchone()[0]
            passed = db.execute(
                "SELECT COUNT(*) FROM finding WHERE scan_id=? AND status='PASS'", (scan_id,)
            ).fetchone()[0]
            by_sev = {
                r[0]: r[1]
                for r in db.execute(
                    "SELECT severity, COUNT(*) FROM finding WHERE scan_id=? AND status='FAIL' GROUP BY severity",
                    (scan_id,),
                )
            }
            by_svc = {
                r[0]: r[1]
                for r in db.execute(
                    "SELECT cd.service, COUNT(*) FROM finding f JOIN check_def cd ON cd.check_id=f.check_id "
                    "WHERE f.scan_id=? AND f.status='FAIL' GROUP BY cd.service ORDER BY 2 DESC",
                    (scan_id,),
                )
            }
            services = db.execute(
                "SELECT COUNT(DISTINCT cd.service) FROM finding f JOIN check_def cd ON cd.check_id=f.check_id WHERE f.scan_id=?",
                (scan_id,),
            ).fetchone()[0]
        sev = {s: by_sev.get(s, 0) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
        return {
            "resources_checked": total,
            "open_findings": total - passed,
            "critical_high": sev["CRITICAL"] + sev["HIGH"],
            "pass_rate": round(100 * passed / total) if total else 0,
            "services_scanned": services,
            "open_by_severity": sev,
            "open_by_service": by_svc,
            "framework_pass_rate": self.pass_rates(scan_id),
        }

    # ------------------------------------------------------------- compliance
    def pass_rates(self, scan_id: int) -> dict[str, int]:
        """Percentage of PASS findings per framework (each finding counted once per framework)."""
        with self.tx() as db:
            rows = db.execute(
                "SELECT name, COUNT(*) AS total, SUM(status='PASS') AS passed FROM ("
                " SELECT DISTINCT fw.name AS name, f.finding_id AS fid, f.status AS status FROM finding f"
                " JOIN check_control cc ON cc.check_id=f.check_id JOIN control c ON c.control_id=cc.control_id"
                " JOIN framework fw ON fw.framework_id=c.framework_id WHERE f.scan_id=?) GROUP BY name ORDER BY name",
                (scan_id,),
            ).fetchall()
        return {r["name"]: round(100 * r["passed"] / r["total"]) for r in rows}

    def compliance_matrix(self, scan_id: int, framework: str) -> list[dict]:
        """One row per (control, check): PASS only if no resource fails."""
        with self.tx() as db:
            rows = db.execute(
                "SELECT c.reference AS control, c.verified, cd.check_id AS \"check\", SUM(f.status='FAIL') AS failing, COUNT(*) AS total "
                "FROM control c JOIN framework fw ON fw.framework_id=c.framework_id "
                "JOIN check_control cc ON cc.control_id=c.control_id JOIN check_def cd ON cd.check_id=cc.check_id "
                "JOIN finding f ON f.check_id=cd.check_id AND f.scan_id=? WHERE fw.name=? "
                "GROUP BY c.control_id, cd.check_id ORDER BY c.reference, cd.check_id",
                (scan_id, framework),
            ).fetchall()
        return [
            {
                "control": r["control"],
                "check": r["check"],
                "status": "FAIL" if r["failing"] else "PASS",
                "resources_failing": r["failing"],
                "resources_checked": r["total"],
                "verified": bool(r["verified"]),
            }
            for r in rows
        ]

    def frameworks(self, scan_id: int) -> list[str]:
        with self.tx() as db:
            return [
                r[0]
                for r in db.execute(
                    "SELECT DISTINCT fw.name FROM finding f JOIN check_control cc ON cc.check_id=f.check_id "
                    "JOIN control c ON c.control_id=cc.control_id JOIN framework fw ON fw.framework_id=c.framework_id "
                    "WHERE f.scan_id=? ORDER BY fw.name",
                    (scan_id,),
                )
            ]

    # -------------------------------------------------------------- risk register
    def risk_register(self, scan_id: int) -> list[dict]:
        with self.tx() as db:
            rows = db.execute(
                "SELECT re.check_id, cd.service, cd.severity, cd.remediation, re.likelihood, re.impact, re.score, re.owner, re.status, "
                "(SELECT COUNT(*) FROM finding f WHERE f.scan_id=re.scan_id AND f.check_id=re.check_id AND f.status='FAIL') AS resources_failing "
                "FROM risk_entry re JOIN check_def cd ON cd.check_id=re.check_id WHERE re.scan_id=? ORDER BY re.score DESC, re.check_id",
                (scan_id,),
            ).fetchall()
        return [{**dict(r), "rating": rating(r["score"])} for r in rows]

    def update_risk(
        self, scan_id: int, check_id: str, owner=None, status=None, likelihood=None, impact=None
    ) -> dict:
        """Change owner, status, likelihood or impact of one risk entry. Raises LookupError / ValueError."""
        if status is not None and status not in RISK_STATUSES:
            raise ValueError(f"status must be one of {RISK_STATUSES}")
        for name, val in (("likelihood", likelihood), ("impact", impact)):
            if val is not None and not 1 <= val <= 5:
                raise ValueError(f"{name} must be between 1 and 5")
        sets, args = [], []
        for col, val in (
            ("owner", owner),
            ("status", status),
            ("likelihood", likelihood),
            ("impact", impact),
        ):
            if val is not None:
                sets.append(f"{col}=?")
                args.append(val)
        with self.tx() as db:
            if sets:
                cur = db.execute(
                    f"UPDATE risk_entry SET {', '.join(sets)} WHERE scan_id=? AND check_id=?",  # nosec B608
                    [*args, scan_id, check_id],
                )
                if cur.rowcount == 0:
                    raise LookupError("risk entry not found")
            elif not db.execute(
                "SELECT 1 FROM risk_entry WHERE scan_id=? AND check_id=?", (scan_id, check_id)
            ).fetchone():
                raise LookupError("risk entry not found")
        return next(r for r in self.risk_register(scan_id) if r["check_id"] == check_id)

    # ----------------------------------------------------------------- comparison
    def _states(self, db, scan_id: int) -> dict[tuple[str, str], str]:
        return {
            (r["check_id"], r["name"]): r["status"]
            for r in db.execute(
                "SELECT f.check_id, r.name, f.status FROM finding f JOIN resource r ON r.resource_id=f.resource_id WHERE f.scan_id=?",
                (scan_id,),
            )
        }

    def diff(self, old_id: int, new_id: int) -> dict:
        """Compare two scans: what was fixed, what got worse, what is new and what still fails."""
        with self.tx() as db:
            old, new = self._states(db, old_id), self._states(db, new_id)
        out = {"fixed": [], "regressed": [], "new_failures": [], "still_failing": [], "removed_failing": []}
        for key, status in new.items():
            before = old.get(key)
            if status == "FAIL" and before == "FAIL":
                out["still_failing"].append(key)
            elif status == "FAIL" and before == "PASS":
                out["regressed"].append(key)
            elif status == "FAIL" and before is None:
                out["new_failures"].append(key)
            elif status == "PASS" and before == "FAIL":
                out["fixed"].append(key)
        out["removed_failing"] = [k for k, v in old.items() if v == "FAIL" and k not in new]
        result = {name: [{"check": c, "resource": r} for c, r in sorted(keys)] for name, keys in out.items()}
        result["counts"] = {name: len(items) for name, items in result.items()}
        return result
