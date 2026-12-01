"""REST backend (FastAPI). Start with:  python -m uvicorn auditor.api:app --host 127.0.0.1 --port 8000

Interactive documentation: http://127.0.0.1:8000/docs
"""

from __future__ import annotations

import csv
import hmac
import io
import json
import logging
import re
from typing import Literal

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
)
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from auditor import service
from auditor.checks import ALL_CHECKS
from auditor.core import SEVERITIES, TOOL_VERSION, load_mapping
from auditor.settings import Settings
from auditor.store import Store

log = logging.getLogger("auditor")
Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]


# ----------------------------------------------------------------------------- request models
class ScanRequest(BaseModel):
    """Start a scan. ``demo`` runs against a simulated AWS (no credentials needed)."""

    profile: str | None = Field(default=None, max_length=128, pattern=r"^[\w.\-@ ]+$")
    region: str = Field(default="us-east-1", pattern=r"^[a-z]{2}(-[a-z]+)+-\d$")
    demo: bool = False
    regions: list[str] | None = Field(default=None, min_length=1, max_length=10)

    @field_validator("regions")
    @classmethod
    def validate_regions(cls, value):
        if value is not None and any(not re.fullmatch(r"[a-z]{2}(-[a-z]+)+-\d", r) for r in value):
            raise ValueError("each region must be a valid AWS region name")
        if value is not None and len(set(value)) != len(value):
            raise ValueError("regions must not contain duplicates")
        return value


class FindingIn(BaseModel):
    id: str
    service: str
    resource: str
    check: str
    severity: Severity
    status: Literal["PASS", "FAIL"]
    frameworks: dict[str, list[str]] = {}
    remediation: str = ""
    evidence: dict = {}


class ErrorIn(BaseModel):
    check: str
    error: str
    region: str = ""


class ImportRequest(BaseModel):
    """A findings file produced by ``run_audit.py`` (same schema as findings.json)."""

    account: str = "unknown"
    scanned_at: str | None = None
    tool_version: str = ""
    findings: list[FindingIn]
    errors: list[ErrorIn] = []


class RiskUpdate(BaseModel):
    owner: str | None = Field(default=None, max_length=100)
    status: Literal["OPEN", "IN_PROGRESS", "MITIGATED", "ACCEPTED"] | None = None
    likelihood: int | None = Field(default=None, ge=1, le=5)
    impact: int | None = Field(default=None, ge=1, le=5)


# ----------------------------------------------------------------------------- app factory
def create_app(settings: Settings | None = None) -> FastAPI:
    """Build the application. Tests pass their own settings (temporary database)."""
    settings = settings or Settings()
    store = Store(settings.db_path)
    load_mapping(settings.mapping_path)  # fail fast on a broken mapping file
    interrupted = store.fail_running()
    if interrupted:
        log.warning("marked %d interrupted scan(s) as FAILED", interrupted)

    app = FastAPI(title="AWS Data Protection Auditor API", version=TOOL_VERSION)
    app.state.settings, app.state.store = settings, store
    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origins,
            allow_methods=["GET", "POST", "PATCH", "DELETE"],
            allow_headers=["X-API-Key", "Content-Type"],
        )

    def get_store(request: Request) -> Store:
        return request.app.state.store

    def require_key(request: Request, x_api_key: str | None = Header(default=None)) -> None:
        expected = request.app.state.settings.api_key
        if not expected and not request.app.state.settings.allow_unauthenticated:
            raise HTTPException(
                status_code=503, detail="API authentication is not configured; set AUDITOR_API_KEY"
            )
        if expected and not (x_api_key and hmac.compare_digest(x_api_key, expected)):
            raise HTTPException(status_code=401, detail="missing or invalid X-API-Key header")

    def must_exist(store: Store, scan_id: int) -> dict:
        scan = store.get_scan(scan_id)
        if scan is None:
            raise HTTPException(status_code=404, detail=f"scan {scan_id} not found")
        return scan

    @app.get("/health", tags=["system"])
    def health():
        """Liveness check (no key required)."""
        return {"status": "ok", "version": TOOL_VERSION, "checks": len(ALL_CHECKS)}

    api = APIRouter(prefix="/api/v1", dependencies=[Depends(require_key)])

    @api.get("/checks", tags=["system"])
    def list_checks(request: Request):
        """All registered checks with severity, remediation and the framework controls they map to."""
        mapping = load_mapping(request.app.state.settings.mapping_path)
        return [
            {
                "id": c.id,
                "service": c.service,
                "severity": c.severity,
                "remediation": c.remediation,
                "frameworks": mapping.get(c.id, {}),
            }
            for c in ALL_CHECKS
        ]

    @api.get("/mapping-validation", tags=["compliance"])
    def mapping_validation(request: Request):
        """Validate mapping structure and check coverage; this does not certify legal accuracy."""
        mapping = load_mapping(request.app.state.settings.mapping_path)
        known = {c.id for c in ALL_CHECKS}
        unknown = sorted(set(mapping) - known)
        missing = sorted(known - set(mapping))
        empty = sorted(
            k
            for k, frameworks in mapping.items()
            if not frameworks or any(not refs for refs in frameworks.values())
        )
        return {
            "valid_structure": not unknown and not empty,
            "total_checks": len(known),
            "mapped_checks": len(set(mapping) & known),
            "missing_checks": missing,
            "unknown_check_ids": unknown,
            "empty_control_lists": empty,
            "legal_accuracy_verified": False,
            "note": "References require manual review against current official framework publications.",
        }

    # ---- scans
    @api.post("/scans", status_code=202, tags=["scans"])
    def start_scan(
        body: ScanRequest, background: BackgroundTasks, request: Request, store: Store = Depends(get_store)
    ):
        """Start a scan in the background. Poll ``GET /scans/{id}`` until status is not RUNNING."""
        if body.demo:
            try:
                import moto  # noqa: F401
            except ImportError as exc:
                raise HTTPException(status_code=503, detail="demo mode needs the moto package") from exc
        try:
            service.acquire_scan_slot()
        except service.ScanBusyError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        try:
            scan_id = service.new_scan(store, demo=body.demo)
        except Exception:
            service.release_scan_slot()
            raise
        background.add_task(
            service.execute_scan,
            store,
            scan_id,
            demo=body.demo,
            region=body.region,
            regions=body.regions,
            profile=body.profile,
            mapping_path=request.app.state.settings.mapping_path,
        )
        return {"scan_id": scan_id, "status": "RUNNING"}

    @api.post("/scans/import", status_code=201, tags=["scans"])
    def import_scan(body: ImportRequest, store: Store = Depends(get_store)):
        """Store a findings.json produced by the CLI."""
        return {"scan_id": store.import_result(body.model_dump())}

    @api.get("/scans", tags=["scans"])
    def list_scans(limit: int = Query(100, ge=1, le=1000), store: Store = Depends(get_store)):
        return store.list_scans(limit)

    @api.get("/scans/{scan_id}", tags=["scans"])
    def get_scan(scan_id: int, store: Store = Depends(get_store)):
        return must_exist(store, scan_id)

    @api.delete("/scans/{scan_id}", status_code=204, tags=["scans"])
    def delete_scan(scan_id: int, store: Store = Depends(get_store)):
        must_exist(store, scan_id)
        store.delete_scan(scan_id)

    # ---- results
    @api.get("/scans/{scan_id}/summary", tags=["results"])
    def summary(scan_id: int, store: Store = Depends(get_store)):
        """KPIs, open findings by severity and service, pass rate per framework."""
        must_exist(store, scan_id)
        return store.summary(scan_id)

    @api.get("/scans/{scan_id}/findings", tags=["results"])
    def findings(
        scan_id: int,
        service: str | None = None,
        severity: Severity | None = None,
        status: Literal["PASS", "FAIL"] | None = None,
        check: str | None = None,
        limit: int = Query(500, ge=1, le=5000),
        offset: int = Query(0, ge=0),
        store: Store = Depends(get_store),
    ):
        """Findings with optional filters, most severe first."""
        must_exist(store, scan_id)
        total, items = store.get_findings(scan_id, service, severity, status, check, limit, offset)
        return {"total": total, "limit": limit, "offset": offset, "items": items}

    @api.get("/scans/{scan_id}/findings.csv", tags=["results"])
    def findings_csv(scan_id: int, store: Store = Depends(get_store)):
        """All findings as CSV."""
        must_exist(store, scan_id)
        _, items = store.get_findings(scan_id)
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(
            [
                "id",
                "service",
                "resource",
                "check",
                "severity",
                "status",
                "frameworks",
                "remediation",
                "evidence",
            ]
        )
        for f in items:
            writer.writerow(
                [
                    _csv_safe(v)
                    for v in (
                        f["id"],
                        f["service"],
                        f["resource"],
                        f["check"],
                        f["severity"],
                        f["status"],
                        "; ".join(f"{k} {'/'.join(v)}" for k, v in f["frameworks"].items()),
                        f["remediation"],
                        json.dumps(f["evidence"]),
                    )
                ]
            )
        return Response(
            out.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="findings-{scan_id}.csv"'},
        )

    @api.get("/scans/{scan_id}/export", tags=["results"])
    def export(scan_id: int, store: Store = Depends(get_store)):
        """The scan in the findings.json format (what the dashboard and the CLI use)."""
        must_exist(store, scan_id)
        return store.export_result(scan_id)

    @api.get("/scans/{scan_id}/report.pdf", tags=["reports"])
    def pdf_report(scan_id: int, store: Store = Depends(get_store)):
        """Download a concise PDF audit report. Compliance references remain unverified."""
        must_exist(store, scan_id)
        data = store.export_result(scan_id)
        output = io.BytesIO()
        doc = SimpleDocTemplate(output, pagesize=A4, title=f"AWS Security Audit {scan_id}")
        styles = getSampleStyleSheet()
        story = [Paragraph("AWS Data Protection Security Audit", styles["Title"]), Spacer(1, 10)]
        story.append(
            Paragraph(
                f"Scan #{scan_id} | Account: {data['account']} | Scanned: {data['scanned_at']}",
                styles["Normal"],
            )
        )
        story.append(Spacer(1, 12))
        fails = sum(1 for f in data["findings"] if f["status"] == "FAIL")
        passes = sum(1 for f in data["findings"] if f["status"] == "PASS")
        story.append(
            Paragraph(
                f"Checks with results: {len(data['findings'])} | "
                f"PASS: {passes} | FAIL: {fails} | "
                f"Errors: {len(data['errors'])}",
            )
        )
        rows = [["Check", "Service", "Status", "Severity", "Resource"]]
        rows.extend(
            [
                [f["check"], f["service"], f["status"], f["severity"], str(f["resource"])[:55]]
                for f in data["findings"]
            ]
        )
        table = Table(rows, repeatRows=1, colWidths=[105, 55, 48, 55, 180])
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0b3d75")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
                    ("FONTSIZE", (0, 0), (-1, -1), 7),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f2f5f8")]),
                ]
            )
        )
        story.extend(
            [
                table,
                Spacer(1, 12),
                Paragraph(
                    "NOT legal certification. A qualified reviewer must "
                    "verify every control against the current official "
                    "framework text.",
                    styles["Italic"],
                ),
            ]
        )
        if data["errors"]:
            story.extend([Spacer(1, 10), Paragraph("Check execution errors", styles["Heading2"])])
            for err in data["errors"]:
                story.append(Paragraph(f"{err['check']}: {err['error']}", styles["Normal"]))
        doc.build(story)
        return Response(
            output.getvalue(),
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="aws-audit-{scan_id}.pdf"'},
        )

    @api.get("/scans/{scan_id}/compliance", tags=["compliance"])
    def frameworks(scan_id: int, store: Store = Depends(get_store)):
        """Frameworks present in the scan with their pass rate."""
        must_exist(store, scan_id)
        rates = store.pass_rates(scan_id)
        return [{"framework": f, "pass_rate": rates.get(f, 0)} for f in store.frameworks(scan_id)]

    @api.get("/scans/{scan_id}/compliance/{framework}", tags=["compliance"])
    def compliance(scan_id: int, framework: str, store: Store = Depends(get_store)):
        """Compliance matrix per control and check. ``verified`` stays false until the control is reviewed."""
        must_exist(store, scan_id)
        rows = store.compliance_matrix(scan_id, framework)
        if not rows:
            raise HTTPException(
                status_code=404, detail=f"no controls for framework {framework!r} in this scan"
            )
        return rows

    @api.get("/scans/{scan_id}/risk-register", tags=["risk"])
    def risk_register(scan_id: int, store: Store = Depends(get_store)):
        """Risk register built from the failing checks (likelihood x impact)."""
        must_exist(store, scan_id)
        return store.risk_register(scan_id)

    @api.patch("/scans/{scan_id}/risks/{check_id}", tags=["risk"])
    def update_risk(scan_id: int, check_id: str, body: RiskUpdate, store: Store = Depends(get_store)):
        """Set owner, status, likelihood or impact of a risk entry."""
        must_exist(store, scan_id)
        try:
            return store.update_risk(scan_id, check_id, **body.model_dump())
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @api.get("/scans/{old_id}/diff/{new_id}", tags=["results"])
    def diff(old_id: int, new_id: int, store: Store = Depends(get_store)):
        """Compare two scans: fixed, regressed, new failures, still failing."""
        must_exist(store, old_id)
        must_exist(store, new_id)
        return store.diff(old_id, new_id)

    app.include_router(api)
    return app


def _csv_safe(value) -> str:
    """Prevent spreadsheet formula injection in exported CSV cells."""
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@") else text


_app: FastAPI | None = None


def __getattr__(name: str):
    """Create the default application on first access (``uvicorn auditor.api:app``), not at import time."""
    global _app
    if name == "app":
        if _app is None:
            _app = create_app()
        return _app
    raise AttributeError(name)


__all__ = ["create_app", "SEVERITIES"]
