# AWS Data Protection Auditor

A **read-only** audit tool for AWS. It runs 24 checks (S3, KMS, RDS, DynamoDB, EBS, ACM, load balancers,
Secrets Manager, Parameter Store, Access Analyzer, GuardDuty, Macie), stores every result as a *finding* with
evidence, maps findings to GDPR / HIPAA / PCI-DSS controls, and serves them through a REST **backend** to a
Streamlit **dashboard** (overview, findings, compliance matrix, risk register, scan comparison).

```
 AWS account  <--read-only API calls--  audit engine (auditor/core.py + auditor/checks/*)
                                              |  findings
                                              v
   CLI (run_audit.py) ----------------->  SQLite database  <------  REST backend (FastAPI, auditor/api.py)
        findings.json (optional)           (auditor.db)                         ^
                                                                                | HTTP + X-API-Key
                                                                       Streamlit dashboard (app.py)
```

## 1. Requirements
- Python **3.12 or 3.13** (Windows, macOS or Linux), about 400 MB free disk space.
- Real audits: an AWS **sandbox** account and a **read-only** IAM user/role (policy in `iam-policy.json`).
- No AWS account is needed for the demo (it uses a simulated AWS through `moto`).

## 2. Install
```powershell
git clone <repository-url>; cd aws-dp-auditor
python -m venv .venv
.venv\Scripts\Activate.ps1            # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt       # developers: pip install -r requirements-dev.txt
```

## 3. Run the backend and the dashboard (two terminals)
**Terminal 1 - backend** (API on http://127.0.0.1:8000, interactive docs on `/docs`):
```powershell
$env:AUDITOR_API_KEY = "a-long-random-secret"     # macOS/Linux: export AUDITOR_API_KEY=...
python -m uvicorn auditor.api:app --host 127.0.0.1 --port 8000
```
**Terminal 2 - dashboard** (the connection to the backend is just two environment variables):
```powershell
$env:AUDITOR_API_URL = "http://127.0.0.1:8000"
$env:AUDITOR_API_KEY = "a-long-random-secret"     # same value as the backend
python -m streamlit run app.py                     # opens http://localhost:8501
```
In the sidebar open **Run a new scan**, tick **Demo**, press **Start scan**. Run it twice to use **Compare scans**.
Start Streamlit with `streamlit run`, never with `python app.py`.

**Without a backend:** leave `AUDITOR_API_URL` unset. The dashboard then reads `findings.json`
(`python run_audit.py --demo`) or a file you upload.

## 4. Audit a real AWS account (read-only)
1. Create a read-only IAM user or role with `iam-policy.json` (or the AWS managed `SecurityAudit` policy) and run
   `aws configure --profile sandbox` on the computer that runs the **backend** (or the CLI).
2. From the dashboard: untick **Demo**, enter region and profile, **Start scan**. Or from the command line:
   ```powershell
   python run_audit.py --profile sandbox --region eu-west-1 --db auditor.db
   ```
   `--db` stores the scan in the same database the backend reads, so it appears in the dashboard.
3. Regional services (KMS, RDS, DynamoDB, EBS, ACM, ELB, secrets, detection) can be audited across up to 10 regions in one scan. Enter comma-separated region names in the dashboard (for example `us-east-1,eu-west-1`). Account-global S3 checks run once to avoid duplicate findings.

## 5. Configuration (environment variables)
| Variable | Used by | Default | Meaning |
|---|---|---|---|
| `AUDITOR_DB` | backend, CLI | `auditor.db` | SQLite file |
| `AUDITOR_API_KEY` | backend, dashboard | required | Every `/api/v1` call requires the matching `X-API-Key`; if missing, the API fails closed with HTTP 503 |
| `AUDITOR_ALLOW_UNAUTHENTICATED` | backend | `false` | Test-only escape hatch; keep false outside isolated tests |
| `AUDITOR_API_URL` | dashboard | none | Backend address; unset = file mode |
| `AUDITOR_MAPPING` | backend | `mappings/compliance.yaml` | Check-to-control mapping |
| `AUDITOR_CORS_ORIGINS` | backend | none | Allowed browser origins (comma separated) |

Copy `.env.example` to `.env` for Docker. **Never commit `.env`, `*.db` or `findings.json`.**

## 6. API reference (also at `/docs`)
All paths are under `/api/v1` except `/health`. Errors: 401 bad key, 404 not found, 409 scan already running, 422 invalid input.

| Method and path | Purpose |
|---|---|
| `GET /health` | Liveness (no key) |
| `GET /checks` | All 24 registered checks with severity, remediation, mapped controls |
| `GET /mapping-validation` | Mapping structure and coverage validation (not legal verification) |
| `POST /scans` | Start a scan in the background: `{"demo": true}` or `{"region": "eu-west-1", "profile": "sandbox"}` -> `202 {scan_id}` |
| `GET /scans`, `GET /scans/{id}` | List scans; status is RUNNING, COMPLETED, COMPLETED_WITH_ERRORS or FAILED |
| `DELETE /scans/{id}` | Delete a scan and its data |
| `POST /scans/import` | Store a `findings.json` produced by the CLI |
| `GET /scans/{id}/summary` | KPIs, open findings by severity/service, pass rate per framework |
| `GET /scans/{id}/findings?service=&severity=&status=&check=&limit=&offset=` | Filtered findings, most severe first |
| `GET /scans/{id}/findings.csv`, `GET /scans/{id}/export` | CSV, or the findings.json format |
| `GET /scans/{id}/report.pdf` | Download a PDF audit report |
| `GET /scans/{id}/compliance`, `.../compliance/{framework}` | Frameworks with pass rate; matrix per control |
| `GET /scans/{id}/risk-register`, `PATCH /scans/{id}/risks/{check_id}` | Risk register; set owner, status, likelihood, impact |
| `GET /scans/{old}/diff/{new}` | Fixed, regressed, new failures, still failing |

```bash
curl -H "X-API-Key: $AUDITOR_API_KEY" -X POST http://127.0.0.1:8000/api/v1/scans -H "Content-Type: application/json" -d '{"demo": true}'
curl -H "X-API-Key: $AUDITOR_API_KEY" "http://127.0.0.1:8000/api/v1/scans/1/findings?severity=CRITICAL&status=FAIL"
```

## 7. Security and roadmap implementation
- API authentication fails closed by default. Set the same strong random `AUDITOR_API_KEY` in backend and dashboard; never enable unauthenticated mode outside isolated tests.
- Real scans accept one or multiple AWS regions (maximum 10). S3 account-global checks run once; regional services run per selected region. Errors include the region.
- Check exceptions are retained with their exception type/message and shown in the dashboard. An errored check is never counted as PASS or FAIL.
- `GET /api/v1/mapping-validation` reports mapping coverage, unknown/missing check IDs and empty control lists. It cannot certify legal accuracy.
- `GET /api/v1/scans/{id}/report.pdf` and the dashboard download button generate a PDF report.
- Dashboard includes execution-error details, mapping coverage, and existing findings/compliance/risk/scan-comparison views.
- Docker Compose uses a required `.env` secret, health check, non-root container user and a persistent SQLite volume.

Compliance references are unverified suggestions until a qualified reviewer checks them against the current official GDPR, HIPAA and PCI-DSS publications. This tool is a technical audit aid, not a compliance certification.

## 8. Findings format (findings.json and `/export`)
```json
{"account": "123456789012", "scanned_at": "2026-10-08T10:00:00Z", "tool_version": "0.3.0",
 "findings": [{"id": "S3_ENCRYPTION_ENABLED:my-bucket", "service": "S3", "resource": "my-bucket",
               "check": "S3_ENCRYPTION_ENABLED", "severity": "HIGH", "status": "FAIL",
               "frameworks": {"PCI-DSS": ["3.5.1"]}, "remediation": "...", "evidence": {"observed": "...", "region": "eu-west-1"}}],
 "errors": [{"check": "S3_LIFECYCLE_CONFIGURED", "error": "ClientError: AccessDenied"}]}
```
A check that cannot run is listed in `errors`; it never stops the audit.

## 9. Project structure
```
auditor/core.py        Finding schema, BaseCheck contract, runner (error isolation, severity override)
auditor/checks/        s3.py kms.py encryption.py transit.py secrets.py detect.py  (+ registry in __init__.py)
auditor/service.py     Runs an audit (real or demo) and stores it; one scan at a time
auditor/store.py       SQLite store: scans, findings, compliance matrix, risk register, diff   (schema.sql)
auditor/api.py         FastAPI backend         auditor/settings.py  environment configuration
auditor/demo.py        Simulated AWS with flawed and secure resources (moto)
run_audit.py           CLI                      app.py  Streamlit dashboard
mappings/compliance.yaml   check id -> GDPR / HIPAA / PCI-DSS controls (UNVERIFIED, see below)
tests/                 pytest (moto + stubbed AWS responses + API tests)
```

## 10. Adding a check
1. In `auditor/checks/<area>.py` create a class extending `BaseCheck` with `id`, `service`, `severity`, `remediation`
   and `run(session)` that yields `(resource, passed, evidence)` (add a 4th item to override the severity of one result).
2. Add an instance to your module's list and make sure it is included in `auditor/checks/__init__.py`.
3. Add the check id and its controls to `mappings/compliance.yaml`; add the IAM actions to `iam-policy.json`.
4. Add a PASS test and a FAIL test in `tests/` (moto, or `stub` fixture for APIs moto lacks). `tests/test_core.py` fails if a check has no mapping.

## 11. Tests and quality
```powershell
python -m pytest                       # all tests, no AWS credentials needed
ruff check . ; ruff format --check .
bandit -r auditor run_audit.py ; pip-audit -r requirements.txt
```

## 12. Docker
`cp .env.example .env`, set `AUDITOR_API_KEY`, then `docker compose up --build`. Backend on `127.0.0.1:8000`,
dashboard on `127.0.0.1:8501`, database in a Docker volume.

## 13. Executable (Windows)
Tagged releases build `aws-dp-audit.exe` (CLI only; demo mode, backend and dashboard are not bundled) in CI.

## 14. Known limits and honest notes
- **Control references in `mappings/compliance.yaml` are NOT verified.** They are a starting point; the compliance
  lead must check each against the official PCI-DSS v4.0, HIPAA and GDPR text. The API reports `verified: false`.
- Demo mode skips Access Analyzer and Macie findings because the simulator does not implement them; GuardDuty
  appears as "not enabled". Those checks are covered by tests with stubbed AWS responses, **not yet run against a real account**.
- Detection checks read at most the first 50 findings per detector/analyzer (`truncated` in the evidence).
- One scan runs at a time; the API has no user accounts (one shared API key). Do not expose it to the internet.
- Findings describe weaknesses: treat the database and `findings.json` as sensitive.

## 15. Troubleshooting
| Problem | Fix |
|---|---|
| `missing ScriptRunContext` and no browser | Use `python -m streamlit run app.py` |
| Dashboard: "Cannot reach the backend" | Start the backend first; check `AUDITOR_API_URL` and the port |
| Dashboard: "backend rejected the API key" | `AUDITOR_API_KEY` must be identical in both terminals |
| Scan ends FAILED with `NoCredentialsError` | Configure the AWS profile on the machine that runs the backend |
| `AccessDenied` entries in `errors` | Attach `iam-policy.json` permissions to the user/role |
| `409 another scan is already running` | Wait for the running scan to finish |
| Install fails on a very new Python | Use Python 3.12 or 3.13 in a virtual environment |
