"""Streamlit dashboard for the AWS Data Protection Auditor.

Two data sources:
  * Backend API  - set AUDITOR_API_URL (and AUDITOR_API_KEY if the backend needs a key); scans are read from
                   the backend, new scans can be started, risk status can be edited, scans can be compared.
  * File         - reads findings.json (or an uploaded file); no backend needed.

Start with:  python -m streamlit run app.py
"""

import json
import os
import time

import pandas as pd
import requests
import streamlit as st

st.set_page_config(page_title="AWS Data Protection Auditor", page_icon="🔐", layout="wide")

SEV = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
RISK_STATUS = ["OPEN", "IN_PROGRESS", "MITIGATED", "ACCEPTED"]
API_URL = os.environ.get("AUDITOR_API_URL", "").rstrip("/")
API_KEY = os.environ.get("AUDITOR_API_KEY", "")
IMPACT = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2}
LIKELIHOOD = {"CRITICAL": 4, "HIGH": 4, "MEDIUM": 3, "LOW": 2}


def api(method: str, path: str, **kwargs):
    """Call the backend. Shows an error and stops the page if the backend is unreachable or refuses."""
    try:
        resp = requests.request(
            method,
            f"{API_URL}/api/v1{path}",
            headers={"X-API-Key": API_KEY} if API_KEY else {},
            timeout=30,
            **kwargs,
        )
    except requests.RequestException as exc:
        st.error(f"Cannot reach the backend at {API_URL}: {exc}")
        st.stop()
    if resp.status_code == 401:
        st.error("The backend rejected the API key. Set AUDITOR_API_KEY to the same value as the backend.")
        st.stop()
    if resp.status_code >= 400:
        detail = (
            resp.json().get("detail", resp.text)
            if resp.headers.get("content-type", "").startswith("application/json")
            else resp.text
        )
        raise RuntimeError(f"{resp.status_code}: {detail}")
    return resp.json() if resp.content else None


def rating(score: int) -> str:
    return "Low" if score <= 6 else "Medium" if score <= 12 else "High"


# ------------------------------------------------------------------------------------ sidebar: data source
st.sidebar.title("🔐 Auditor")
use_api = bool(API_URL)
if API_URL:
    use_api = st.sidebar.radio("Data source", ["Backend API", "File"], horizontal=True) == "Backend API"

scan_id = None
if use_api:
    scans = api("GET", "/scans")
    done = [s for s in scans if s["status"] in ("COMPLETED", "COMPLETED_WITH_ERRORS")]
    with st.sidebar.expander("Run a new scan"):
        demo = st.checkbox("Demo (simulated AWS)", value=True)
        regions_text = st.text_input("AWS regions (comma-separated)", "us-east-1", disabled=demo)
        regions = [r.strip() for r in regions_text.split(",") if r.strip()]
        region = regions[0] if regions else "us-east-1"
        profile = st.text_input("AWS profile (optional)", "", disabled=demo)
        if st.button("Start scan"):
            try:
                started = api(
                    "POST",
                    "/scans",
                    json={
                        "demo": demo,
                        "region": region,
                        "regions": (regions or [region]) if not demo else None,
                        "profile": profile or None,
                    },
                )
                with st.spinner("Scan running..."):
                    for _ in range(300):
                        state = api("GET", f"/scans/{started['scan_id']}")
                        if state["status"] != "RUNNING":
                            break
                        time.sleep(1)
                if state["status"] == "FAILED":
                    st.error(f"Scan failed: {state['error_message']}")
                else:
                    st.rerun()
            except RuntimeError as exc:
                st.error(str(exc))
    if not done:
        st.info("No finished scans yet. Start one in the sidebar (tick Demo to try it without AWS).")
        st.stop()
    labels = {
        s["scan_id"]: f"#{s['scan_id']}  {s['scanned_at']}  {s['mode']}  ({s['failures']} FAIL)" for s in done
    }
    scan_id = st.sidebar.selectbox("Scan", list(labels), format_func=labels.get)
    raw = api("GET", f"/scans/{scan_id}/export")
    st.sidebar.caption(f"Backend: {API_URL}")
else:
    up = st.sidebar.file_uploader("Load findings.json (from the CLI runner)", type="json")
    src = "findings.json" if os.path.exists("findings.json") else "sample_findings.json"
    raw = json.load(up) if up else json.load(open(src, encoding="utf-8"))
    st.sidebar.caption("Showing: " + ("uploaded file" if up else src))
if raw.get("errors"):
    st.sidebar.warning(f"{len(raw['errors'])} check execution error(s). These are not PASS or FAIL results.")
    with st.expander("Inspect check execution errors", expanded=True):
        st.dataframe(pd.DataFrame(raw["errors"]), width="stretch", hide_index=True)
if use_api and scan_id is not None:
    try:
        report = requests.get(
            f"{API_URL}/api/v1/scans/{scan_id}/report.pdf",
            headers={"X-API-Key": API_KEY} if API_KEY else {},
            timeout=60,
        )
        if report.ok:
            st.sidebar.download_button(
                "Download PDF audit report", report.content, f"aws-audit-{scan_id}.pdf", "application/pdf"
            )
        else:
            st.sidebar.warning(f"PDF report unavailable: HTTP {report.status_code}")
    except requests.RequestException as exc:
        st.sidebar.warning(f"Could not retrieve PDF report: {exc}")

df = pd.DataFrame(raw["findings"])
if df.empty:
    st.warning("This scan has no findings with a PASS/FAIL result.")
    if not raw.get("errors"):
        st.info("No findings and no execution errors were returned.")
    st.stop()
df["frameworks_txt"] = df["frameworks"].apply(lambda d: ", ".join(f"{k} {'/'.join(v)}" for k, v in d.items()))

svc = st.sidebar.multiselect("Service", sorted(df.service.unique()), default=sorted(df.service.unique()))
sev = st.sidebar.multiselect("Severity", SEV, default=SEV)
sta = st.sidebar.multiselect("Status", ["FAIL", "PASS"], default=["FAIL", "PASS"])
fdf = df[df.service.isin(svc) & df.severity.isin(sev) & df.status.isin(sta)]

# one row per (framework, control, finding) for the compliance views
rows = [
    {"framework": fw, "control": c, "check": f["check"], "status": f["status"], "finding": f["id"]}
    for _, f in df.iterrows()
    for fw, ctrls in f["frameworks"].items()
    for c in ctrls
]
comp = pd.DataFrame(rows, columns=["framework", "control", "check", "status", "finding"])

st.title("AWS Data Protection Auditor")
st.caption(f"Account: {raw.get('account', '-')} · Scan time: {raw.get('scanned_at', '-')} · Read-only audit")
names = ["Overview", "Findings", "Compliance matrix", "Risk register"] + (
    ["Compare scans"] if use_api else []
)
tabs = st.tabs(names)

# ------------------------------------------------------------------------------------ overview
with tabs[0]:
    fails = df[df.status == "FAIL"]
    c = st.columns(5)
    c[0].metric("Resources checked", len(df))
    c[1].metric("Open findings", len(fails))
    c[2].metric("Critical + High", int(fails.severity.isin(["CRITICAL", "HIGH"]).sum()))
    c[3].metric("Overall pass rate", f"{round(100 * (df.status == 'PASS').mean())}%")
    c[4].metric("Services scanned", df.service.nunique())
    if raw.get("errors"):
        st.warning(f"{len(raw['errors'])} checks could not be evaluated. Review the error details above.")
    a, b = st.columns(2)
    a.subheader("Open findings by severity")
    a.bar_chart(fails.severity.value_counts().reindex(SEV).fillna(0))
    b.subheader("Open findings by service")
    b.bar_chart(fails.service.value_counts())
    st.subheader("Pass rate by framework")
    uniq = comp.drop_duplicates(["framework", "finding"])
    st.bar_chart((uniq.assign(ok=uniq.status.eq("PASS")).groupby("framework").ok.mean() * 100).round(0))

# ------------------------------------------------------------------------------------ findings
with tabs[1]:
    st.subheader(f"{len(fdf)} findings")
    st.dataframe(
        fdf[["id", "service", "resource", "check", "severity", "status", "frameworks_txt"]],
        width="stretch",
        hide_index=True,
    )
    if len(fdf):
        pick = st.selectbox("Inspect finding", fdf.id)
        f = df[df.id == pick].iloc[0]
        st.markdown(f"**{f['check']}** on `{f['resource']}`: **{f['status']}** ({f['severity']})")
        st.json(f["evidence"])
        st.info("Remediation: " + f["remediation"])
    st.download_button(
        "Download filtered findings (CSV)",
        fdf.drop(columns=["frameworks", "evidence"]).to_csv(index=False),
        "findings.csv",
    )

# ------------------------------------------------------------------------------------ compliance
with tabs[2]:
    if comp.empty:
        st.info("No findings are mapped to a framework.")
    else:
        fw = st.selectbox("Framework", sorted(comp.framework.unique()))
        if use_api:
            mat = pd.DataFrame(api("GET", f"/scans/{scan_id}/compliance/{fw}"))
            mat["verified"] = mat["verified"].map({True: "yes", False: "NOT VERIFIED"})
            mat = mat[["control", "check", "status", "resources_failing", "verified"]]
        else:
            m = comp[comp.framework == fw]
            mat = (
                m.groupby(["control", "check"])
                .status.apply(lambda s: "FAIL" if (s == "FAIL").any() else "PASS")
                .reset_index()
            )
            mat["resources_failing"] = mat.apply(
                lambda r: int(((m.control == r.control) & (m.check == r.check) & (m.status == "FAIL")).sum()),
                axis=1,
            )
        st.dataframe(
            mat.style.map(
                lambda v: (
                    "background-color:#f8d7da"
                    if v == "FAIL"
                    else ("background-color:#d4edda" if v == "PASS" else "")
                ),
                subset=["status"],
            ),
            width="stretch",
            hide_index=True,
        )
        st.caption(
            "This mapping is not a legal certification. "
            "Verify every control against current official framework publications."
        )
    if use_api:
        validation = api("GET", "/mapping-validation")
        st.caption(
            f"Mapping coverage: {validation['mapped_checks']}/"
            f"{validation['total_checks']} checks. "
            "Legal accuracy verified: NO."
        )
        st.download_button("Download matrix (CSV)", mat.to_csv(index=False), f"{fw}_matrix.csv")

# ------------------------------------------------------------------------------------ risk register
with tabs[3]:
    if use_api:
        risk = pd.DataFrame(api("GET", f"/scans/{scan_id}/risk-register"))
    else:
        r = (
            df[df.status == "FAIL"]
            .groupby(["check", "service", "severity", "remediation"])
            .agg(resources_failing=("resource", "count"))
        )
        risk = r.reset_index().rename(columns={"check": "check_id"})
        risk["likelihood"] = risk.severity.map(LIKELIHOOD)
        risk["impact"] = risk.severity.map(IMPACT)
        risk["score"] = risk.likelihood * risk.impact
        risk["rating"] = risk.score.map(rating)
        risk["owner"], risk["status"] = None, "OPEN"
        risk = risk.sort_values("score", ascending=False)
    st.caption("Score = likelihood x impact (1-5 each).")
    if risk.empty:
        st.success("No failing checks, so the risk register is empty.")
    else:
        st.dataframe(risk, width="stretch", hide_index=True)
        st.download_button("Download risk register (CSV)", risk.to_csv(index=False), "risk_register.csv")
        if use_api:
            st.subheader("Update a risk")
            with st.form("risk_form"):
                check = st.selectbox("Check", list(risk.check_id))
                owner = st.text_input("Owner")
                status = st.selectbox("Status", RISK_STATUS)
                if st.form_submit_button("Save"):
                    try:
                        api(
                            "PATCH",
                            f"/scans/{scan_id}/risks/{check}",
                            json={"owner": owner or None, "status": status},
                        )
                        st.success("Saved")
                        st.rerun()
                    except RuntimeError as exc:
                        st.error(str(exc))

# ------------------------------------------------------------------------------------ compare scans
if use_api:
    with tabs[4]:
        older = [s for s in done if s["scan_id"] < scan_id]
        if not older:
            st.info("Select a scan that has an older scan to compare with (run two scans first).")
        else:
            old_id = st.selectbox(
                "Compare with older scan", [s["scan_id"] for s in older], format_func=labels.get
            )
            d = api("GET", f"/scans/{old_id}/diff/{scan_id}")
            cols = st.columns(4)
            for col, key in zip(cols, ["fixed", "regressed", "new_failures", "still_failing"], strict=True):
                col.metric(key.replace("_", " ").title(), d["counts"][key])
            for key in ["fixed", "regressed", "new_failures"]:
                if d[key]:
                    st.subheader(key.replace("_", " ").title())
                    st.dataframe(pd.DataFrame(d[key]), width="stretch", hide_index=True)
