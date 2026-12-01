"""Week 3 - encryption in transit: ACM certificates and load balancer listeners (read-only, regional)."""

from __future__ import annotations

import datetime as dt
import re

from auditor.checks._util import pages, region_of
from auditor.core import BaseCheck

# Security policies that allow TLS 1.2 or newer only (name contains one of these markers).
_STRONG_POLICY = re.compile(r"(TLS13|TLS-1-3|TLS-1-2|FS-1-2)")


class CertificateExpiry(BaseCheck):
    id, service, severity = "ACM_CERT_NOT_EXPIRING", "ACM", "MEDIUM"
    warn_days = 30
    remediation = (
        "Renew or re-issue the certificate (ACM renews automatically when DNS validation is in place)."
    )

    def now(self) -> dt.datetime:
        return dt.datetime.now(dt.UTC)

    def run(self, session):
        acm = session.client("acm")
        for page in pages(acm, "list_certificates"):
            for summary in page["CertificateSummaryList"]:
                arn = summary["CertificateArn"]
                cert = acm.describe_certificate(CertificateArn=arn)["Certificate"]
                not_after = cert.get("NotAfter")
                if not_after is None:
                    continue  # not issued yet
                if not_after.tzinfo is None:
                    not_after = not_after.replace(tzinfo=dt.UTC)
                days_left = (not_after - self.now()).days
                ok = cert.get("Status") != "EXPIRED" and days_left >= self.warn_days
                yield (
                    arn,
                    ok,
                    {
                        "observed": f"{days_left} days left",
                        "days_left": days_left,
                        "domain": cert.get("DomainName"),
                        "status": cert.get("Status"),
                        "region": region_of(session),
                    },
                )


def _listeners(elb):
    for page in pages(elb, "describe_load_balancers"):
        for lb in page["LoadBalancers"]:
            for lpage in pages(elb, "describe_listeners", LoadBalancerArn=lb["LoadBalancerArn"]):
                for listener in lpage["Listeners"]:
                    yield lb, listener


class ElbTlsPolicy(BaseCheck):
    id, service, severity = "ELB_TLS12_MIN", "ELB", "HIGH"
    remediation = (
        "Use a security policy that allows TLS 1.2 or newer, such as ELBSecurityPolicy-TLS13-1-2-2021-06."
    )

    def run(self, session):
        elb = session.client("elbv2")
        for lb, listener in _listeners(elb):
            if listener.get("Protocol") not in ("HTTPS", "TLS"):
                continue
            policy = listener.get("SslPolicy", "")
            yield (
                f"{lb['LoadBalancerName']}:{listener['Port']}",
                bool(_STRONG_POLICY.search(policy)),
                {"observed": policy or "no policy", "region": region_of(session)},
            )


class ElbNoPlainHttp(BaseCheck):
    id, service, severity = "ELB_NO_PLAIN_HTTP", "ELB", "HIGH"
    remediation = "Make the HTTP listener redirect to HTTPS (action type redirect, protocol HTTPS)."

    def run(self, session):
        elb = session.client("elbv2")
        for lb, listener in _listeners(elb):
            if listener.get("Protocol") != "HTTP":
                continue
            redirects = any(
                a.get("Type") == "redirect" and a.get("RedirectConfig", {}).get("Protocol") == "HTTPS"
                for a in listener.get("DefaultActions", [])
            )
            yield (
                f"{lb['LoadBalancerName']}:{listener['Port']}",
                redirects,
                {
                    "observed": "redirects to HTTPS" if redirects else "serves plain HTTP",
                    "region": region_of(session),
                },
            )


TRANSIT_CHECKS = [CertificateExpiry(), ElbTlsPolicy(), ElbNoPlainHttp()]
