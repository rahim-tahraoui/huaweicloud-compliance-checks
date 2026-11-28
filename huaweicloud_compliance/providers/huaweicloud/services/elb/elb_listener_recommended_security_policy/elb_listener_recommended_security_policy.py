from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_client import elb_client

WEB_TLS_PROTOCOLS = ("HTTPS", "TERMINATED_HTTPS", "TLS")
DEFAULT_RECOMMENDED = (
    "tls-1-2",
    "tls-1-2-strict",
    "tls-1-2-fs",
    "tls-1-2-fs-with-1-3",
    "tls-1-2-strict-no-cbc",
)
RECOMMENDED_PROTOCOLS = ("TLSv1.2", "TLSv1.3")
CONFIG_POLICIES = "elb_recommended_security_policies"


class elb_listener_recommended_security_policy(Check):
    """Check if HTTPS and TLS listeners use a recommended security policy.

    The recommended policies are the ones that allow only TLS 1.2 and later. Change
    the list with `elb_recommended_security_policies` in the audit config.
    """

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []

        configured = (elb_client.audit_config or {}).get(CONFIG_POLICIES)
        if isinstance(configured, (list, tuple, set)) and configured and all(isinstance(p, str) and p for p in configured):
            recommended = {p.lower() for p in configured}
        else:
            recommended = set(DEFAULT_RECOMMENDED)

        for listener in elb_client.listeners:
            if listener.protocol not in WEB_TLS_PROTOCOLS:
                continue
            label = f"ELB listener {listener.name} ({listener.id})"
            custom = elb_client.security_policies.get(listener.security_policy_id) if listener.security_policy_id else None
            if custom is not None:
                weak = sorted(p for p in custom if p not in RECOMMENDED_PROTOCOLS)
                ok = not weak
                detail = (
                    f"custom security policy {listener.security_policy_id} allows only {', '.join(sorted(custom))}"
                    if ok
                    else f"custom security policy {listener.security_policy_id} also allows {', '.join(weak)}"
                )
            elif listener.tls_ciphers_policy:
                ok = listener.tls_ciphers_policy.lower() in recommended
                detail = f"security policy {listener.tls_ciphers_policy}" + ("" if ok else " is not a recommended policy")
            else:
                # No policy information was returned, so nothing can be evaluated.
                continue

            report = CheckReportHuaweiCloud(metadata=self.metadata(), resource=listener)
            report.region = listener.region
            report.resource_id = listener.id
            report.resource_arn = f"huaweicloud:elb:{listener.region}:{elb_client.audited_account}:listener/{listener.id}"
            if ok:
                report.status = "PASS"
                report.status_extended = f"{label} uses a recommended security policy ({detail})."
            else:
                report.status = "FAIL"
                report.status_extended = f"{label} does not use a recommended security policy: {detail}."
            findings.append(report)

        return findings
