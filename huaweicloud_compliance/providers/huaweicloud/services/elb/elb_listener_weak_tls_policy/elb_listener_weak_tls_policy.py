from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_client import elb_client

WEAK_TLS_POLICIES = {"tls-1-0", "tls-1-1", "tls-1-0-inherit"}
WEAK_TLS_PROTOCOLS = {"TLSv1", "TLSv1.0", "TLSv1.1"}


class elb_listener_weak_tls_policy(Check):
    """Check if ELB HTTPS/TLS listeners allow weak TLS versions."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []

        for listener in elb_client.listeners:
            if listener.protocol not in ("HTTPS", "TLS"):
                continue
            weak_reason = ""
            protocols = elb_client.security_policies.get(listener.security_policy_id)
            if listener.security_policy_id and protocols is not None:
                weak = sorted(p for p in protocols if p in WEAK_TLS_PROTOCOLS)
                if weak:
                    weak_reason = f"custom security policy {listener.security_policy_id} allows {', '.join(weak)}"
            elif listener.tls_ciphers_policy in WEAK_TLS_POLICIES:
                weak_reason = f"TLS cipher policy {listener.tls_ciphers_policy} is weak"
            elif not listener.tls_ciphers_policy:
                # No policy information returned: nothing to evaluate.
                continue

            report = CheckReportHuaweiCloud(metadata=self.metadata(), resource=listener)
            report.region = listener.region
            report.resource_id = listener.id
            report.resource_arn = f"huaweicloud:elb:{listener.region}:{elb_client.audited_account}:listener/{listener.id}"
            if weak_reason:
                report.status = "FAIL"
                report.status_extended = f"ELB listener {listener.name} ({listener.id}) uses a weak TLS configuration: {weak_reason}."
            else:
                report.status = "PASS"
                report.status_extended = f"ELB listener {listener.name} ({listener.id}) does not allow weak TLS versions."
            findings.append(report)

        return findings
