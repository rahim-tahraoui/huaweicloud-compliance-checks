from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_client import elb_client


class elb_listener_https_has_certificate(Check):
    """Check if ELB HTTPS listeners have a certificate configured."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []

        for listener in elb_client.listeners:
            if listener.protocol != "HTTPS":
                continue
            report = CheckReportHuaweiCloud(metadata=self.metadata(), resource=listener)
            report.region = listener.region
            report.resource_id = listener.id
            report.resource_arn = f"huaweicloud:elb:{listener.region}:{elb_client.audited_account}:listener/{listener.id}"
            if listener.default_tls_container_ref:
                report.status = "PASS"
                report.status_extended = f"ELB HTTPS listener {listener.name} ({listener.id}) has a default certificate configured."
            else:
                sni = f" ({len(listener.sni_container_refs)} SNI certificate(s) present)" if listener.sni_container_refs else ""
                report.status = "FAIL"
                report.status_extended = f"ELB HTTPS listener {listener.name} ({listener.id}) has no default certificate configured{sni}."
            findings.append(report)

        return findings
