from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_client import elb_client


class elb_listener_has_default_pool(Check):
    """Check if ELB listeners have a backend pool or a forwarding policy."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []

        for listener in elb_client.listeners:
            report = CheckReportHuaweiCloud(metadata=self.metadata(), resource=listener)
            report.region = listener.region
            report.resource_id = listener.id
            report.resource_arn = f"huaweicloud:elb:{listener.region}:{elb_client.audited_account}:listener/{listener.id}"
            label = f"ELB listener {listener.name} ({listener.id})"
            if listener.default_pool_id:
                report.status = "PASS"
                report.status_extended = f"{label} has default backend pool {listener.default_pool_id}."
            elif listener.has_l7_policy:
                report.status = "PASS"
                report.status_extended = f"{label} has no default pool but is handled by a forwarding policy."
            else:
                report.status = "FAIL"
                report.status_extended = f"{label} has no default backend pool and no forwarding policy."
            findings.append(report)

        return findings
