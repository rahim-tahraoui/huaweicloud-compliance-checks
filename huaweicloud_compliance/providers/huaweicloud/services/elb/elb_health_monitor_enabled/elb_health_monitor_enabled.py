from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_client import elb_client


class elb_health_monitor_enabled(Check):
    """Check if ELB health monitors are enabled."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []

        for monitor in elb_client.health_monitors:
            report = CheckReportHuaweiCloud(metadata=self.metadata(), resource=monitor)
            report.region = monitor.region
            report.resource_id = monitor.id
            report.resource_arn = f"huaweicloud:elb:{monitor.region}:{elb_client.audited_account}:healthmonitor/{monitor.id}"
            label = monitor.name or monitor.id
            if monitor.admin_state_up:
                report.status = "PASS"
                report.status_extended = f"ELB health monitor {label} ({monitor.id}) is enabled."
            else:
                report.status = "FAIL"
                report.status_extended = f"ELB health monitor {label} ({monitor.id}) is disabled."
            findings.append(report)

        return findings
