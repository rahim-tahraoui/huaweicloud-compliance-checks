from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_client import elb_client


class elb_pool_has_health_monitor(Check):
    """Check if ELB backend pools have a health monitor."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []

        for pool in elb_client.pools:
            report = CheckReportHuaweiCloud(metadata=self.metadata(), resource=pool)
            report.region = pool.region
            report.resource_id = pool.id
            report.resource_arn = f"huaweicloud:elb:{pool.region}:{elb_client.audited_account}:pool/{pool.id}"
            if pool.healthmonitor_id:
                report.status = "PASS"
                report.status_extended = f"ELB pool {pool.name} ({pool.id}) has health monitor {pool.healthmonitor_id}."
            else:
                report.status = "FAIL"
                report.status_extended = f"ELB pool {pool.name} ({pool.id}) has no health monitor."
            findings.append(report)

        return findings
