from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_client import elb_client


class elb_pool_has_members(Check):
    """Check if ELB backend pools have members."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []

        for pool in elb_client.pools:
            report = CheckReportHuaweiCloud(metadata=self.metadata(), resource=pool)
            report.region = pool.region
            report.resource_id = pool.id
            report.resource_arn = f"huaweicloud:elb:{pool.region}:{elb_client.audited_account}:pool/{pool.id}"
            if pool.member_ids:
                report.status = "PASS"
                report.status_extended = f"ELB pool {pool.name} ({pool.id}) has {len(pool.member_ids)} member(s)."
            else:
                report.status = "FAIL"
                report.status_extended = f"ELB pool {pool.name} ({pool.id}) has no members."
            findings.append(report)

        return findings
