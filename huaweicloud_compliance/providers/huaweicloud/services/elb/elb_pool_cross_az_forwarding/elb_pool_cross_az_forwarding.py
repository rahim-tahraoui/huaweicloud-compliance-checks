from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_client import elb_client

# AZ affinity fallback strategies that let traffic leave the local AZ when it is unhealthy.
CROSS_AZ_STRATEGIES = (
    "forward_to_healthy_member_of_remote_az",
    "forward_to_all_healthy_member",
    "forward_to_all_member",
)


class elb_pool_cross_az_forwarding(Check):
    """Check if ELB backend pools can forward traffic to servers in other AZs.

    Pools without AZ affinity distribute traffic across all AZs. With AZ
    affinity on, the fallback strategy must allow traffic to leave the local AZ.
    """

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []

        for pool in elb_client.pools:
            report = CheckReportHuaweiCloud(metadata=self.metadata(), resource=pool)
            report.region = pool.region
            report.resource_id = pool.id
            report.resource_arn = f"huaweicloud:elb:{pool.region}:{elb_client.audited_account}:pool/{pool.id}"
            label = f"ELB pool {pool.name} ({pool.id})"
            if not pool.az_affinity_enabled:
                report.status = "PASS"
                report.status_extended = f"{label} has AZ affinity off, so traffic can be forwarded across AZs."
            elif pool.az_fallback_strategy in CROSS_AZ_STRATEGIES:
                report.status = "PASS"
                report.status_extended = f"{label} has AZ affinity on but falls back to other AZs ({pool.az_fallback_strategy})."
            else:
                strategy = pool.az_fallback_strategy or "forward_to_all_member_of_local_az (default)"
                report.status = "FAIL"
                report.status_extended = f"{label} has AZ affinity on and its fallback strategy keeps traffic in the local AZ ({strategy})."
            findings.append(report)

        return findings
