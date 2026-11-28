from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_client import elb_client

# Deregistration delay only exists for these backend protocols, and it is on by default for them.
SUPPORTED_PROTOCOLS = ("TCP", "UDP", "QUIC")


class elb_pool_deregistration_delay_enabled(Check):
    """Check if ELB backend pools have deregistration delay (connection drain) enabled.

    Only TCP, UDP and QUIC pools are evaluated: Huawei Cloud does not offer the
    setting for other backend protocols.
    """

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []

        for pool in elb_client.pools:
            if pool.protocol not in SUPPORTED_PROTOCOLS:
                continue
            report = CheckReportHuaweiCloud(metadata=self.metadata(), resource=pool)
            report.region = pool.region
            report.resource_id = pool.id
            report.resource_arn = f"huaweicloud:elb:{pool.region}:{elb_client.audited_account}:pool/{pool.id}"
            label = f"ELB pool {pool.name} ({pool.id})"
            if pool.connection_drain_enabled is True:
                timeout = f" with a {pool.connection_drain_timeout} second timeout" if pool.connection_drain_timeout else ""
                report.status = "PASS"
                report.status_extended = f"{label} has deregistration delay enabled{timeout}."
            elif pool.connection_drain_enabled is None:
                report.status = "PASS"
                report.status_extended = f"{label} uses {pool.protocol}, for which deregistration delay is on by default."
            else:
                report.status = "FAIL"
                report.status_extended = f"{label} has deregistration delay disabled."
            findings.append(report)

        return findings
