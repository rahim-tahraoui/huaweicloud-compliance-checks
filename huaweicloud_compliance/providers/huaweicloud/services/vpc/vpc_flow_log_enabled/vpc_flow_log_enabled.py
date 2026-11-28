from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.vpc.lib.vpc_helpers import (
    manual_for_regions,
    names_text,
    new_report,
    unavailable_regions,
)
from huaweicloud_compliance.providers.huaweicloud.services.vpc.vpc_client import vpc_client


class vpc_flow_log_enabled(Check):
    """Check that every VPC has an enabled flow log."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []
        wanted = {str(t).lower() for t in vpc_client.config_list("vpc_flow_log_traffic_types")}
        wanted &= {"all", "accept", "reject"}
        wanted = wanted or {"all"}
        findings.extend(manual_for_regions(self, vpc_client, "flow_logs", "flow-log", "Flow logging"))
        findings.extend(manual_for_regions(self, vpc_client, "subnets", "flow-log", "Flow logging"))
        unreadable = set(unavailable_regions(vpc_client, "flow_logs")) | set(unavailable_regions(vpc_client, "subnets"))
        for vpc in vpc_client.vpcs.values():
            if vpc.region in unreadable:
                continue
            report = new_report(self, vpc_client, vpc, vpc.region, vpc.id, "vpc", vpc.name)
            logs = [f for f in vpc_client.flow_logs if f.region == vpc.region]
            subnets = [s for s in vpc_client.subnets.values() if s.region == vpc.region and s.vpc_id == vpc.id]
            subnet_ids = {i for s in subnets for i in (s.id, s.neutron_network_id) if i}

            def counts(flow_log):
                return flow_log.is_enabled and flow_log.traffic_type in wanted

            vpc_logs = [f for f in logs if f.resource_type == "vpc" and f.resource_id == vpc.id]
            subnet_logs = [f for f in logs if f.resource_type == "network" and f.resource_id in subnet_ids]
            uncovered = [s.name for s in subnets if not any(
                counts(f) and f.resource_id in {s.id, s.neutron_network_id} for f in subnet_logs)]
            if any(counts(f) for f in vpc_logs):
                report.status = "PASS"
                report.status_extended = f"VPC {vpc.name} has an enabled flow log."
            elif subnets and not uncovered:
                report.status = "PASS"
                report.status_extended = f"Every subnet of VPC {vpc.name} has an enabled flow log."
            else:
                ignored = [f for f in vpc_logs + subnet_logs if not counts(f)]
                report.status = "FAIL"
                if subnets and len(uncovered) < len(subnets):
                    text = f"VPC {vpc.name} has no VPC-level flow log, and these subnets have no enabled flow log: {names_text(uncovered)}."
                else:
                    text = f"VPC {vpc.name} has no enabled flow log."
                if ignored:
                    text += f" {len(ignored)} flow log(s) exist but are switched off, not ACTIVE, or capture traffic other than {'/'.join(sorted(wanted))}."
                report.status_extended = text
            findings.append(report)
        return findings
