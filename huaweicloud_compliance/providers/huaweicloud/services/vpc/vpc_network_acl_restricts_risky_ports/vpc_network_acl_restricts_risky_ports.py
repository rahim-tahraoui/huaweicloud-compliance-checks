from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.vpc.lib.vpc_helpers import (
    manual_for_regions,
    new_report,
    unavailable_regions,
)
from huaweicloud_compliance.providers.huaweicloud.services.vpc.vpc_client import vpc_client


class vpc_network_acl_restricts_risky_ports(Check):
    """Check that network ACLs do not open risky ports to every source address."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        from huaweicloud_compliance.providers.huaweicloud.services.vpc.vpc_service import (
            VPC_CONFIG_DEFAULTS,
            acl_exposed_ports,
            expand_ports,
        )

        findings = manual_for_regions(self, vpc_client, "network_acls", "network-acl", "Network ACL evaluation")
        unreadable = set(unavailable_regions(vpc_client, "network_acls"))
        ports = expand_ports(vpc_client.config_list("vpc_acl_restricted_ports")) or expand_ports(
            VPC_CONFIG_DEFAULTS["vpc_acl_restricted_ports"])
        for group in sorted(vpc_client.acl_groups.values(), key=lambda g: (g.region, g.name)):
            if group.region in unreadable or not group.is_in_use:
                continue
            report = new_report(self, vpc_client, group, group.region, group.id, "network-acl", group.name)
            exposed = acl_exposed_ports(vpc_client, group, ports)
            if exposed:
                by_rule = {}
                for port, rule in exposed.items():
                    by_rule.setdefault(rule.name, []).append(port)
                parts = [f"{', '.join(str(p) for p in sorted(p_list)[:8])}{' and more' if len(p_list) > 8 else ''} (rule {name})"
                         for name, p_list in by_rule.items()]
                report.status = "FAIL"
                report.status_extended = f"Network ACL {group.name} allows every source address to reach port(s) {'; '.join(parts)}."
            else:
                report.status = "PASS"
                report.status_extended = f"Network ACL {group.name} does not allow every source address to reach the restricted ports."
            findings.append(report)
        return findings
