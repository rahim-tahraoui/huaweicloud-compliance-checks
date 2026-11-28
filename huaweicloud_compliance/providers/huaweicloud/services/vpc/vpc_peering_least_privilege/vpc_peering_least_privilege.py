from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.vpc.lib.vpc_helpers import (
    manual_for_regions,
    names_text,
    new_report,
    unavailable_regions,
)
from huaweicloud_compliance.providers.huaweicloud.services.vpc.vpc_client import vpc_client


class vpc_peering_least_privilege(Check):
    """Check that VPC peering routes are specific and peers are approved."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        from huaweicloud_compliance.providers.huaweicloud.services.vpc.vpc_service import route_is_broad

        findings = (manual_for_regions(self, vpc_client, "vpc_peerings", "peering", "Peering evaluation")
                    + manual_for_regions(self, vpc_client, "peering_routes", "peering", "Peering evaluation"))
        unreadable = set(unavailable_regions(vpc_client, "vpc_peerings")) | set(unavailable_regions(vpc_client, "peering_routes"))
        min_prefix = vpc_client.config_int("vpc_peering_min_route_prefix_length", 1, 32)
        approved = {str(t).strip() for t in vpc_client.config_list("vpc_peering_allowed_tenant_ids")}
        for peering in sorted(vpc_client.peerings.values(), key=lambda p: (p.region, p.name)):
            if peering.region in unreadable or peering.status != "ACTIVE":
                continue
            report = new_report(self, vpc_client, peering, peering.region, peering.id, "peering", peering.name)
            routes = [r for r in vpc_client.peering_routes if r.peering_id == peering.id and r.region == peering.region]
            broad = [r.destination for r in routes if route_is_broad(r.destination, min_prefix)]
            issues = []
            if broad:
                issues.append(f"routes are too broad: {names_text(broad)} (a /{min_prefix} or more specific range is required)")
            if approved and peering.is_cross_tenant:
                if peering.request_vpc_id in vpc_client.vpcs:
                    peer = peering.accept_tenant_id
                elif peering.accept_vpc_id in vpc_client.vpcs:
                    peer = peering.request_tenant_id
                else:
                    peer = ""
                if peer and peer not in approved:
                    issues.append(f"the peer project {peer} is not in the approved list")
            if issues:
                report.status = "FAIL"
                report.status_extended = f"VPC peering {peering.name} does not follow least privilege: " + "; ".join(issues) + "."
            else:
                report.status = "PASS"
                report.status_extended = (f"VPC peering {peering.name} has {len(routes)} specific route(s)." if routes
                                          else f"VPC peering {peering.name} has no routes.")
            findings.append(report)
        return findings
