from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.waf.lib.waf_helpers import (
    manual,
    manual_for_regions,
    names_text,
    new_report,
    unavailable_regions,
)
from huaweicloud_compliance.providers.huaweicloud.services.waf.waf_client import waf_client
from huaweicloud_compliance.providers.huaweicloud.services.ecs.ecs_client import ecs_client
from huaweicloud_compliance.providers.huaweicloud.services.vpc.vpc_client import vpc_client


class waf_origin_ecs_allows_only_waf_ips(Check):
    """Check that origin ECS servers accept web traffic only from WAF."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        from huaweicloud_compliance.providers.huaweicloud.services.vpc.vpc_service import rule_source_is_open
        from huaweicloud_compliance.providers.huaweicloud.services.waf.waf_service import ip_in_networks

        findings = (manual_for_regions(self, waf_client, "hosts", "origin", "The origin security group")
                    + manual_for_regions(self, waf_client, "source_ips", "origin", "The origin security group"))
        unreadable = set(unavailable_regions(waf_client, "hosts")) | set(unavailable_regions(waf_client, "source_ips"))
        require_waf_ips = waf_client.config_bool("waf_origin_require_waf_ips_allowed")
        servers = {i.public_ip: i for i in ecs_client.instances.values() if i.public_ip}

        def allowing_rules(instance, port):
            rules = []
            for group_id in instance.security_groups:
                group = vpc_client.security_groups.get(group_id)
                if group is None:
                    return None
                for rule in group.rules:
                    if rule.direction != "ingress" or rule.action != "allow" or rule.ethertype.lower() != "ipv4":
                        continue
                    if rule.protocol.lower() not in ("tcp", "any", ""):
                        continue
                    low, high = rule.port_range_min, rule.port_range_max
                    if low is None and high is None or (low is not None and high is not None and low <= port <= high):
                        rules.append(rule)
            return rules

        for host in sorted(waf_client.hosts.values(), key=lambda h: (h.region, h.hostname)):
            if host.mode != "cloud" or host.region in unreadable:
                continue
            for origin in host.origins:
                instance = servers.get(origin.address)
                if instance is None:
                    continue
                resource_id = f"{host.id}:{origin.address}:{origin.port}"
                report = new_report(self, waf_client, host, host.region, resource_id, "origin", f"{host.hostname} -> {origin.address}:{origin.port}")
                rules = allowing_rules(instance, origin.port)
                waf_ips = waf_client.source_ips.get(host.region, [])
                if rules is None:
                    manual(report, f"The security group of origin ECS {instance.name} could not be read; review manually.")
                elif any(rule_source_is_open(r) for r in rules):
                    report.status = "FAIL"
                    report.status_extended = (f"Origin ECS {instance.name} ({origin.address}) of domain {host.hostname} allows port {origin.port} from every address, so WAF can be bypassed.")
                elif require_waf_ips and not waf_ips:
                    manual(report, f"The WAF back-to-origin IP addresses of {host.region} are unknown; review origin ECS {instance.name} manually.")
                else:
                    missing = [ip for ip in waf_ips if not any(ip_in_networks(ip, [r.remote_ip_prefix]) for r in rules if r.remote_ip_prefix)] if require_waf_ips else []
                    if missing:
                        report.status = "FAIL"
                        report.status_extended = (f"Origin ECS {instance.name} ({origin.address}) of domain {host.hostname} does not allow {len(missing)} of {len(waf_ips)} WAF back-to-origin IP addresses on port {origin.port}: {names_text(missing)}.")
                    else:
                        report.status = "PASS"
                        report.status_extended = f"Origin ECS {instance.name} ({origin.address}) of domain {host.hostname} accepts port {origin.port} only from specific addresses and allows the WAF back-to-origin IP addresses."
                findings.append(report)
        return findings
