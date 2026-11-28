from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.waf.lib.waf_helpers import (
    manual_for_regions,
    new_report,
    unavailable_regions,
)
from huaweicloud_compliance.providers.huaweicloud.services.waf.waf_client import waf_client


class waf_domain_has_protection_policy(Check):
    """Check that every WAF domain is bound to a protection policy."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = (manual_for_regions(self, waf_client, "hosts", "host", "The domain policy")
                    + manual_for_regions(self, waf_client, "policies", "host", "The domain policy"))
        unreadable = set(unavailable_regions(waf_client, "hosts")) | set(unavailable_regions(waf_client, "policies"))
        for host in sorted(waf_client.hosts.values(), key=lambda h: (h.region, h.hostname)):
            if host.region in unreadable:
                continue
            report = new_report(self, waf_client, host, host.region, host.id, "host", host.hostname)
            policy = waf_client.policies.get(host.policy_id)
            if not host.policy_id:
                report.status = "FAIL"
                report.status_extended = f"Domain {host.hostname} has no protection policy."
            elif policy is None:
                report.status = "FAIL"
                report.status_extended = f"Domain {host.hostname} is bound to policy {host.policy_id}, which does not exist."
            else:
                report.status = "PASS"
                report.status_extended = f"Domain {host.hostname} is bound to protection policy {policy.name}."
            findings.append(report)
        return findings
