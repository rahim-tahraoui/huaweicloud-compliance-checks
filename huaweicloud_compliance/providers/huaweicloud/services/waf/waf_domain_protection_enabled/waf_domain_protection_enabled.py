from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.waf.lib.waf_helpers import (
    manual_for_regions,
    new_report,
    unavailable_regions,
)
from huaweicloud_compliance.providers.huaweicloud.services.waf.waf_client import waf_client


class waf_domain_protection_enabled(Check):
    """Check that protection is enabled for every WAF domain."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = manual_for_regions(self, waf_client, "hosts", "host", "WAF domain protection")
        unreadable = set(unavailable_regions(waf_client, "hosts"))
        require_access = waf_client.config_bool("waf_require_domain_access")
        for host in sorted(waf_client.hosts.values(), key=lambda h: (h.region, h.hostname)):
            if host.region in unreadable:
                continue
            report = new_report(self, waf_client, host, host.region, host.id, "host", host.hostname)
            if host.protect_status == 1 and (host.access_status == 1 or not require_access):
                report.status = "PASS"
                report.status_extended = f"WAF protection is enabled for domain {host.hostname}."
            else:
                report.status = "FAIL"
                if host.protect_status == 1:
                    reason = "protection is on but the domain is not connected to WAF, so its traffic does not pass through WAF"
                elif host.protect_status == 0:
                    reason = "protection is paused: WAF only forwards the requests and does not detect attacks"
                elif host.protect_status == -1:
                    reason = "the domain is in bypass: requests go straight to the origin server"
                else:
                    reason = f"the protection status is {host.protect_status}"
                report.status_extended = f"WAF protection is not enabled for domain {host.hostname}: {reason}."
            findings.append(report)
        return findings
