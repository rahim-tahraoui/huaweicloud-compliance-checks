from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.waf.lib.waf_helpers import (
    manual,
    manual_for_regions,
    new_report,
    unavailable_regions,
)
from huaweicloud_compliance.providers.huaweicloud.services.waf.waf_client import waf_client


class waf_domain_tls_version_secure(Check):
    """Check that WAF domains serve HTTPS with a secure minimum TLS version."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        from huaweicloud_compliance.providers.huaweicloud.services.waf.waf_service import parse_tls_version

        findings = manual_for_regions(self, waf_client, "hosts", "host", "The domain TLS version")
        unreadable = set(unavailable_regions(waf_client, "hosts"))
        minimum = waf_client.config_tls_version()
        for host in sorted(waf_client.hosts.values(), key=lambda h: (h.region, h.hostname)):
            if host.region in unreadable:
                continue
            report = new_report(self, waf_client, host, host.region, host.id, "host", host.hostname)
            current = parse_tls_version(host.tls)
            serves_http = any(o.front_protocol == "HTTP" for o in host.origins) or host.protocol.replace("&AMP;", "&") in ("HTTP", "HTTP&HTTPS")
            if not host.details_loaded:
                manual(report, f"The settings of domain {host.hostname} could not be read; review manually.")
            elif not host.serves_https:
                report.status = "FAIL"
                report.status_extended = f"Domain {host.hostname} does not offer HTTPS; clients can only connect without encryption."
            elif current is None:
                manual(report, f"The minimum TLS version of domain {host.hostname} was not returned by the API; review manually.")
            elif current < minimum:
                report.status = "FAIL"
                report.status_extended = f"Domain {host.hostname} accepts {host.tls}, earlier than the required TLS v{minimum}."
            else:
                report.status = "PASS"
                report.status_extended = f"Domain {host.hostname} requires at least {host.tls}."
                if serves_http:
                    report.status_extended += " The HTTP to HTTPS redirect is not exposed by the API and was not verified."
            findings.append(report)
        return findings
