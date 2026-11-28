from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.waf.lib.waf_helpers import (
    manual,
    manual_for_regions,
    new_report,
    unavailable_regions,
)
from huaweicloud_compliance.providers.huaweicloud.services.waf.waf_client import waf_client


class waf_certificate_managed_in_ccm(Check):
    """Check that HTTPS domains use CCM-managed certificates."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = (manual_for_regions(self, waf_client, "hosts", "host", "The domain certificate")
                    + manual_for_regions(self, waf_client, "certificates", "host", "The domain certificate"))
        unreadable = set(unavailable_regions(waf_client, "hosts")) | set(unavailable_regions(waf_client, "certificates"))
        for host in sorted(waf_client.hosts.values(), key=lambda h: (h.region, h.hostname)):
            if host.region in unreadable:
                continue
            report = new_report(self, waf_client, host, host.region, host.id, "host", host.hostname)
            certificate = waf_client.certificates.get(host.certificate_id)
            if not host.details_loaded:
                manual(report, f"The settings of domain {host.hostname} could not be read; review manually.")
            elif not host.serves_https:
                continue
            elif not host.certificate_id or certificate is None:
                manual(report, f"Domain {host.hostname} serves HTTPS but its certificate {host.certificate_id or '(none)'} is not in the certificate list; review manually.")
            elif certificate.managed_in_ccm:
                report.status = "PASS"
                report.status_extended = f"Domain {host.hostname} uses certificate {certificate.name or certificate.id}, which is managed in CCM."
            else:
                report.status = "FAIL"
                report.status_extended = f"Domain {host.hostname} uses certificate {certificate.name or certificate.id}, which was uploaded to WAF and is not managed in CCM."
            findings.append(report)
        return findings
