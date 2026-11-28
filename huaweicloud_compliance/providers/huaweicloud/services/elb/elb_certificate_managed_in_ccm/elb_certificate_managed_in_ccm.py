from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_client import elb_client


class elb_certificate_managed_in_ccm(Check):
    """Check if server certificates used by ELB listeners are managed in CCM.

    Only certificates that a listener uses (default or SNI certificate) are
    evaluated. CA (client) certificates are not evaluated.
    """

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []

        used_ids = set()
        for listener in elb_client.listeners:
            if listener.default_tls_container_ref:
                used_ids.add(listener.default_tls_container_ref)
            used_ids.update(ref for ref in listener.sni_container_refs if ref)

        for certificate in elb_client.certificates:
            if certificate.type == "client" or certificate.id not in used_ids:
                continue
            report = CheckReportHuaweiCloud(metadata=self.metadata(), resource=certificate)
            report.region = certificate.region
            report.resource_id = certificate.id
            report.resource_arn = f"huaweicloud:elb:{certificate.region}:{elb_client.audited_account}:certificate/{certificate.id}"
            label = f"ELB certificate {certificate.name} ({certificate.id})"
            if certificate.source.lower() == "scm" or certificate.scm_certificate_id:
                report.status = "PASS"
                report.status_extended = f"{label} is managed in CCM."
            else:
                report.status = "FAIL"
                report.status_extended = f"{label} is used by a listener but is not managed in CCM."
            findings.append(report)

        return findings
