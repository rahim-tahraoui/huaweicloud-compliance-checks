from datetime import datetime, timedelta, timezone

from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_certificate_not_expired.elb_certificate_not_expired import (
    parse_expire_time,
)
from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_client import elb_client

DEFAULT_EXPIRY_DAYS = 30


class elb_certificate_expiring_soon(Check):
    """Check if ELB certificates expire within the configured number of days.

    Set `elb_certificate_expiry_days` in the audit config to change the 30 day default.
    Certificates that are already expired are reported by elb_certificate_not_expired.
    """

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []

        configured = (elb_client.audit_config or {}).get("elb_certificate_expiry_days")
        warning_days = (
            configured
            if isinstance(configured, (int, float)) and not isinstance(configured, bool) and configured > 0
            else DEFAULT_EXPIRY_DAYS
        )
        now = datetime.now(timezone.utc)

        for certificate in elb_client.certificates:
            expires_at = parse_expire_time(certificate.expire_time)
            if expires_at is None or expires_at <= now:
                continue
            remaining = expires_at - now
            report = CheckReportHuaweiCloud(metadata=self.metadata(), resource=certificate)
            report.region = certificate.region
            report.resource_id = certificate.id
            report.resource_arn = f"huaweicloud:elb:{certificate.region}:{elb_client.audited_account}:certificate/{certificate.id}"
            label = f"ELB certificate {certificate.name} ({certificate.id})"
            if remaining < timedelta(days=warning_days):
                report.status = "FAIL"
                report.status_extended = f"{label} expires in {remaining.days} day(s) on {expires_at.isoformat()}, within the {warning_days} day warning period."
            else:
                report.status = "PASS"
                report.status_extended = f"{label} expires in {remaining.days} day(s) on {expires_at.isoformat()}."
            findings.append(report)

        return findings
