from datetime import datetime, timezone
from typing import Optional

from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_client import elb_client

_TIME_FORMATS = (
    "%Y-%m-%dT%H:%M:%SZ",
    "%Y-%m-%dT%H:%M:%S.%fZ",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
)


def parse_expire_time(value: str) -> Optional[datetime]:
    """Parse an ELB certificate expire_time (assumed UTC) into an aware datetime."""
    if not value:
        return None
    value = str(value).strip()
    if value.isdigit():
        seconds = int(value) / 1000 if len(value) >= 13 else int(value)
        return datetime.fromtimestamp(seconds, tz=timezone.utc)
    for fmt in _TIME_FORMATS:
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


class elb_certificate_not_expired(Check):
    """Check if ELB certificates have expired."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []

        now = datetime.now(timezone.utc)
        for certificate in elb_client.certificates:
            expires_at = parse_expire_time(certificate.expire_time)
            if expires_at is None:
                continue
            report = CheckReportHuaweiCloud(metadata=self.metadata(), resource=certificate)
            report.region = certificate.region
            report.resource_id = certificate.id
            report.resource_arn = f"huaweicloud:elb:{certificate.region}:{elb_client.audited_account}:certificate/{certificate.id}"
            if expires_at <= now:
                report.status = "FAIL"
                report.status_extended = f"ELB certificate {certificate.name} ({certificate.id}) expired on {expires_at.isoformat()}."
            else:
                report.status = "PASS"
                report.status_extended = f"ELB certificate {certificate.name} ({certificate.id}) is valid until {expires_at.isoformat()}."
            findings.append(report)

        return findings
