from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.waf.lib.waf_helpers import (
    manual_for_regions,
    names_text,
    new_report,
    unavailable_regions,
)
from huaweicloud_compliance.providers.huaweicloud.services.waf.waf_client import waf_client


class waf_event_alarm_notification_enabled(Check):
    """Check that an enabled WAF alarm notification exists."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = manual_for_regions(self, waf_client, "notice_configs", "alarm", "WAF alarm notification")
        unreadable = set(unavailable_regions(waf_client, "notice_configs"))
        classes = {c.lower() for c in waf_client.config_list("waf_alarm_notice_classes")}
        for region in waf_client.regions_with_waf():
            if region in unreadable:
                continue
            notices = [n for n in waf_client.notice_configs if n.region == region]
            good = [n for n in notices if n.enabled and n.topic_urn and (not classes or n.notice_class.lower() in classes)]
            report = new_report(self, waf_client, {"notice_configs": [n.name or n.id for n in notices]}, region,
                                f"{region}-alarm-notification", "alarm")
            if good:
                report.status = "PASS"
                report.status_extended = f"WAF alarm notification is enabled in {region} ({names_text(n.name or n.id for n in good)})."
            else:
                report.status = "FAIL"
                report.status_extended = (f"No enabled WAF alarm notification with a topic exists in {region}"
                                          + (f" for the notice class(es) {', '.join(sorted(classes))}." if classes else "."))
            findings.append(report)
        return findings
