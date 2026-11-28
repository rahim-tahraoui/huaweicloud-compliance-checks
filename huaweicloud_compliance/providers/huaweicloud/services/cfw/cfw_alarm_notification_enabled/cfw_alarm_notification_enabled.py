from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.cfw.cfw_client import cfw_client
from huaweicloud_compliance.providers.huaweicloud.services.cfw.lib.cfw_helpers import (
    firewall_report,
    gap_findings,
    label,
    set_result,
    sorted_firewalls,
)


class cfw_alarm_notification_enabled(Check):
    """Check that alarm notification is enabled for every CFW firewall.

    At least one alarm setting must be switched on and send to a notification topic (SMN).
    """

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []
        for firewall in sorted_firewalls(cfw_client):
            alarms = firewall.alarms
            if alarms is None:
                result = ("MANUAL", f"The alarm configuration of {label(firewall)} could not be read. Review it manually.")
            elif any(a.enabled and a.topic_urn for a in alarms):
                count = sum(1 for a in alarms if a.enabled and a.topic_urn)
                result = ("PASS", f"Alarm notification is enabled for {label(firewall)} ({count} alarm setting(s) with a notification topic).")
            elif any(a.enabled for a in alarms):
                result = ("FAIL", f"Alarms are enabled for {label(firewall)}, but none of them has a notification topic.")
            else:
                result = ("FAIL", f"Alarm notification is not enabled for {label(firewall)}.")
            findings.append(set_result(firewall_report(self, cfw_client, firewall), result))
        findings.extend(gap_findings(self, cfw_client))
        return findings
