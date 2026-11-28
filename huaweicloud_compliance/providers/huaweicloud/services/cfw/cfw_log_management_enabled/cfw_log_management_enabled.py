from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.cfw.cfw_client import cfw_client
from huaweicloud_compliance.providers.huaweicloud.services.cfw.lib.cfw_helpers import (
    firewall_report,
    gap_findings,
    label,
    set_result,
    sorted_firewalls,
)


class cfw_log_management_enabled(Check):
    """Check that log management (LTS) is enabled for every CFW firewall.

    Logging must be switched on and at least one of the attack, access control and traffic logs
    must be sent to LTS.
    """

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []
        for firewall in sorted_firewalls(cfw_client):
            config = firewall.log_config
            if config is None:
                result = ("MANUAL", f"The log configuration of {label(firewall)} could not be read. Review it manually.")
            elif not config.enabled:
                result = ("FAIL", f"Log management (LTS) is not enabled for {label(firewall)}.")
            elif config.streams_enabled == 0:
                result = ("FAIL", f"Log management is on for {label(firewall)}, but none of the attack, access control or traffic logs is enabled.")
            else:
                result = ("PASS", f"Log management is enabled for {label(firewall)} ({config.streams_enabled} of 3 log types on).")
            findings.append(set_result(firewall_report(self, cfw_client, firewall), result))
        findings.extend(gap_findings(self, cfw_client))
        return findings
