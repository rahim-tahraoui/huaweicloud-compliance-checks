from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.cfw.cfw_client import cfw_client
from huaweicloud_compliance.providers.huaweicloud.services.cfw.lib.cfw_helpers import (
    firewall_report,
    gap_findings,
    label,
    set_result,
    sorted_firewalls,
)


class cfw_protection_policies_configured(Check):
    """Check that protection policies (access control rules) are configured in every CFW firewall.

    A firewall passes when every object it protects (Internet border, VPC border) has at least
    one enabled access control rule.
    """

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []
        for firewall in sorted_firewalls(cfw_client):
            objects = firewall.protect_objects
            empty = [o for o in objects if o.enabled_rules == 0]
            unknown = [o for o in objects if o.enabled_rules is None]
            if not objects:
                result = ("FAIL", f"{label(firewall)} has no protected object, so no protection policy applies.")
            elif empty:
                names = ", ".join(o.name or o.id for o in empty)
                result = ("FAIL", f"{label(firewall)} has no enabled access control rule for: {names}.")
            elif unknown:
                names = ", ".join(o.name or o.id for o in unknown)
                result = ("MANUAL", f"The access control rules of {label(firewall)} for {names} could not be read. Review them manually.")
            else:
                result = ("PASS", f"{label(firewall)} has enabled access control rules for all {len(objects)} protected object(s).")
            findings.append(set_result(firewall_report(self, cfw_client, firewall), result))
        findings.extend(gap_findings(self, cfw_client))
        return findings
