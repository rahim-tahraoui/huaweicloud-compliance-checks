from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.cfw.cfw_client import cfw_client
from huaweicloud_compliance.providers.huaweicloud.services.cfw.lib.cfw_helpers import (
    firewall_report,
    gap_findings,
    label,
    set_result,
    sorted_firewalls,
)


class cfw_tags_configured(Check):
    """Check that CFW firewalls have tags.

    Without input a firewall passes with at least one tag. With cfw_required_tag_keys it must
    have every listed key.
    """

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []
        required = cfw_client.config_list("cfw_required_tag_keys")
        for firewall in sorted_firewalls(cfw_client):
            tags = firewall.tags
            if tags is None:
                result = ("MANUAL", f"The tags of {label(firewall)} could not be read. Review it manually.")
            elif required:
                missing = [k for k in required if k not in tags]
                result = (
                    ("FAIL", f"{label(firewall)} is missing the required tag(s): {', '.join(missing)}.")
                    if missing
                    else ("PASS", f"{label(firewall)} has all required tags ({', '.join(required)}).")
                )
            elif tags:
                result = ("PASS", f"{label(firewall)} has {len(tags)} tag(s).")
            else:
                result = ("FAIL", f"{label(firewall)} has no tags.")
            findings.append(set_result(firewall_report(self, cfw_client, firewall), result))
        findings.extend(gap_findings(self, cfw_client))
        return findings
