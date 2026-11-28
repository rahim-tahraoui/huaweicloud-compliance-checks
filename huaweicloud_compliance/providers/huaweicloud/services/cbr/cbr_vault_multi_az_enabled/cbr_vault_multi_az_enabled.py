from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.cbr.cbr_client import cbr_client
from huaweicloud_compliance.providers.huaweicloud.services.cbr.lib.cbr_helpers import (
    set_result,
    sorted_vaults,
    vault_gap_findings,
    vault_label,
    vault_report,
)


class cbr_vault_multi_az_enabled(Check):
    """Check that every CBR vault stores its backups in several availability zones."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []
        for vault in sorted_vaults(cbr_client):
            if vault.multi_az is True:
                result = ("PASS", f"{vault_label(vault)} is a multi-AZ vault.")
            elif vault.multi_az is False:
                result = ("FAIL", f"{vault_label(vault)} is not a multi-AZ vault: its backups live in a single availability zone.")
            else:
                result = ("MANUAL", f"The API did not return the multi-AZ attribute of {vault_label(vault)}. Review it manually.")
            findings.append(set_result(vault_report(self, cbr_client, vault), result))
        findings.extend(vault_gap_findings(self, cbr_client))
        return findings
