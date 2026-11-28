from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.cbr.cbr_client import cbr_client
from huaweicloud_compliance.providers.huaweicloud.services.cbr.lib.cbr_helpers import (
    set_result,
    sorted_vaults,
    vault_gap_findings,
    vault_label,
    vault_report,
)


class cbr_vault_backup_locking_enabled(Check):
    """Check that backup locking (WORM) is enabled for every CBR vault."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []
        for vault in sorted_vaults(cbr_client):
            if vault.locked is True:
                result = ("PASS", f"Backup locking is enabled for {vault_label(vault)}.")
            elif vault.locked is False:
                result = ("FAIL", f"Backup locking is not enabled for {vault_label(vault)}.")
            else:
                result = ("MANUAL", f"The API did not return the backup locking state of {vault_label(vault)}. Review it manually.")
            findings.append(set_result(vault_report(self, cbr_client, vault), result))
        findings.extend(vault_gap_findings(self, cbr_client))
        return findings
