from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.cbr.cbr_client import cbr_client
from huaweicloud_compliance.providers.huaweicloud.services.cbr.lib.cbr_helpers import (
    set_result,
    sorted_vaults,
    policy_gap_findings,
    vault_gap_findings,
    vault_label,
    vault_report,
)


class cbr_vault_backup_policy_enabled(Check):
    """Check that every backup vault has an enabled backup policy.

    Replication target vaults (protect type ``replication``) are skipped: they receive copies and
    do not need a backup policy of their own.
    """

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []
        unreadable = cbr_client.policy_regions_unreadable()
        for vault in sorted_vaults(cbr_client, include_replication_targets=False):
            policies = cbr_client.backup_policies_of(vault)
            if any(p.enabled is True for p in policies):
                result = ("PASS", f"{vault_label(vault)} has an enabled backup policy.")
            elif any(p.enabled is None for p in policies) or vault.region in unreadable:
                result = ("MANUAL", f"Whether {vault_label(vault)} has an enabled backup policy could not be fully read. Review it manually.")
            elif policies:
                result = ("FAIL", f"All backup policies bound to {vault_label(vault)} are disabled.")
            else:
                result = ("FAIL", f"No backup policy is bound to {vault_label(vault)}.")
            findings.append(set_result(vault_report(self, cbr_client, vault), result))
        findings.extend(vault_gap_findings(self, cbr_client))
        findings.extend(policy_gap_findings(self, cbr_client))
        return findings
