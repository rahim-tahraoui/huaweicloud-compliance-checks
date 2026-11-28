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


class cbr_cross_region_replication_enabled(Check):
    """Check that the backups of every backup vault are replicated to another region.

    A vault passes when an enabled replication policy is bound to it. Replication target vaults
    (protect type ``replication``) are skipped: they are the destination of a replication.
    """

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []
        unreadable = cbr_client.policy_regions_unreadable()
        for vault in sorted_vaults(cbr_client, include_replication_targets=False):
            policies = cbr_client.replication_policies_of(vault)
            active = [p for p in policies if p.enabled is not False]
            if any(p.enabled is True for p in active):
                regions = sorted({p.destination_region for p in active if p.enabled is True and p.destination_region})
                target = f" to {', '.join(regions)}" if regions else ""
                result = ("PASS", f"The backups of {vault_label(vault)} are replicated{target} by an enabled replication policy.")
            elif active or vault.region in unreadable:
                result = (
                    "MANUAL",
                    f"Whether the backups of {vault_label(vault)} are replicated to another region could not be fully read. Review it manually.",
                )
            elif policies:
                result = ("FAIL", f"The replication policy bound to {vault_label(vault)} is disabled, so its backups are not replicated.")
            else:
                result = ("FAIL", f"No replication policy is bound to {vault_label(vault)}: its backups are not replicated to another region.")
            findings.append(set_result(vault_report(self, cbr_client, vault), result))
        findings.extend(vault_gap_findings(self, cbr_client))
        findings.extend(policy_gap_findings(self, cbr_client))
        return findings
