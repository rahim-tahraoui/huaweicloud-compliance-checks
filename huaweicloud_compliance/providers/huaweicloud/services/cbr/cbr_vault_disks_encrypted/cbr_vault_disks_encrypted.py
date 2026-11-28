from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.cbr.cbr_client import cbr_client
from huaweicloud_compliance.providers.huaweicloud.services.cbr.lib.cbr_helpers import (
    set_result,
    sorted_vaults,
    vault_gap_findings,
    vault_label,
    vault_report,
)


class cbr_vault_disks_encrypted(Check):
    """Check that the EVS disks protected by a CBR vault are encrypted.

    The backups of an encrypted disk are encrypted too (the attribute cannot be changed), so a
    vault passes when every EVS disk bound to it is encrypted. Vaults without EVS disks are skipped.
    """

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []
        for vault in sorted_vaults(cbr_client):
            if not vault.disks:
                continue
            plain = [d for d in vault.disks if d.encrypted is False]
            unknown = [d for d in vault.disks if d.encrypted is None]
            if plain:
                names = ", ".join(d.name or d.id for d in plain)
                result = ("FAIL", f"{vault_label(vault)} protects {len(plain)} unencrypted EVS disk(s): {names}.")
            elif unknown:
                names = ", ".join(d.name or d.id for d in unknown)
                result = (
                    "MANUAL",
                    f"Whether the EVS disk(s) {names} of {vault_label(vault)} are encrypted could not be read. "
                    "Check the EVS permissions of the scanning credentials and review it manually.",
                )
            else:
                result = ("PASS", f"All {len(vault.disks)} EVS disk(s) protected by {vault_label(vault)} are encrypted.")
            findings.append(set_result(vault_report(self, cbr_client, vault), result))
        findings.extend(vault_gap_findings(self, cbr_client))
        return findings
