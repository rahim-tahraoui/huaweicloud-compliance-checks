from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.kms.kms_client import kms_client
from huaweicloud_compliance.providers.huaweicloud.services.kms.lib.kms_helpers import (
    manual,
    manual_for_unreadable_regions,
    names_text,
    new_report,
)


class kms_key_not_shared_with_other_accounts(Check):
    """Check that KMS keys are not shared with accounts you do not trust through grants."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = manual_for_unreadable_regions(self, kms_client, "The key grants")
        trusted = set(kms_client.config_list("kms_trusted_account_ids"))

        for key in sorted(kms_client.keys, key=lambda k: (k.region, k.alias, k.id)):
            # Default master keys cannot be granted, and a key waiting for deletion is not in use.
            if not key.grants_applicable:
                continue
            report = new_report(self, kms_client, key)
            name = key.alias or key.id
            if key.grants is None:
                manual(report, f"The grants of KMS key {name} could not be read; review them manually.")
                findings.append(report)
                continue

            outside = {
                g.grantee_principal
                for g in key.grants
                if g.grantee_principal_type == "domain"
                and g.grantee_principal != key.domain_id
                and g.grantee_principal not in trusted
            }
            if outside:
                report.status = "FAIL"
                report.status_extended = (
                    f"KMS key {name} is shared through grants with {len(outside)} other account(s) "
                    f"that are not trusted: {names_text(outside)}."
                )
            else:
                report.status = "PASS"
                report.status_extended = (
                    f"KMS key {name} has {len(key.grants)} grant(s), none of them to an untrusted other account."
                    if key.grants else f"KMS key {name} has no grants."
                )
            findings.append(report)

        return findings
