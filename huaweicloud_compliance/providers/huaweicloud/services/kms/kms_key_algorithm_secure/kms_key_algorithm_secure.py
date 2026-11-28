from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.kms.kms_client import kms_client
from huaweicloud_compliance.providers.huaweicloud.services.kms.lib.kms_helpers import (
    manual,
    manual_for_unreadable_regions,
    new_report,
)


class kms_key_algorithm_secure(Check):
    """Check that KMS keys use an accepted (AES_256 or more secure) key algorithm."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = manual_for_unreadable_regions(self, kms_client, "The key algorithm")
        allowed = {spec.upper() for spec in kms_client.config_list("kms_allowed_key_specs")}

        for key in sorted(kms_client.keys, key=lambda k: (k.region, k.alias, k.id)):
            # A key that is waiting for deletion is no longer in use.
            if key.state == "4":
                continue
            report = new_report(self, kms_client, key)
            name = key.alias or key.id
            if not key.key_spec:
                manual(report, f"The algorithm of KMS key {name} was not returned by the API; review it manually.")
            elif key.key_spec.upper() in allowed:
                report.status = "PASS"
                report.status_extended = f"KMS key {name} uses the accepted algorithm {key.key_spec}."
            else:
                report.status = "FAIL"
                report.status_extended = (
                    f"KMS key {name} uses {key.key_spec}, which is not an accepted algorithm "
                    f"(accepted: {', '.join(sorted(allowed))})."
                )
            findings.append(report)

        return findings
