from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.vpc.lib.vpc_helpers import (
    manual,
    names_text,
    new_report,
)
from huaweicloud_compliance.providers.huaweicloud.services.vpc.vpc_client import vpc_client


class vpc_security_group_required_tags(Check):
    """Check that security groups have the required tags."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        rules = [r for r in vpc_client.config_rules("vpc_required_security_group_tags") if str(r.get("key", "")).strip()]
        findings = []
        regions = sorted({sg.region for sg in vpc_client.security_groups.values()})
        if not rules:
            for region in regions:
                findings.append(manual(
                    new_report(self, vpc_client, {}, region, f"{vpc_client.audited_account}-{region}-security-group-tags", "security-group"),
                    "No rules are configured. Set vpc_required_security_group_tags in config/audit_config/vpc.yaml "
                    "to list the tags every security group must have."))
            return findings
        for sg in sorted(vpc_client.security_groups.values(), key=lambda s: (s.region, s.name)):
            report = new_report(self, vpc_client, sg, sg.region, sg.id, "security-group", sg.name)
            if vpc_client.is_unavailable(sg.region, "security_group_tags"):
                findings.append(manual(report, f"The tags of security group {sg.name} could not be read; review manually."))
                continue
            tags = vpc_client.security_group_tags.get(sg.id, {})
            missing, wrong = [], []
            for rule in rules:
                key = str(rule["key"]).strip()
                allowed = [str(v) for v in (rule.get("values") or [])]
                if key not in tags:
                    missing.append(key)
                elif allowed and tags[key] not in allowed:
                    wrong.append(f"{key}={tags[key]}")
            if missing or wrong:
                parts = []
                if missing:
                    parts.append(f"missing tag(s): {names_text(missing)}")
                if wrong:
                    parts.append(f"tag(s) with a value that is not allowed: {names_text(wrong)}")
                report.status = "FAIL"
                report.status_extended = f"Security group {sg.name} does not have the required tags; " + "; ".join(parts) + "."
            else:
                report.status = "PASS"
                report.status_extended = f"Security group {sg.name} has all required tags."
            findings.append(report)
        return findings
