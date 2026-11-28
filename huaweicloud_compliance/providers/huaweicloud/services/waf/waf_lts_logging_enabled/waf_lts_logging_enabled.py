from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.waf.lib.waf_helpers import (
    manual_for_regions,
    new_report,
    unavailable_regions,
)
from huaweicloud_compliance.providers.huaweicloud.services.waf.waf_client import waf_client


class waf_lts_logging_enabled(Check):
    """Check that full logging to LTS is enabled for WAF."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = manual_for_regions(self, waf_client, "lts", "lts", "WAF logging")
        unreadable = set(unavailable_regions(waf_client, "lts"))
        required = {s.lower() for s in waf_client.config_list("waf_lts_required_streams")} & {"access", "attack"}
        required = required or {"access", "attack"}
        for config in sorted(waf_client.lts_configs.values(), key=lambda c: (c.region, c.enterprise_project_id)):
            if config.region in unreadable:
                continue
            resource_id = f"{config.region}-{config.enterprise_project_id}-lts"
            report = new_report(self, waf_client, config, config.region, resource_id, "lts")
            issues = []
            if not config.enabled:
                issues.append("full logging is switched off")
            else:
                if not config.group_id:
                    issues.append("no LTS log group is configured")
                if "access" in required and not config.access_stream_id:
                    issues.append("no access log stream is configured")
                if "attack" in required and not config.attack_stream_id:
                    issues.append("no attack log stream is configured")
            if issues:
                report.status = "FAIL"
                report.status_extended = f"WAF logging to LTS is not complete for enterprise project {config.enterprise_project_id}: " + "; ".join(issues) + "."
            else:
                report.status = "PASS"
                report.status_extended = f"WAF full logging to LTS is enabled for enterprise project {config.enterprise_project_id}."
            findings.append(report)
        return findings
