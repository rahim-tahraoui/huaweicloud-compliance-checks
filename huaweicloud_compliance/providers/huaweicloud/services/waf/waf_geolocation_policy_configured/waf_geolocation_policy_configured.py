from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.waf.lib.waf_helpers import (
    enabled_rules,
    evaluate_policies,
)
from huaweicloud_compliance.providers.huaweicloud.services.waf.waf_client import waf_client


class waf_geolocation_policy_configured(Check):
    """Check that policies have geolocation access control configured."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        def judge(policy, summaries):
            rules = enabled_rules(summaries, "geoip")
            if not policy.options.get("geoip"):
                return "FAIL", f"WAF policy {policy.name} has geolocation access control switched off."
            if rules < 1:
                return "FAIL", f"WAF policy {policy.name} has geolocation access control on but no enabled rule."
            return "PASS", f"WAF policy {policy.name} has geolocation access control on with {rules} enabled rule(s)."

        return evaluate_policies(self, waf_client, "Geolocation access control", True, judge)
