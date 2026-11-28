from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.waf.lib.waf_helpers import (
    enabled_rules,
    evaluate_policies,
)
from huaweicloud_compliance.providers.huaweicloud.services.waf.waf_client import waf_client


class waf_policy_information_leakage_prevention_configured(Check):
    """Check that policies have an information leakage prevention rule."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        def judge(policy, summaries):
            rules = enabled_rules(summaries, "antileakage")
            if not policy.options.get("antileakage"):
                return "FAIL", f"Information leakage prevention is switched off in WAF policy {policy.name}."
            if rules < 1:
                return "FAIL", f"Information leakage prevention is on in WAF policy {policy.name} but it has no enabled rule."
            return "PASS", f"WAF policy {policy.name} has {rules} enabled information leakage prevention rule(s)."

        return evaluate_policies(self, waf_client, "Information leakage prevention", True, judge)
