from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.waf.lib.waf_helpers import (
    enabled_rules,
    evaluate_policies,
)
from huaweicloud_compliance.providers.huaweicloud.services.waf.waf_client import waf_client
from huaweicloud_compliance.providers.huaweicloud.services.waf.waf_service import RULE_TYPES


class waf_policy_protection_rules_configured(Check):
    """Check that policies have protection rules configured."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        wanted = [t.lower() for t in waf_client.config_list("waf_required_rule_types")]
        wanted = [t for t in wanted if t in RULE_TYPES] or list(RULE_TYPES)
        needed = waf_client.config_int("waf_min_rule_types_configured", 1, 6)

        def judge(policy, summaries):
            configured = [t for t in wanted if policy.options.get(t) and enabled_rules(summaries, t) > 0]
            if len(configured) >= needed:
                return "PASS", f"WAF policy {policy.name} has protection rules configured: {', '.join(configured)}."
            return "FAIL", (f"WAF policy {policy.name} has {len(configured)} rule type(s) configured "
                            f"({', '.join(configured) or 'none'}), fewer than the required {needed}.")

        return evaluate_policies(self, waf_client, "Protection rules", True, judge)
