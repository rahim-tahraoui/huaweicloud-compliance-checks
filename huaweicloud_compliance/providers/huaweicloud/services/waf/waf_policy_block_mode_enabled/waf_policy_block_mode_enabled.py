from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.waf.lib.waf_helpers import (
    evaluate_policies,
)
from huaweicloud_compliance.providers.huaweicloud.services.waf.waf_client import waf_client


class waf_policy_block_mode_enabled(Check):
    """Check that basic web protection blocks attacks."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        def judge(policy, summaries):
            if not policy.options.get("webattack"):
                return "FAIL", f"Basic web protection is switched off in WAF policy {policy.name}."
            if policy.action_category != "block":
                return "FAIL", f"Basic web protection of WAF policy {policy.name} is in {policy.action_category or 'an unknown'} mode, not block mode."
            return "PASS", f"Basic web protection of WAF policy {policy.name} is in block mode."

        return evaluate_policies(self, waf_client, "Basic web protection mode", False, judge)
