from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.waf.lib.waf_helpers import (
    evaluate_policies,
)
from huaweicloud_compliance.providers.huaweicloud.services.waf.waf_client import waf_client


class waf_policy_cc_protection_enabled(Check):
    """Check that policies have CC attack protection enabled."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        accept_log_only = waf_client.config_bool("waf_cc_accept_log_only")

        def judge(policy, summaries):
            summary = summaries.get("cc")
            active = (summary.enabled if accept_log_only else summary.enabled_not_log_only) if summary else 0
            if not policy.options.get("cc"):
                return "FAIL", f"CC attack protection is switched off in WAF policy {policy.name}."
            if active < 1:
                return "FAIL", (f"CC attack protection is on in WAF policy {policy.name} but it has no enabled "
                                + ("rule." if accept_log_only else "rule that blocks or challenges (log-only rules do not count)."))
            return "PASS", f"CC attack protection is enabled in WAF policy {policy.name} with {active} active rule(s)."

        return evaluate_policies(self, waf_client, "CC attack protection", True, judge)
