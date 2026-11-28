from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_client import iam_client
from huaweicloud_compliance.providers.huaweicloud.services.iam.lib.iam_helpers import (
    account_resource_id,
    manual,
    manual_for_missing,
    new_report,
)


class iam_login_policy_configured(Check):
    """Check that the login authentication policy is configured."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        resource_id = account_resource_id(iam_client, "login-policy")
        policy = iam_client.login_policy
        if policy is None:
            return [manual_for_missing(self, iam_client, resource_id, "login-policy", "The login policy", "login_policy")
                    or manual(new_report(self, iam_client, {}, resource_id, "login-policy"), "The login policy was not returned; review manually.")]
        max_failed = iam_client.config_int("iam_login_policy_max_failed_attempts", 1)
        min_lockout = iam_client.config_int("iam_login_policy_min_lockout_minutes", 1)
        max_session = iam_client.config_int("iam_login_policy_max_session_timeout_minutes", 1)
        issues = []
        if not 0 < policy.login_failed_times <= max_failed:
            issues.append(f"account lockout is not set to {max_failed} failed logins or fewer (current: {policy.login_failed_times or 'off'})")
        if policy.lockout_duration < min_lockout:
            issues.append(f"the lockout lasts {policy.lockout_duration} minutes, less than {min_lockout}")
        if not 0 < policy.session_timeout <= max_session:
            issues.append(f"the session timeout is not {max_session} minutes or less (current: {policy.session_timeout or 'off'})")
        report = new_report(self, iam_client, policy, resource_id, "login-policy")
        if issues:
            report.status = "FAIL"
            report.status_extended = "The login authentication policy is not configured as required: " + "; ".join(issues) + "."
        else:
            report.status = "PASS"
            report.status_extended = (f"The login authentication policy locks accounts after {policy.login_failed_times} failed logins "
                                      f"for {policy.lockout_duration} minutes and times sessions out after {policy.session_timeout} minutes.")
        return [report]
