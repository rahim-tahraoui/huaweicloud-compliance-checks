from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.obs.lib.obs_helpers import (
    evaluate_buckets,
    label,
    unknown,
)
from huaweicloud_compliance.providers.huaweicloud.services.obs.obs_client import obs_client


class obs_bucket_url_validation_enabled(Check):
    """Check that OBS buckets use URL validation (a Referer condition in the bucket policy)."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        def evaluate(bucket):
            if bucket.policy is None:
                return unknown(bucket, "bucket policy")
            if bucket.policy.has_referer_condition:
                return "PASS", f"{label(bucket)} has URL validation (a Referer condition) in its bucket policy."
            return "FAIL", f"{label(bucket)} does not have URL validation configured."

        return evaluate_buckets(self, obs_client, evaluate)
