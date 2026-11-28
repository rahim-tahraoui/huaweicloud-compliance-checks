from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.obs.lib.obs_helpers import (
    evaluate_buckets,
    label,
    unknown,
)
from huaweicloud_compliance.providers.huaweicloud.services.obs.obs_client import obs_client


class obs_bucket_logging_enabled(Check):
    """Check that OBS buckets have access logging enabled."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        def evaluate(bucket):
            if bucket.logging_enabled is None:
                return unknown(bucket, "logging configuration")
            if bucket.logging_enabled:
                return "PASS", f"{label(bucket)} has logging enabled (logs go to {bucket.logging_target_bucket})."
            return "FAIL", f"{label(bucket)} does not have logging enabled."

        return evaluate_buckets(self, obs_client, evaluate)
