from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.obs.lib.obs_helpers import (
    evaluate_buckets,
    label,
    unknown,
)
from huaweicloud_compliance.providers.huaweicloud.services.obs.obs_client import obs_client


class obs_bucket_server_side_encryption_enabled(Check):
    """Check that OBS buckets encrypt new objects on the server side by default."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        def evaluate(bucket):
            if bucket.encryption_algorithm is None:
                return unknown(bucket, "server-side encryption configuration")
            if bucket.encryption_algorithm:
                return "PASS", f"{label(bucket)} has server-side encryption enabled ({bucket.encryption_algorithm})."
            return "FAIL", f"{label(bucket)} does not have server-side encryption enabled."

        return evaluate_buckets(self, obs_client, evaluate)
