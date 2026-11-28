from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.obs.lib.obs_helpers import (
    evaluate_buckets,
    label,
    unknown,
)
from huaweicloud_compliance.providers.huaweicloud.services.obs.obs_client import obs_client

from huaweicloud_compliance.providers.huaweicloud.services.obs.obs_service import BLOCK_PUBLIC_ACCESS_FLAGS


class obs_bucket_public_access_block_enabled(Check):
    """Check that OBS buckets have every Block Public Access setting turned on."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        def evaluate(bucket):
            if bucket.public_access_block is None:
                return unknown(bucket, "block public access configuration")
            off = [f for f in BLOCK_PUBLIC_ACCESS_FLAGS if not bucket.public_access_block.get(f)]
            if not off:
                return "PASS", f"{label(bucket)} has Block Public Access fully configured."
            return "FAIL", f"{label(bucket)} does not have Block Public Access fully configured (off: {', '.join(off)})."

        return evaluate_buckets(self, obs_client, evaluate)
