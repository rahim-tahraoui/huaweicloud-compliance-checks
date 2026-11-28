from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.obs.lib.obs_helpers import (
    evaluate_buckets,
    label,
    unknown,
)
from huaweicloud_compliance.providers.huaweicloud.services.obs.obs_client import obs_client


REQUIRED = ("block_public_acls", "ignore_public_acls")


class obs_bucket_public_objects_blocked(Check):
    """Check that OBS buckets block public ACLs on objects (Block Public Access: block + ignore public ACLs).

    This keeps public objects out of a private bucket.
    """

    def execute(self) -> list[CheckReportHuaweiCloud]:
        def evaluate(bucket):
            if bucket.public_access_block is None:
                return unknown(bucket, "block public access configuration")
            off = [f for f in REQUIRED if not bucket.public_access_block.get(f)]
            if not off:
                return "PASS", f"{label(bucket)} blocks and ignores public ACLs, so objects cannot be made public."
            return "FAIL", f"{label(bucket)} allows public objects ({', '.join(off)} is off)."

        return evaluate_buckets(self, obs_client, evaluate)
