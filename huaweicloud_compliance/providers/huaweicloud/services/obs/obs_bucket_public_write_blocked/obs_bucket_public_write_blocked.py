from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.obs.lib.obs_helpers import (
    evaluate_buckets,
    label,
    unknown,
)
from huaweicloud_compliance.providers.huaweicloud.services.obs.obs_client import obs_client


WRITE_PERMISSIONS = {"WRITE", "WRITE_ACP", "FULL_CONTROL"}


class obs_bucket_public_write_blocked(Check):
    """Check that OBS buckets do not allow public write access, by ACL or by bucket policy."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        def evaluate(bucket):
            ways = []
            if bucket.acl_public_permissions and WRITE_PERMISSIONS & set(bucket.acl_public_permissions):
                ways.append("its ACL")
            if bucket.policy is not None and bucket.policy.public_write:
                ways.append("its bucket policy")
            if ways:
                return "FAIL", f"{label(bucket)} allows public write access through {' and '.join(ways)}."
            if bucket.acl_public_permissions is None:
                return unknown(bucket, "ACL")
            if bucket.policy is None:
                return unknown(bucket, "bucket policy")
            return "PASS", f"{label(bucket)} does not allow public write access."

        return evaluate_buckets(self, obs_client, evaluate)
