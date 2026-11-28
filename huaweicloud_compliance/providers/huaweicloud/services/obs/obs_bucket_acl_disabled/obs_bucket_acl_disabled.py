from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.obs.lib.obs_helpers import (
    evaluate_buckets,
    label,
    unknown,
)
from huaweicloud_compliance.providers.huaweicloud.services.obs.obs_client import obs_client


class obs_bucket_acl_disabled(Check):
    """Check that OBS buckets do not rely on ACLs: the bucket ACL grants nothing to anyone but the owner.

    Access is then controlled by bucket policies.
    """

    def execute(self) -> list[CheckReportHuaweiCloud]:
        def evaluate(bucket):
            if bucket.acl_other_grants is None:
                return unknown(bucket, "ACL")
            if bucket.acl_other_grants == 0:
                return "PASS", f"{label(bucket)} does not use ACL grants (only the owner has access through the ACL)."
            return "FAIL", f"{label(bucket)} uses ACL grants for {bucket.acl_other_grants} grantee(s) other than the owner."

        return evaluate_buckets(self, obs_client, evaluate)
