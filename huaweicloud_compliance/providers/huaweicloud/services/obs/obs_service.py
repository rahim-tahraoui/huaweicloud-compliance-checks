import json
import threading
import time
from typing import Dict, List, Optional, Set

from huaweicloudsdkobs.v1 import (
    GetBucketPolicyPublicStatusRequest,
    GetBucketPublicStatusRequest,
    ListBucketsRequest,
)

from huaweicloud_compliance.lib.logger import logger
from huaweicloud_compliance.providers.huaweicloud.lib.service.service import HuaweiCloudService
from huaweicloud_compliance.providers.huaweicloud.models import HuaweiCloudBaseModel
from huaweicloud_compliance.providers.huaweicloud.services.obs.lib.obs_paths import (
    first_valid,
    parse_policy,
    resolve,
    texts,
)

CONCURRENT_API_CALLS = 5  # OBS is rate limited; keep the per-bucket calls gentle
THROTTLE_RETRIES = 3
THROTTLE_BACKOFF_SECONDS = 1.0

BLOCK_PUBLIC_ACCESS_FLAGS = ("block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets")
PUBLIC_GRANTEES = ("everyone", "allusers")

# Field paths of the answers of ObsConfigClient (obs_config_client.py, which reads the bucket
# configuration through the official OBS SDK). Several candidates are kept so that an answer with
# another shape is never read wrongly: a path that does not exist on the answer makes the dataset
# UNKNOWN (see lib/obs_paths.py), never "not configured".
LOGGING_PATHS = ("logging_enabled.target_bucket", "bucket_logging_status.logging_enabled.target_bucket")
_SSE = "apply_server_side_encryption_by_default.sse_algorithm"
ENCRYPTION_PATHS = (
    f"rule[].{_SSE}",
    f"rules[].{_SSE}",
    f"server_side_encryption_configuration.rule[].{_SSE}",
    f"server_side_encryption_configuration.rules[].{_SSE}",
)
ACL_GRANT_PATHS = (
    "access_control_list.grant[]",
    "access_control_list.grants[]",
    "grants[]",
    "grant[]",
    "grant_list[]",
)
ACL_OWNER_PATHS = ("owner.id",)
POLICY_PATHS = ("policy",)


def block_public_access_paths(flag: str):
    return (flag, f"public_access_block_configuration.{flag}")


class OBS(HuaweiCloudService):
    """
    OBS (Object Storage Service) service class for Huawei Cloud.

    This class provides methods to interact with Huawei Cloud OBS service
    to retrieve buckets and their configuration.
    """

    def __init__(self, provider):
        super().__init__(__class__.__name__, provider, global_service=True)

        self.buckets: List[Bucket] = []
        # True once the bucket list was read. When False the list is empty because the
        # call failed, not because the account has no buckets.
        self.buckets_listed = False
        self._region_clients = {}
        self._config_clients = {}
        self._config_lock = threading.Lock()
        self._api_slots = threading.BoundedSemaphore(CONCURRENT_API_CALLS)
        # Datasets that could not be read: "<dataset>:<bucket>", for example "acl:my-bucket".
        self.unavailable: Set[str] = set()

        self._list_buckets()
        self.__threading_call__(self._load_bucket_details, list(self.buckets))

    def _client_for_region(self, region):
        """Return an OBS client bound to the bucket's region (cached).

        Bucket-scoped operations must target the bucket's own region endpoint,
        so a client is created per bucket region and reused. Falls back to the
        default-region client if one cannot be created.
        """
        if region not in self._region_clients:
            try:
                self._region_clients[region] = self.session.client("obs", region)
            except Exception as error:
                logger.error(
                    f"OBS - Could not create client for region {region}: {error}"
                )
                self._region_clients[region] = None
        return self._region_clients[region] or self.client

    def _config_client_for_region(self, region):
        """Return the client that reads the bucket configuration in the bucket's region (cached).

        Unlike _client_for_region there is no fallback: the management client cannot read the
        bucket logging, encryption or policy, so a failure here makes those datasets unknown.
        """
        with self._config_lock:
            if region not in self._config_clients:
                self._config_clients[region] = self.session.obs_config_client(region)
            return self._config_clients[region]

    @staticmethod
    def _is_no_policy_error(error: Exception) -> bool:
        """True when the error only says that the bucket has no policy (so nothing is public)."""
        status_code = getattr(error, "status_code", None) or getattr(error, "statusCode", None)
        error_code = getattr(error, "error_code", "") or getattr(error, "code", "")
        return status_code == 404 or error_code in {"NoSuchBucketPolicy", "NoSuchPolicy"}

    def _list_buckets(self):
        """List all OBS buckets."""
        if not self.client:
            return

        region = self.region
        logger.info(f"OBS - Listing Buckets in {region}...")

        try:
            response = self._call_with_retries(
                self.client.list_buckets, ListBucketsRequest()
            )

            self.buckets_listed = True

            if response and response.buckets and response.buckets.bucket:
                for bucket_data in response.buckets.bucket:
                    bucket_name = getattr(bucket_data, "name", "") or ""
                    bucket_region = getattr(bucket_data, "location", None) or region
                    bucket_client = self._client_for_region(bucket_region)

                    is_public = False
                    acl = ""
                    # The public status is only known when the bucket status call worked and
                    # the policy status call worked or only said that there is no policy.
                    public_status_known = False
                    policy_status_known = False

                    try:
                        public_status = self._call_with_retries(
                            bucket_client.get_bucket_public_status,
                            GetBucketPublicStatusRequest(bucket_name=bucket_name),
                        )
                        if public_status and public_status.is_public:
                            is_public = True
                        public_status_known = True
                    except Exception as public_error:
                        logger.error(
                            f"OBS - Public status check failed for bucket {bucket_name}: {public_error}"
                        )

                    try:
                        policy_status = self._call_with_retries(
                            bucket_client.get_bucket_policy_public_status,
                            GetBucketPolicyPublicStatusRequest(bucket_name=bucket_name),
                        )
                        if policy_status and policy_status.is_public:
                            is_public = True
                        policy_status_known = True
                    except Exception as policy_error:
                        policy_status_known = self._is_no_policy_error(policy_error)
                        if policy_status_known:
                            # A bucket without a policy is normal (nothing is public through a policy).
                            logger.debug(f"OBS - Bucket {bucket_name} has no bucket policy: {policy_error}")
                        else:
                            logger.error(
                                f"OBS - Policy public status check failed for bucket {bucket_name}: {policy_error}"
                            )

                    acl = "public" if is_public else "private"

                    self.buckets.append(
                        Bucket(
                            name=bucket_name,
                            region=bucket_region,
                            is_public=is_public,
                            acl=acl,
                            public_status_known=public_status_known and policy_status_known,
                        )
                    )

        except Exception as error:
            logger.error(
                f"{region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    # ------------------------------------------------------------------ #
    # Per-bucket configuration (logging, encryption, block public access, ACL, policy)
    # ------------------------------------------------------------------ #
    @staticmethod
    def _is_absent_error(error: Exception) -> bool:
        """True when the error only says that the configuration is not set on the bucket."""
        status_code = getattr(error, "status_code", None) or getattr(error, "statusCode", None)
        error_code = getattr(error, "error_code", "") or getattr(error, "code", "")
        return status_code == 404 and error_code != "NoSuchBucket"

    def _bucket_api(self, client, method: str, bucket_name: str):
        """Call a bucket-scoped OBS operation. Returns None when the configuration is not set."""
        function = getattr(client, method)  # a missing operation raises: dataset unknown
        with self._api_slots:
            for attempt in range(THROTTLE_RETRIES + 1):
                try:
                    return function(bucket_name)
                except Exception as error:
                    if self._is_absent_error(error):
                        return None
                    if attempt >= THROTTLE_RETRIES or not self._is_retriable_error(error):
                        raise
                    time.sleep(THROTTLE_BACKOFF_SECONDS * (attempt + 1))

    def _load_bucket_details(self, bucket: "Bucket"):
        datasets = (
            ("logging", self._read_logging),
            ("encryption", self._read_encryption),
            ("public_access_block", self._read_public_access_block),
            ("acl", self._read_acl),
            ("policy", self._read_policy),
        )
        try:
            client = self._config_client_for_region(bucket.region)
        except Exception as error:
            for dataset, _ in datasets:
                self.unavailable.add(f"{dataset}:{bucket.name}")
            logger.error(
                f"OBS - Could not create the configuration client for bucket {bucket.name} "
                f"(region {bucket.region}): {error.__class__.__name__}: {error}"
            )
            return
        for dataset, reader in datasets:
            try:
                reader(client, bucket)
            except Exception as error:
                self.unavailable.add(f"{dataset}:{bucket.name}")
                logger.error(f"OBS - Could not read {dataset} of bucket {bucket.name}: {error.__class__.__name__}: {error}")

    @staticmethod
    def _require(exists: bool, what: str):
        if not exists:
            raise ValueError(f"the answer has no field for {what}")

    def _read_logging(self, client, bucket):
        response = self._bucket_api(client, "get_bucket_logging", bucket.name)
        targets = []
        if response is not None:
            exists, values = first_valid(response, LOGGING_PATHS)
            self._require(exists, "the logging target bucket")
            targets = texts(values)
        bucket.logging_enabled = bool(targets)
        bucket.logging_target_bucket = targets[0] if targets else ""

    def _read_encryption(self, client, bucket):
        response = self._bucket_api(client, "get_bucket_encryption", bucket.name)
        algorithms = []
        if response is not None:
            exists, values = first_valid(response, ENCRYPTION_PATHS)
            self._require(exists, "the server-side encryption algorithm")
            algorithms = texts(values)
        bucket.encryption_algorithm = algorithms[0] if algorithms else ""

    def _read_public_access_block(self, client, bucket):
        response = self._bucket_api(client, "get_bucket_public_access_block", bucket.name)
        flags = {}
        for flag in BLOCK_PUBLIC_ACCESS_FLAGS:
            value = False  # no configuration: nothing is blocked
            if response is not None:
                exists, values = first_valid(response, block_public_access_paths(flag))
                self._require(exists, f"the block public access setting {flag}")
                value = any(v is True for v in values)
            flags[flag] = value
        bucket.public_access_block = flags

    def _read_acl(self, client, bucket):
        response = self._bucket_api(client, "get_bucket_acl", bucket.name)
        if response is None:
            raise ValueError("the bucket has no ACL answer")
        exists, grants = first_valid(response, ACL_GRANT_PATHS)
        self._require(exists, "the ACL grants")
        _, owner_ids = first_valid(response, ACL_OWNER_PATHS)
        owner_id = (texts(owner_ids) or [""])[0]
        public_permissions, other_grants, owner_unknown = set(), 0, False
        for grant in grants:
            _, permission = resolve(grant, "permission")
            _, canned = resolve(grant, "grantee.canned")
            _, grantee_id = resolve(grant, "grantee.id")
            permission = (texts(permission) or [""])[0].upper()
            canned = (texts(canned) or [""])[0].lower()
            grantee_id = (texts(grantee_id) or [""])[0]
            if canned in PUBLIC_GRANTEES:
                public_permissions.add(permission)
                other_grants += 1
            elif grantee_id and owner_id:
                other_grants += grantee_id != owner_id
            elif grantee_id:
                owner_unknown = True  # cannot tell the owner's own grant from a grant to someone else
        bucket.acl_public_permissions = sorted(public_permissions)
        bucket.acl_other_grants = None if owner_unknown else other_grants

    def _read_policy(self, client, bucket):
        response = self._bucket_api(client, "get_bucket_policy", bucket.name)
        if response is None:
            bucket.policy = BucketPolicy(exists=False)
            return
        exists, values = first_valid(response, POLICY_PATHS)
        self._require(exists, "the policy document")
        if not values:
            bucket.policy = BucketPolicy(exists=False)
            return
        if not isinstance(values[0], str):
            raise ValueError("the policy document is not text")
        bucket.policy = BucketPolicy(exists=True, **parse_policy(values[0]))


class BucketPolicy(HuaweiCloudBaseModel):
    """What the bucket policy grants (see lib/obs_paths.analyze_policy)."""

    exists: bool = False
    public_read: bool = False
    public_write: bool = False
    has_referer_condition: bool = False


class Bucket(HuaweiCloudBaseModel):
    """OBS Bucket model."""

    name: str
    region: str = ""
    is_public: bool = False
    acl: str = ""
    # False when the public status could not be read (is_public is then not reliable).
    public_status_known: bool = True
    # Bucket configuration. None means "could not be read or not returned" (checks report MANUAL),
    # which is different from "not configured" (False, "" or empty).
    logging_enabled: Optional[bool] = None
    logging_target_bucket: str = ""
    encryption_algorithm: Optional[str] = None  # "" = no encryption, "kms" / "AES256" = encrypted
    public_access_block: Optional[Dict[str, bool]] = None
    acl_public_permissions: Optional[List[str]] = None  # permissions the ACL gives to everyone
    acl_other_grants: Optional[int] = None  # ACL grants to anyone but the owner (None: unknown)
    policy: Optional[BucketPolicy] = None
