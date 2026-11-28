"""Reads the configuration of an OBS bucket through Huawei's official OBS SDK (``esdk-obs-python``).

Why this exists: the ``huaweicloudsdkobs`` package (the management SDK used for listing buckets
and for the "public status" calls) has NO operation for the bucket logging, the bucket
encryption or the bucket policy, and its public access block answer only carries ``is_public``
(not the four block settings). ``esdk-obs-python`` (python package ``obs``) has all of them.

``ObsConfigClient`` wraps ``obs.ObsClient`` and gives the OBS service the answer shapes it
already reads (see the *_PATHS lists in obs_service.py):

    get_bucket_logging(bucket)             -> logging_enabled.target_bucket
    get_bucket_encryption(bucket)          -> rule[].apply_server_side_encryption_by_default.sse_algorithm
    get_bucket_public_access_block(bucket) -> block_public_acls, ignore_public_acls,
                                              block_public_policy, restrict_public_buckets
    get_bucket_acl(bucket)                 -> owner.id, access_control_list.grant[].grantee.{id,canned}
                                              and .permission
    get_bucket_policy(bucket)              -> policy (the policy document as text)

The ``obs`` SDK does not raise for an API error, it returns a result with a status code. The
wrapper turns every status >= 300 into ``ObsApiError`` (with ``status_code`` and ``error_code``),
which is what the service already understands: 404 means "not configured", 429 / 5xx are
retried, anything else makes the dataset UNKNOWN (the checks report MANUAL).

A field the SDK did not fill is left OFF the answer (never defaulted), so the service reports
UNKNOWN instead of a wrong PASS or FAIL.
"""
from types import SimpleNamespace
from typing import Any, List, Optional


class ObsApiError(Exception):
    """An OBS API error answer (carries the HTTP status and the OBS error code)."""

    def __init__(self, message: str, status_code: Optional[int] = None, error_code: str = ""):
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code or ""


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


class ObsConfigClient:
    """Bucket configuration reads on top of ``obs.ObsClient`` (one client per region endpoint)."""

    def __init__(self, obs_client):
        self._client = obs_client

    # ------------------------------------------------------------------ transport
    def _body(self, method: str, bucket_name: str):
        """Call an ``obs.ObsClient`` method and return the body, or raise ObsApiError."""
        result = getattr(self._client, method)(bucket_name)
        status = getattr(result, "status", None)
        if not isinstance(status, int) or status >= 300:
            message = getattr(result, "errorMessage", None) or getattr(result, "reason", None) or "request failed"
            raise ObsApiError(
                f"{method} failed for bucket {bucket_name}: {message}",
                status_code=status if isinstance(status, int) else None,
                error_code=getattr(result, "errorCode", "") or "",
            )
        return getattr(result, "body", None)

    def close(self):
        close = getattr(self._client, "close", None)
        if callable(close):
            close()

    # ------------------------------------------------------------------ datasets
    def get_bucket_logging(self, bucket_name: str):
        body = self._body("getBucketLogging", bucket_name)
        if body is None:
            return SimpleNamespace()  # no answer body: unknown
        target = _text(getattr(body, "targetBucket", None))
        return SimpleNamespace(logging_enabled=SimpleNamespace(target_bucket=target) if target else None)

    def get_bucket_encryption(self, bucket_name: str):
        # A bucket without encryption answers 404 (handled by the service as "not configured").
        body = self._body("getBucketEncryption", bucket_name)
        algorithm = _text(getattr(body, "encryption", None)) if body is not None else ""
        if not algorithm:
            return SimpleNamespace()  # 200 without an algorithm is not a real answer: unknown
        return SimpleNamespace(
            rule=[SimpleNamespace(apply_server_side_encryption_by_default=SimpleNamespace(sse_algorithm=algorithm))]
        )

    def get_bucket_public_access_block(self, bucket_name: str):
        body = self._body("getBucketPublicAccessBlock", bucket_name)
        answer = SimpleNamespace()
        if body is None:
            return answer
        for sdk_name, field in (
            ("blockPublicAcls", "block_public_acls"),
            ("ignorePublicAcls", "ignore_public_acls"),
            ("blockPublicPolicy", "block_public_policy"),
            ("restrictPublicBuckets", "restrict_public_buckets"),
        ):
            value = getattr(body, sdk_name, None)
            if isinstance(value, bool):
                setattr(answer, field, value)
        return answer

    def get_bucket_acl(self, bucket_name: str):
        body = self._body("getBucketAcl", bucket_name)
        if body is None:
            return SimpleNamespace()
        owner = getattr(body, "owner", None)
        grants: List[Any] = []
        for grant in getattr(body, "grants", None) or []:
            grantee = getattr(grant, "grantee", None)
            group = _text(getattr(grantee, "group", None))
            # OBS answers the canned group ("Everyone"); S3-style answers a group URI (".../AllUsers").
            canned = group.rsplit("/", 1)[-1] if group else None
            grants.append(
                SimpleNamespace(
                    grantee=SimpleNamespace(id=_text(getattr(grantee, "grantee_id", None)) or None, canned=canned),
                    permission=getattr(grant, "permission", None),
                )
            )
        return SimpleNamespace(
            owner=SimpleNamespace(id=_text(getattr(owner, "owner_id", None)) or None),
            access_control_list=SimpleNamespace(grant=grants),
        )

    def get_bucket_policy(self, bucket_name: str):
        # A bucket without a policy answers 404 (handled by the service as "no policy").
        body = self._body("getBucketPolicy", bucket_name)
        policy = getattr(body, "policyJSON", None) if body is not None else None
        return SimpleNamespace(policy=policy) if policy is not None else SimpleNamespace()
