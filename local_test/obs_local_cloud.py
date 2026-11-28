"""
Local, offline stand-in for Huawei Cloud OBS (bucket configuration).

Nothing here touches the network. The local data file describes each bucket in plain terms
(logging target, encryption algorithm, block public access flags, ACL grants, policy). It is
served in two layers, exactly as in a real scan:

  * LocalOBSClient      plays the management SDK (huaweicloudsdkobs): bucket list and the two
                        "public status" calls, answered with real huaweicloudsdkobs models;
  * LocalEsdkClient     plays the official OBS SDK (esdk-obs-python, package ``obs``) that reads
                        the bucket configuration. It answers with the real ``obs.model`` classes
                        (Logging, GetBucketEncryptionResponse, GetBPAModel, ACL, Policy) wrapped in
                        a GetResult with an HTTP status, like the real SDK. The real
                        ObsConfigClient adapter (obs_config_client.py) sits on top of it.

Flow used by the tests:
    JSON file -> obs.model objects -> LocalEsdkClient -> ObsConfigClient -> OBS service -> check

The models are built strictly: a field the SDK model does not have is rejected, so the local data
can never drift from what the real SDK returns. test_the_sdk_can_represent_every_obs_answer names
any field the adapter reads that an upgraded SDK no longer has.

The local API also enforces rules the real API has:
  * bucket-scoped calls must go to the endpoint of the bucket's own region (else 301),
  * a bucket without encryption, block public access configuration or policy answers 404,
  * a denied dataset answers 403.
"""
from __future__ import annotations

import copy
import importlib
import json
import sys
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional
from unittest import mock

import huaweicloudsdkobs.v1.model as obs_sdk
import obs.model as esdk_model
from freezegun import freeze_time

from huaweicloud_compliance.providers.huaweicloud.services.obs.obs_config_client import ObsConfigClient
from huaweicloud_compliance.providers.huaweicloud.services.obs.obs_service import (
    BLOCK_PUBLIC_ACCESS_FLAGS,
    OBS,
)

HERE = Path(__file__).resolve().parent
DEFAULT_DATA_FILE = HERE / "local_data" / "obs_local_data.json"
OBS_PACKAGE = "huaweicloud_compliance.providers.huaweicloud.services.obs"
OBS_DIR = HERE.parent / "huaweicloud_compliance" / "providers" / "huaweicloud" / "services" / "obs"
GET_PROVIDER = "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider"
ACCOUNT_ID = "123456789012"
LOCAL_NOW = "2026-11-08 00:00:00"
DATASETS = ("logging", "encryption", "public_access_block", "acl", "policy")
BUCKET_KEYS = set(DATASETS) | {"denied"}
TOP_KEYS = {"_readme", "default_region", "owner_id", "buckets", "public_status", "policy_public_status", "public_status_denied", "config"}


# --------------------------------------------------------------------------- #
# Strict JSON -> SDK model builder and failure injection
# --------------------------------------------------------------------------- #
def _module_of(cls):
    """The package that holds the SDK model classes (the SDK keeps one class per submodule)."""
    parent = sys.modules[cls.__module__.rsplit(".", 1)[0]]
    return parent if hasattr(parent, cls.__name__) else sys.modules[cls.__module__]


def _convert(value: Any, type_str: str, module) -> Any:
    if value is None:
        return None
    if type_str.startswith("list["):
        return [_convert(v, type_str[5:-1], module) for v in value]
    cls = getattr(module, type_str, None)
    if cls is not None and hasattr(cls, "openapi_types"):
        return build_model(cls, value)
    return value


def build_model(cls, data: Dict[str, Any]):
    """Build an SDK model from a dict and fail on any field the SDK does not have."""
    unknown = set(data) - set(cls.openapi_types)
    if unknown:
        raise ValueError(
            f"Field(s) {sorted(unknown)} do not exist on SDK model {cls.__name__}. "
            "The local data must use the same field names as the Huawei Cloud API. "
            f"The SDK model has: {sorted(cls.openapi_types)}"
        )
    module = _module_of(cls)
    return cls(**{k: _convert(v, cls.openapi_types[k], module) for k, v in data.items()})


def load_local_data(path: Optional[Path] = None) -> Dict[str, Any]:
    return json.loads(Path(path or DEFAULT_DATA_FILE).read_text(encoding="utf-8"))


class LocalApiError(Exception):
    """What the SDK raises for an API error (carries status_code and error_code)."""

    def __init__(self, message: str, status_code: int = 400, error_code: str = "OBS.0001"):
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code


class _Injection:
    """Failure injection: errors raised for chosen calls, and a throttle answered once."""

    def __init__(self, fail: Optional[Dict[str, Exception]], throttle_once: Optional[set]):
        self.fail = dict(fail or {})
        self.throttle_once = set(throttle_once or ())
        self.calls: List[Dict[str, Any]] = []
        self._lock = threading.Lock()

    def enter(self, method: str, *scopes: str, **extra) -> None:
        """Record the call; raise the injected error for the most specific matching key."""
        with self._lock:
            self.calls.append({"method": method, **extra})
            throttled = method in self.throttle_once
            self.throttle_once.discard(method)
        if throttled:
            raise LocalApiError("Throttling", status_code=429, error_code="Throttling")
        for scope in scopes:
            key = f"{method}:{scope}"
            if key in self.fail:
                raise self.fail[key]
        if method in self.fail:
            raise self.fail[method]


# --------------------------------------------------------------------------- #
# Answers of the official OBS SDK (real obs.model classes) and the fields the adapter reads
# --------------------------------------------------------------------------- #
def _ok(body) -> esdk_model.GetResult:
    return esdk_model.GetResult(status=200, reason="OK", body=body)


def _error(status: int, code: str, message: str) -> esdk_model.GetResult:
    return esdk_model.GetResult(status=status, reason=message, code=code, message=message)


# model class -> fields that ObsConfigClient reads from it
ESDK_FIELDS_READ = {
    "GetResult": {"status", "reason", "errorCode", "errorMessage", "body"},
    "Logging": {"targetBucket"},
    "GetBucketEncryptionResponse": {"encryption"},
    "GetBPAModel": {"blockPublicAcls", "ignorePublicAcls", "blockPublicPolicy", "restrictPublicBuckets"},
    "ACL": {"owner", "grants"},
    "Owner": {"owner_id"},
    "Grant": {"grantee", "permission"},
    "Grantee": {"grantee_id", "group"},
    "Policy": {"policyJSON"},
}
ESDK_METHODS_CALLED = (
    "getBucketLogging",
    "getBucketEncryption",
    "getBucketPublicAccessBlock",
    "getBucketAcl",
    "getBucketPolicy",
)


def sdk_shape_problems() -> List[str]:
    """What the installed OBS SDK (esdk-obs-python) no longer offers that ObsConfigClient needs."""
    problems = []
    from obs import ObsClient

    for method in ESDK_METHODS_CALLED:
        if not callable(getattr(ObsClient, method, None)):
            problems.append(f"ObsClient has no method {method}")
    for class_name, fields in ESDK_FIELDS_READ.items():
        model = getattr(esdk_model, class_name, None)
        allowed = set(getattr(model, "allowedAttr", {}) or [])
        if model is None:
            problems.append(f"obs.model has no class {class_name}")
        elif fields - allowed:
            problems.append(f"{class_name} has no field(s) {sorted(fields - allowed)} (it has {sorted(allowed)})")
    return problems


# --------------------------------------------------------------------------- #
# Local OBS client
# --------------------------------------------------------------------------- #
class LocalOBSClient:
    """Serves SDK response objects like OBS. ``region`` is the endpoint the client targets."""

    def __init__(self, region: str, data: Dict[str, Any], inject: _Injection):
        self.region = region
        self._data = data
        self._inject = inject
        self._location = {b["name"]: b.get("location") for b in data["buckets"]["bucket"]}

    @property
    def calls(self) -> List[Dict[str, Any]]:
        return self._inject.calls

    def _bucket_call(self, method: str, request, dataset: Optional[str] = None):
        name = getattr(request, "bucket_name", None)
        self._inject.enter(method, str(name), bucket=name, region=self.region)
        if name not in self._location:
            raise LocalApiError(f"bucket {name} does not exist", 404, "NoSuchBucket")
        if self._location[name] != self.region:
            raise LocalApiError(f"bucket {name} is in {self._location[name]}", 301, "PermanentRedirect")
        config = self._data.get("config", {}).get(name, {})
        if dataset and dataset in config.get("denied", []):
            raise LocalApiError("access denied", 403, "AccessDenied")
        return name, config

    # --- bucket list and public status (served as before)
    def list_buckets(self, request):
        self._inject.enter("list_buckets", region=self.region)
        return build_model(obs_sdk.ListBucketsResponse, {"buckets": self._data["buckets"]})

    def get_bucket_public_status(self, request):
        name, _ = self._bucket_call("get_bucket_public_status", request)
        if name in self._data.get("public_status_denied", []):
            raise LocalApiError("access denied", 403, "AccessDenied")
        return build_model(obs_sdk.GetBucketPublicStatusResponse, self._data["public_status"][name])

    def get_bucket_policy_public_status(self, request):
        name, _ = self._bucket_call("get_bucket_policy_public_status", request)
        status = self._data.get("policy_public_status", {}).get(name)
        if status is None:
            raise LocalApiError("The bucket policy does not exist", 404, "NoSuchBucketPolicy")
        return build_model(obs_sdk.GetBucketPolicyPublicStatusResponse, status)


class LocalEsdkClient:
    """Plays ``obs.ObsClient``: camelCase methods that answer a GetResult (status, errorCode, body)."""

    def __init__(self, region: str, data: Dict[str, Any], inject: _Injection):
        self.region = region
        self._data = data
        self._inject = inject
        self._location = {b["name"]: b.get("location") for b in data["buckets"]["bucket"]}

    def _bucket_call(self, method: str, bucket_name: str, dataset: str):
        """Returns (bucket config, None), or (None, error answer) the way the real API answers."""
        self._inject.enter(method, str(bucket_name), bucket=bucket_name, region=self.region)
        if bucket_name not in self._location:
            return None, _error(404, "NoSuchBucket", f"bucket {bucket_name} does not exist")
        if self._location[bucket_name] != self.region:
            return None, _error(301, "PermanentRedirect", f"bucket {bucket_name} is in {self._location[bucket_name]}")
        config = self._data.get("config", {}).get(bucket_name, {})
        if dataset in config.get("denied", []):
            return None, _error(403, "AccessDenied", "access denied")
        return config, None

    def getBucketLogging(self, bucketName):
        config, error = self._bucket_call("get_bucket_logging", bucketName, "logging")
        if error:
            return error
        target = (config.get("logging") or {}).get("target_bucket")
        return _ok(esdk_model.Logging(targetBucket=target, targetPrefix="logs/" if target else None))

    def getBucketEncryption(self, bucketName):
        config, error = self._bucket_call("get_bucket_encryption", bucketName, "encryption")
        if error:
            return error
        if not config.get("encryption"):
            return _error(404, "NoSuchEncryptionConfiguration", "no encryption configuration")
        return _ok(esdk_model.GetBucketEncryptionResponse(encryption=config["encryption"]["sse_algorithm"]))

    def getBucketPublicAccessBlock(self, bucketName):
        config, error = self._bucket_call("get_bucket_public_access_block", bucketName, "public_access_block")
        if error:
            return error
        if not config.get("public_access_block"):
            return _error(404, "NoSuchPublicAccessBlockConfiguration", "no public access block configuration")
        flags = {f: bool(config["public_access_block"].get(f, False)) for f in BLOCK_PUBLIC_ACCESS_FLAGS}
        return _ok(
            esdk_model.GetBPAModel(
                blockPublicAcls=flags["block_public_acls"],
                ignorePublicAcls=flags["ignore_public_acls"],
                blockPublicPolicy=flags["block_public_policy"],
                restrictPublicBuckets=flags["restrict_public_buckets"],
            )
        )

    def getBucketAcl(self, bucketName):
        config, error = self._bucket_call("get_bucket_acl", bucketName, "acl")
        if error:
            return error
        owner_id = self._data["owner_id"]
        grants = []
        for grant in config.get("acl", [{"grantee": "owner", "permission": "FULL_CONTROL"}]):
            who = grant["grantee"]
            if who == "everyone":
                grantee = esdk_model.Grantee(group="Everyone")  # what the SDK answers for the canned group
            else:
                grantee = esdk_model.Grantee(grantee_id=owner_id if who == "owner" else who)
            grants.append(esdk_model.Grant(grantee=grantee, permission=grant["permission"]))
        return _ok(esdk_model.ACL(owner=esdk_model.Owner(owner_id=owner_id), grants=grants))

    def getBucketPolicy(self, bucketName):
        config, error = self._bucket_call("get_bucket_policy", bucketName, "policy")
        if error:
            return error
        policy = config.get("policy")
        if policy is None:
            return _error(404, "NoSuchBucketPolicy", "The bucket policy does not exist")
        return _ok(esdk_model.Policy(policyJSON=policy if isinstance(policy, str) else json.dumps(policy)))


# --------------------------------------------------------------------------- #
# Provider stand-in and service builder
# --------------------------------------------------------------------------- #
def build_provider(
    client_for: Optional[Callable[[str], LocalOBSClient]],
    default_region: str = "ap-southeast-1",
    config_client_for: Optional[Callable[[str], ObsConfigClient]] = None,
):
    provider = mock.MagicMock()
    provider.identity = SimpleNamespace(account_id=ACCOUNT_ID, account_name="local-account", domain_id=ACCOUNT_ID, user_id="")
    provider.audit_resources = []
    provider.audit_metadata = SimpleNamespace(expected_checks=[])
    provider.audit_config = {}
    provider.get_default_region = mock.MagicMock(return_value=default_region)
    provider.session = mock.MagicMock()
    provider.session.client = mock.MagicMock(
        side_effect=lambda service, region=None: client_for(region or default_region) if client_for else mock.MagicMock(region=region)
    )
    provider.session.obs_config_client = mock.MagicMock(
        side_effect=lambda region=None: config_client_for(region or default_region) if config_client_for else mock.MagicMock()
    )
    return provider


class LocalCloud:
    """The real OBS service object filled from the local data file."""

    def __init__(
        self,
        data_file: Optional[Path] = None,
        mutate: Optional[Callable[[Dict[str, Any]], None]] = None,
        fail: Optional[Dict[str, Exception]] = None,
        throttle_once: Optional[set] = None,
    ):
        self.data = copy.deepcopy(load_local_data(data_file or DEFAULT_DATA_FILE))
        if mutate:
            mutate(self.data)
        unknown = set(self.data) - TOP_KEYS
        if unknown:
            raise ValueError(f"Unknown section(s) {sorted(unknown)} in the local data")
        for name, config in self.data.get("config", {}).items():
            if set(config) - BUCKET_KEYS:
                raise ValueError(f"Unknown section(s) {sorted(set(config) - BUCKET_KEYS)} for bucket {name}")
        self._inject = _Injection(fail, throttle_once)
        self.clients: Dict[str, LocalOBSClient] = {}
        self.config_clients: Dict[str, ObsConfigClient] = {}

        def client_for(region: str) -> LocalOBSClient:
            if region not in self.clients:
                self.clients[region] = LocalOBSClient(region, self.data, self._inject)
            return self.clients[region]

        def config_client_for(region: str) -> ObsConfigClient:
            if region not in self.config_clients:
                # The real adapter on top of the local stand-in of the official OBS SDK.
                self.config_clients[region] = ObsConfigClient(LocalEsdkClient(region, self.data, self._inject))
            return self.config_clients[region]

        self.obs = OBS(build_provider(client_for, self.data.get("default_region", "ap-southeast-1"), config_client_for))
        self.region_of = {b["name"]: b["location"] for b in self.data["buckets"]["bucket"]}

    @property
    def calls(self) -> List[Dict[str, Any]]:
        return self._inject.calls


def discover_obs_check_ids() -> List[str]:
    """Every folder in services/obs that has a <name>.metadata.json is a check."""
    return sorted(d.name for d in OBS_DIR.iterdir() if d.is_dir() and (d / f"{d.name}.metadata.json").is_file())


def run_check(check_id: str, cloud: LocalCloud):
    """Run an unchanged check class against the given (local-data) OBS service."""
    with mock.patch(GET_PROVIDER, return_value=build_provider(None)):
        module = importlib.import_module(f"{OBS_PACKAGE}.{check_id}.{check_id}")
        with mock.patch.object(module, "obs_client", cloud.obs), freeze_time(LOCAL_NOW):
            return getattr(module, check_id)().execute()
