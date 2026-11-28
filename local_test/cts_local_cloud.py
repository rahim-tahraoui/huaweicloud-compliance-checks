"""
Local, offline stand-in for Huawei Cloud CTS (and the OBS buckets its trackers use).

Nothing here touches the network. The local data file holds what the CTS and OBS APIs
return. It is turned into real huaweicloudsdkcts / huaweicloudsdkobs model objects and
served by LocalCTSClient and LocalOBSClient, which plug into the unchanged CTS and OBS
service classes (cts_service.py, obs_service.py) and the unchanged check classes.

Flow used by the tests:
    JSON file -> SDK model objects -> LocalCTSClient / LocalOBSClient
              -> CTS and OBS services -> check

The local clients also enforce rules the real APIs have, so a request the real cloud would
reject fails here too:
  * ListNotifications needs a notification type ("smn" or "fun").
  * CTS is regional: every region has its own trackers and notifications.
  * Bucket-scoped OBS calls must go to the endpoint of the bucket's own region.
  * A bucket without a policy answers the policy status call with a 404 error.

Which model class holds a tracker, a notification or a bucket is read from the SDK itself
(the type of the response field), and any field in the data file that the SDK does not
have stops the loader with an error that lists the fields the SDK does have.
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

import huaweicloudsdkcts.v3.model as cts_sdk
import huaweicloudsdkobs.v1.model as obs_sdk
from freezegun import freeze_time

from huaweicloud_compliance.providers.huaweicloud.services.cts.cts_service import CTS
from huaweicloud_compliance.providers.huaweicloud.services.obs.obs_service import OBS

HERE = Path(__file__).resolve().parent
DEFAULT_DATA_FILE = HERE / "local_data" / "cts_local_data.json"
CTS_PACKAGE = "huaweicloud_compliance.providers.huaweicloud.services.cts"
CTS_DIR = (
    HERE.parent / "huaweicloud_compliance" / "providers" / "huaweicloud" / "services" / "cts"
)
GET_PROVIDER = "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider"
ACCOUNT_ID = "123456789012"
# Checks run with this clock so results never depend on the day the tests run.
LOCAL_NOW = "2026-11-08 00:00:00"

NOTIFICATION_TYPES = ("smn", "fun")
REGION_KEYS = {"trackers", "notifications"}
OBS_KEYS = {"buckets", "public_status", "policy_public_status", "public_status_denied"}


# --------------------------------------------------------------------------- #
# JSON -> SDK models (strict: unknown fields are rejected)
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


def build_items(response_cls, field: str, items: List[Dict[str, Any]]) -> list:
    """Build the items of a response list field, with the item class taken from the SDK."""
    type_str = response_cls.openapi_types[field]  # for example "list[TrackerResponseBody]"
    return _convert(items, type_str, _module_of(response_cls))


def load_local_data(path: Optional[Path] = None) -> Dict[str, Any]:
    return json.loads(Path(path or DEFAULT_DATA_FILE).read_text(encoding="utf-8"))


class LocalApiError(Exception):
    """What the SDK raises for an API error (carries status_code and error_code)."""

    def __init__(self, message: str, status_code: int = 400, error_code: str = "CTS.0001"):
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code


class _Injection:
    """Failure injection shared by the local clients (same idea as LocalIAMClient)."""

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
# Local CTS client (one per region)
# --------------------------------------------------------------------------- #
class LocalCTSClient:
    """Serves SDK response objects like the CTS v3 API of one region."""

    def __init__(
        self,
        region: str,
        region_data: Dict[str, Any],
        fail: Optional[Dict[str, Exception]] = None,
        throttle_once: Optional[set] = None,
    ):
        unknown = set(region_data) - REGION_KEYS
        if unknown:
            raise ValueError(f"Unknown section(s) {sorted(unknown)} for region {region}")
        bad_types = set(region_data.get("notifications", {})) - set(NOTIFICATION_TYPES)
        if bad_types:
            raise ValueError(f"Unknown notification type(s) {sorted(bad_types)} for region {region}")
        self.region = region
        self._inject = _Injection(fail, throttle_once)
        self._trackers = build_items(
            cts_sdk.ListTrackersResponse, "trackers", region_data.get("trackers", [])
        )
        self._notifications = {
            ntype: build_items(cts_sdk.ListNotificationsResponse, "notifications", items)
            for ntype, items in region_data.get("notifications", {}).items()
        }

    @property
    def calls(self) -> List[Dict[str, Any]]:
        return self._inject.calls

    def list_trackers(self, request):
        self._inject.enter("list_trackers", self.region, region=self.region)
        name, tracker_type = getattr(request, "tracker_name", None), getattr(request, "tracker_type", None)
        if tracker_type not in (None, "system", "data"):
            raise LocalApiError("tracker_type must be system or data", 400, "CTS.0001")
        trackers = [
            t for t in self._trackers
            if (not name or t.tracker_name == name) and (not tracker_type or t.tracker_type == tracker_type)
        ]
        return cts_sdk.ListTrackersResponse(trackers=trackers)

    def list_notifications(self, request):
        ntype = getattr(request, "notification_type", None)
        self._inject.enter(
            "list_notifications", f"{ntype}:{self.region}", str(ntype), region=self.region, notification_type=ntype
        )
        if ntype not in NOTIFICATION_TYPES:
            # The type is part of the URL of the real call; anything else is rejected.
            raise LocalApiError("notification_type must be smn or fun", 400, "CTS.0001")
        return cts_sdk.ListNotificationsResponse(notifications=list(self._notifications.get(ntype, [])))


# --------------------------------------------------------------------------- #
# Local OBS client
# --------------------------------------------------------------------------- #
class LocalOBSClient:
    """Serves SDK response objects like OBS. ``region`` is the endpoint the client targets."""

    def __init__(self, region: str, obs_data: Dict[str, Any], inject: _Injection):
        self.region = region
        self._data = obs_data
        self._inject = inject
        self._location = {b["name"]: b.get("location") for b in obs_data["buckets"]["bucket"]}

    @property
    def calls(self) -> List[Dict[str, Any]]:
        return self._inject.calls

    def _bucket_call(self, method: str, request):
        name = getattr(request, "bucket_name", None)
        self._inject.enter(method, str(name), bucket=name, region=self.region)
        if name not in self._location:
            raise LocalApiError(f"bucket {name} does not exist", 404, "NoSuchBucket")
        if self._location[name] != self.region:
            # Bucket-scoped calls must target the bucket's own region endpoint.
            raise LocalApiError(f"bucket {name} is in {self._location[name]}", 301, "PermanentRedirect")
        return name

    def list_buckets(self, request):
        self._inject.enter("list_buckets", region=self.region)
        return build_model(obs_sdk.ListBucketsResponse, {"buckets": self._data["buckets"]})

    def get_bucket_public_status(self, request):
        name = self._bucket_call("get_bucket_public_status", request)
        if name in self._data.get("public_status_denied", []):
            raise LocalApiError("access denied", 403, "AccessDenied")
        status = self._data["public_status"][name]
        return build_model(obs_sdk.GetBucketPublicStatusResponse, status)

    def get_bucket_policy_public_status(self, request):
        name = self._bucket_call("get_bucket_policy_public_status", request)
        status = self._data.get("policy_public_status", {}).get(name)
        if status is None:
            # A bucket without a policy has no policy status.
            raise LocalApiError("The bucket policy does not exist", 404, "NoSuchBucketPolicy")
        return build_model(obs_sdk.GetBucketPolicyPublicStatusResponse, status)


# --------------------------------------------------------------------------- #
# Provider stand-in and service builder
# --------------------------------------------------------------------------- #
def build_provider(
    cts_clients: Dict[str, LocalCTSClient],
    obs_client_for: Optional[Callable[[str], LocalOBSClient]] = None,
    audit_config: Optional[Dict[str, Any]] = None,
):
    provider = mock.MagicMock()
    provider.identity = SimpleNamespace(
        account_id=ACCOUNT_ID, account_name="local-account", domain_id=ACCOUNT_ID, user_id=""
    )
    provider.audit_resources = []
    provider.audit_metadata = SimpleNamespace(expected_checks=[])
    provider.audit_config = dict(audit_config or {})
    default_region = next(iter(cts_clients), "ap-southeast-1")
    provider.get_default_region = mock.MagicMock(return_value=default_region)

    def client(service, region=None):
        if service == "obs" and obs_client_for:
            return obs_client_for(region or default_region)
        if service == "cts" and region in cts_clients:
            return cts_clients[region]
        return mock.MagicMock(region=region or default_region)

    provider.session = mock.MagicMock()
    provider.session.client = mock.MagicMock(side_effect=client)
    provider.generate_regional_clients = mock.MagicMock(
        side_effect=lambda service: dict(cts_clients) if service == "cts" else {}
    )
    return provider


class LocalCloud:
    """The real CTS and OBS service objects filled from the local data file."""

    def __init__(
        self,
        data_file: Optional[Path] = None,
        audit_config: Optional[Dict[str, Any]] = None,
        mutate: Optional[Callable[[Dict[str, Any]], None]] = None,
        fail: Optional[Dict[str, Exception]] = None,
        throttle_once: Optional[set] = None,
    ):
        self.data = copy.deepcopy(load_local_data(data_file))
        if mutate:
            mutate(self.data)
        unknown = set(self.data) - {"_readme", "regions", "obs"}
        if unknown:
            raise ValueError(f"Unknown section(s) {sorted(unknown)} in the local data")
        unknown_obs = set(self.data["obs"]) - OBS_KEYS
        if unknown_obs:
            raise ValueError(f"Unknown OBS section(s) {sorted(unknown_obs)} in the local data")

        self.cts_clients = {
            region: LocalCTSClient(region, region_data, fail, throttle_once)
            for region, region_data in self.data["regions"].items()
        }
        obs_inject = _Injection(fail, None)
        self.obs_clients: Dict[str, LocalOBSClient] = {}

        def obs_client_for(region: str) -> LocalOBSClient:
            if region not in self.obs_clients:
                self.obs_clients[region] = LocalOBSClient(region, self.data["obs"], obs_inject)
            return self.obs_clients[region]

        provider = build_provider(self.cts_clients, obs_client_for, audit_config)
        self.cts = CTS(provider)
        self.obs = OBS(provider)
        self.obs_calls = obs_inject.calls
        # resource id -> region it was defined in (used to verify region attribution)
        self.region_of: Dict[str, str] = {
            t["id"]: region
            for region, rd in self.data["regions"].items()
            for t in rd.get("trackers", [])
        }

    @property
    def cts_calls(self) -> List[Dict[str, Any]]:
        return [c for client in self.cts_clients.values() for c in client.calls]


# --------------------------------------------------------------------------- #
# Running checks
# --------------------------------------------------------------------------- #
def discover_cts_check_ids() -> List[str]:
    """Every folder in services/cts that has a <name>.metadata.json is a check."""
    return sorted(
        d.name for d in CTS_DIR.iterdir()
        if d.is_dir() and (d / f"{d.name}.metadata.json").is_file()
    )


def run_check(check_id: str, cloud: LocalCloud):
    """Run an unchanged check class against the given (local-data) CTS and OBS services."""
    with mock.patch(GET_PROVIDER, return_value=build_provider({})):
        module = importlib.import_module(f"{CTS_PACKAGE}.{check_id}.{check_id}")
        with mock.patch.object(module, "cts_client", cloud.cts), freeze_time(LOCAL_NOW):
            if hasattr(module, "obs_client"):
                with mock.patch.object(module, "obs_client", cloud.obs):
                    return getattr(module, check_id)().execute()
            return getattr(module, check_id)().execute()
