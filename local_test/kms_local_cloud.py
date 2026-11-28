"""
Local, offline stand-in for Huawei Cloud KMS (API v2).

Nothing here touches the network. The local data file holds what the KMS API
returns for each region. It is turned into real huaweicloudsdkkms model objects
and served by LocalKMSClient, which plugs into the unchanged KMS service
(kms_service.py) and the unchanged check classes.

    JSON file -> SDK model objects -> LocalKMSClient (one per region)
              -> KMS service -> check classes -> findings

Behaviours of the real API that are reproduced, so mistakes cannot hide:
  * ListKeys returns only AES_256 keys unless key_spec is ALL (asymmetric and SM4 keys
    are not returned otherwise);
  * ListKeys and ListGrants page with a string limit, a marker, and truncated/next_marker;
  * the rotation status can only be read for symmetric keys that KMS created, so the call
    fails for asymmetric, imported, default and pending keys;
  * grants cannot be listed for default master keys or keys waiting for deletion.
"""
from __future__ import annotations

import copy
import importlib
import json
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional
from unittest import mock

import huaweicloudsdkkms.v2.model as sdk
import yaml
from freezegun import freeze_time

from huaweicloud_compliance.providers.huaweicloud.services.kms.kms_service import KMS

HERE = Path(__file__).resolve().parent
DEFAULT_DATA_FILE = HERE / "local_data" / "kms_local_data.json"
DEFAULT_AUDIT_CONFIG_FILE = HERE / "local_data" / "kms_local_audit_config.yaml"
KMS_PACKAGE = "huaweicloud_compliance.providers.huaweicloud.services.kms"
KMS_DIR = HERE.parent / "huaweicloud_compliance" / "providers" / "huaweicloud" / "services" / "kms"
GET_PROVIDER = "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider"
ACCOUNT_ID = "123456789012"
LOCAL_NOW = "2026-11-08 00:00:00"

# All four KMS checks: the two new ones and the two that existed (HC.DEW.002 and 008).
CHECK_IDS = [
    "kms_key_algorithm_secure",
    "kms_key_not_shared_with_other_accounts",
    "kms_key_rotation_enabled",
    "kms_key_not_pending_deletion",
]
NEW_CHECK_IDS = CHECK_IDS[:2]


def _convert(value: Any, type_str: str) -> Any:
    if value is None:
        return None
    if type_str.startswith("list["):
        return [_convert(v, type_str[5:-1]) for v in value]
    cls = getattr(sdk, type_str, None)
    if cls is not None and hasattr(cls, "openapi_types"):
        return build_model(cls, value)
    return value


def build_model(cls, data: Dict[str, Any]):
    """Build an SDK model from a dict and fail on any field the SDK does not have."""
    unknown = set(data) - set(cls.openapi_types)
    if unknown:
        raise ValueError(
            f"Field(s) {sorted(unknown)} do not exist on SDK model {cls.__name__}. "
            "The local data must use the same field names as the Huawei Cloud API."
        )
    return cls(**{k: _convert(v, cls.openapi_types[k]) for k, v in data.items()})


def load_local_data(path: Optional[Path] = None) -> Dict[str, Any]:
    return json.loads(Path(path or DEFAULT_DATA_FILE).read_text(encoding="utf-8"))


def load_local_audit_config(path: Optional[Path] = None) -> Dict[str, Any]:
    text = Path(path or DEFAULT_AUDIT_CONFIG_FILE).read_text(encoding="utf-8")
    return (yaml.safe_load(text) or {}).get("huaweicloud", {})


class LocalApiError(Exception):
    def __init__(self, message: str, status_code: int = 400, error_code: str = "KMS.0001"):
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code


REGION_KEYS = {"keys", "rotation", "rotation_errors", "grants", "grant_errors"}


class LocalKMSClient:
    """Serves SDK response objects of one region."""

    def __init__(
        self, region: str, data: Dict[str, Any], page_cap: Optional[int] = None,
        fail: Optional[Dict[str, Exception]] = None,
    ):
        unknown = set(data) - REGION_KEYS
        if unknown:
            raise ValueError(f"Unknown section(s) {sorted(unknown)} for region {region}")
        self.region = region
        self.data = data
        self.page_cap = page_cap
        self.fail = dict(fail or {})
        self.calls: List[str] = []
        self.rotation_calls: List[str] = []
        self.grant_calls: List[str] = []
        self.key_specs_requested: List[Optional[str]] = []
        self._lock = threading.Lock()

    def _enter(self, method: str) -> None:
        with self._lock:
            self.calls.append(method)
        for name in (f"{self.region}:{method}", method):
            if name in self.fail:
                raise self.fail[name]

    def _key(self, key_id: str) -> Dict[str, Any]:
        for key in self.data.get("keys", []):
            if key["key_id"] == key_id:
                return key
        raise LocalApiError(f"key {key_id} not found", 404, "KMS.0403")

    @staticmethod
    def _page(items: List[Any], limit: str, marker: Optional[str], id_of: Callable[[Any], str],
              maximum: int, cap: Optional[int]) -> tuple:
        size = int(limit) if limit is not None else 50
        if not 1 <= size <= maximum:
            raise LocalApiError(f"limit must be between 1 and {maximum}")
        if cap:
            size = min(size, cap)
        start = 0
        if marker:
            ids = [id_of(i) for i in items]
            if marker not in ids:
                raise LocalApiError(f"unknown marker {marker}")
            start = ids.index(marker) + 1
        page = items[start:start + size]
        truncated = start + size < len(items)
        return page, truncated, (id_of(page[-1]) if truncated and page else None)

    def list_keys(self, request):
        self._enter("list_keys")
        body = request.body
        spec = body.key_spec
        with self._lock:
            self.key_specs_requested.append(spec)
        wanted = spec or "AES_256"  # the real default: asymmetric and SM4 keys are not returned
        keys = [k for k in self.data.get("keys", []) if wanted == "ALL" or k.get("key_spec") == wanted]
        page, truncated, next_marker = self._page(keys, body.limit, body.marker, lambda k: k["key_id"], 1000, self.page_cap)
        return sdk.ListKeysResponse(
            key_details=[build_model(sdk.KeyDetails, k) for k in page], truncated="true" if truncated else "false",
            next_marker=next_marker, total=len(keys))

    def show_key_rotation_status(self, request):
        self._enter("show_key_rotation_status")
        key_id = request.body.key_id
        with self._lock:
            self.rotation_calls.append(key_id)
        key = self._key(key_id)
        symmetric = key.get("key_spec") in ("AES_256", "SM4")
        if (not symmetric or key.get("origin") == "external" or key.get("default_key_flag") == "1"
                or key.get("key_state") in ("1", "4", "5") or key.get("key_usage") != "ENCRYPT_DECRYPT"):
            raise LocalApiError("rotation is not supported for this key", 400, "KMS.0215")
        if key_id in self.data.get("rotation_errors", []):
            raise LocalApiError("access denied", 403, "KMS.0003")
        return build_model(sdk.ShowKeyRotationStatusResponse, self.data.get("rotation", {}).get(key_id, {"key_rotation_enabled": False}))

    def list_grants(self, request):
        self._enter("list_grants")
        body = request.body
        with self._lock:
            self.grant_calls.append(body.key_id)
        key = self._key(body.key_id)
        if key.get("default_key_flag") == "1" or key.get("key_state") == "4":
            raise LocalApiError("grants are not available for this key", 400, "KMS.0214")
        if body.key_id in self.data.get("grant_errors", []):
            raise LocalApiError("access denied", 403, "KMS.0003")
        grants = self.data.get("grants", {}).get(body.key_id, [])
        page, truncated, next_marker = self._page(grants, body.limit, body.marker, lambda g: g["grant_id"], 100, self.page_cap)
        return sdk.ListGrantsResponse(
            grants=[build_model(sdk.Grants, g) for g in page], truncated="true" if truncated else "false",
            next_marker=next_marker, total=len(grants))


def build_provider(clients: Dict[str, LocalKMSClient], audit_config: Optional[Dict[str, Any]] = None):
    provider = mock.MagicMock()
    provider.identity = SimpleNamespace(account_id=ACCOUNT_ID, account_name="local-account")
    provider.audit_resources = []
    provider.audit_metadata = SimpleNamespace(expected_checks=[])
    provider.audit_config = dict(audit_config or {})
    default_region = next(iter(clients), "ap-southeast-1")
    provider.get_default_region = mock.MagicMock(return_value=default_region)
    provider.session = mock.MagicMock()
    provider.session.client = mock.MagicMock(return_value=clients.get(default_region, mock.MagicMock(region=default_region)))
    provider.generate_regional_clients = mock.MagicMock(return_value=dict(clients))
    return provider


class LocalCloud:
    """The real KMS service object filled from the local data file."""

    def __init__(
        self,
        data_file: Optional[Path] = None,
        page_cap: Optional[int] = None,
        audit_config: Optional[Dict[str, Any]] = None,
        mutate: Optional[Callable[[Dict[str, Any]], None]] = None,
        fail: Optional[Dict[str, Exception]] = None,
        use_local_audit_config: bool = True,
    ):
        self.data = copy.deepcopy(load_local_data(data_file))
        if mutate:
            mutate(self.data)
        config = load_local_audit_config() if use_local_audit_config else {}
        config.update(audit_config or {})
        self.clients = {
            region: LocalKMSClient(region, region_data, page_cap, fail)
            for region, region_data in self.data["regions"].items()
        }
        self.kms = KMS(build_provider(self.clients, config))


def discover_kms_check_ids(only_new: bool = False) -> List[str]:
    return list(NEW_CHECK_IDS if only_new else CHECK_IDS)


def run_check(check_id: str, kms: KMS):
    """Run an unchanged check class against the local-data KMS service."""
    with mock.patch(GET_PROVIDER, return_value=build_provider({})):
        module = importlib.import_module(f"{KMS_PACKAGE}.{check_id}.{check_id}")
        with mock.patch.object(module, "kms_client", kms), freeze_time(LOCAL_NOW):
            return getattr(module, check_id)().execute()
