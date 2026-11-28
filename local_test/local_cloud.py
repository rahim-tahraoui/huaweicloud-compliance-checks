"""
Local, offline stand-in for Huawei Cloud ELB.

Nothing here touches the network. The local data file holds the same lists the
ELB v3 API returns. They are turned into real huaweicloudsdkelb model objects
and served by LocalELBClient, which then plugs into the unchanged ELB service
class (elb_service.py) and the unchanged check classes.

Flow used by the tests:
    JSON file -> SDK model objects -> LocalELBClient -> ELB service -> check
"""
from __future__ import annotations

import importlib
import json
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional
from unittest import mock

import huaweicloudsdkelb.v3.model as sdk
from freezegun import freeze_time

from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_service import ELB

HERE = Path(__file__).resolve().parent
DEFAULT_DATA_FILE = HERE / "local_data" / "elb_local_data.json"
ELB_PACKAGE = "huaweicloud_compliance.providers.huaweicloud.services.elb"
ELB_DIR = (
    HERE.parent / "huaweicloud_compliance" / "providers" / "huaweicloud" / "services" / "elb"
)
GET_PROVIDER = "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider"
ACCOUNT_ID = "123456789012"
# Checks run with this clock so certificate expiry results never change over time.
LOCAL_NOW = "2026-11-08 00:00:00"

# key in the data file -> (SDK model, request method, response class)
RESOURCES = {
    "loadbalancers": ("LoadBalancer", "list_load_balancers", "ListLoadBalancersResponse"),
    "listeners": ("Listener", "list_listeners", "ListListenersResponse"),
    "l7policies": ("L7Policy", "list_l7_policies", "ListL7PoliciesResponse"),
    "security_policies": ("SecurityPolicy", "list_security_policies", "ListSecurityPoliciesResponse"),
    "certificates": ("CertificateInfo", "list_certificates", "ListCertificatesResponse"),
    "healthmonitors": ("HealthMonitor", "list_health_monitors", "ListHealthMonitorsResponse"),
    "pools": ("Pool", "list_pools", "ListPoolsResponse"),
}
REGION_KEYS = set(RESOURCES) | {"members_by_pool"}


# --------------------------------------------------------------------------- #
# JSON -> SDK models (strict: unknown fields are rejected)
# --------------------------------------------------------------------------- #
def _convert(value: Any, type_str: str) -> Any:
    if value is None:
        return None
    if type_str.startswith("list["):
        inner = type_str[5:-1]
        return [_convert(v, inner) for v in value]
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


# --------------------------------------------------------------------------- #
# Local regional client
# --------------------------------------------------------------------------- #
class LocalELBClient:
    """Serves SDK response objects with marker/limit pagination, like the real API."""

    def __init__(self, region: str, region_data: Dict[str, Any], page_cap: Optional[int] = None):
        unknown = set(region_data) - REGION_KEYS
        if unknown:
            raise ValueError(f"Unknown section(s) {sorted(unknown)} for region {region}")
        self.region = region
        self.page_cap = page_cap
        self.calls: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        self._items = {
            key: [build_model(getattr(sdk, model), d) for d in region_data.get(key, [])]
            for key, (model, _, _) in RESOURCES.items()
        }
        self._members = {
            pool_id: [build_model(sdk.Member, d) for d in members]
            for pool_id, members in region_data.get("members_by_pool", {}).items()
        }

    def _page(self, method: str, items: list, request, key: str, response_cls: str):
        with self._lock:
            self.calls.append(
                {"method": method, "marker": getattr(request, "marker", None),
                 "pool_id": getattr(request, "pool_id", None)}
            )
        limit = getattr(request, "limit", None) or 2000
        if self.page_cap:
            limit = min(limit, self.page_cap)
        start = 0
        marker = getattr(request, "marker", None)
        if marker:
            ids = [i.id for i in items]
            if marker not in ids:
                raise ValueError(f"Invalid marker {marker!r}")
            start = ids.index(marker) + 1
        page = items[start:start + limit]
        more = start + limit < len(items)
        page_info = sdk.PageInfo(
            current_count=len(page),
            next_marker=page[-1].id if (more and page) else None,
            previous_marker=items[start - 1].id if start else None,
        )
        return getattr(sdk, response_cls)(**{key: page}, page_info=page_info, request_id="local-request-id")

    def list_members(self, request):
        pool_id = getattr(request, "pool_id", None)
        if pool_id not in self._members:
            # Real API answers an unknown pool with an error; a known pool without members with an empty list.
            known = any(p.id == pool_id for p in self._items["pools"])
            if not known:
                raise ValueError(f"Pool {pool_id!r} not found in local data for {self.region}")
        return self._page("list_members", list(self._members.get(pool_id, [])), request, "members", "ListMembersResponse")


def _make_list_method(method: str, key: str, response_cls: str):
    def call(self, request):
        return self._page(method, self._items[key], request, key, response_cls)
    call.__name__ = method
    return call


for _key, (_model, _method, _resp) in RESOURCES.items():
    setattr(LocalELBClient, _method, _make_list_method(_method, _key, _resp))


# --------------------------------------------------------------------------- #
# Provider stand-in and service builder
# --------------------------------------------------------------------------- #
def build_provider(clients: Dict[str, LocalELBClient], audit_config: Optional[Dict[str, Any]] = None):
    provider = mock.MagicMock()
    provider.identity = SimpleNamespace(account_id=ACCOUNT_ID, account_name="local-account")
    provider.audit_resources = []
    provider.audit_metadata = SimpleNamespace(expected_checks=[])
    provider.audit_config = dict(audit_config or {})
    default_region = next(iter(clients), "ap-southeast-1")
    provider.get_default_region = mock.MagicMock(return_value=default_region)
    provider.session = mock.MagicMock()
    provider.session.client = mock.MagicMock(
        return_value=clients.get(default_region, mock.MagicMock(region=default_region))
    )
    provider.generate_regional_clients = mock.MagicMock(return_value=dict(clients))
    return provider


class LocalCloud:
    """The real ELB service object filled from the local data file."""

    def __init__(
        self,
        data_file: Optional[Path] = None,
        page_cap: Optional[int] = None,
        audit_config: Optional[Dict[str, Any]] = None,
    ):
        self.data = load_local_data(data_file)
        self.clients = {
            region: LocalELBClient(region, region_data, page_cap)
            for region, region_data in self.data["regions"].items()
        }
        self.elb = ELB(build_provider(self.clients, audit_config))
        # resource id -> region it was defined in (used to verify region attribution)
        self.region_of: Dict[str, str] = {}
        for region, rd in self.data["regions"].items():
            for key in RESOURCES:
                for item in rd.get(key, []):
                    self.region_of[item["id"]] = region
            for members in rd.get("members_by_pool", {}).values():
                for item in members:
                    self.region_of[item["id"]] = region


# --------------------------------------------------------------------------- #
# Running checks
# --------------------------------------------------------------------------- #
def discover_elb_check_ids() -> List[str]:
    """Every folder in services/elb that has a <name>.metadata.json is a check."""
    return sorted(
        d.name for d in ELB_DIR.iterdir()
        if d.is_dir() and (d / f"{d.name}.metadata.json").is_file()
    )


def run_check(check_id: str, elb: ELB):
    """Run an unchanged check class against the given (local-data) ELB service."""
    with mock.patch(GET_PROVIDER, return_value=build_provider({})):
        module = importlib.import_module(f"{ELB_PACKAGE}.{check_id}.{check_id}")
        with mock.patch.object(module, "elb_client", elb), freeze_time(LOCAL_NOW):
            return getattr(module, check_id)().execute()
