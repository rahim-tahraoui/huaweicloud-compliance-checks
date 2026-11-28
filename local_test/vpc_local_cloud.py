"""
Local, offline stand-in for Huawei Cloud VPC (API v2).

Nothing here touches the network. The local data file holds what the VPC API
returns for each region. It is turned into real huaweicloudsdkvpc model objects
and served by LocalVPCClient, which plugs into the unchanged VPC service
(vpc_service.py) and the unchanged check classes.

    JSON file -> SDK model objects -> LocalVPCClient (one per region)
              -> VPC service -> check classes -> findings

Behaviours of the real API that are reproduced, so mistakes cannot hide:
  * list calls page with limit + marker (the marker is the id of the last item);
    an unknown marker is an error;
  * ListRouteTables does NOT return routes (they come from ShowRouteTable);
  * security groups by tags page with limit (1-1000) + offset and report total_count;
  * the flow log limit is a string, like in the SDK.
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

import huaweicloudsdkvpc.v2.model as sdk
import yaml
from freezegun import freeze_time

from huaweicloud_compliance.providers.huaweicloud.services.vpc.vpc_service import VPC

HERE = Path(__file__).resolve().parent
DEFAULT_DATA_FILE = HERE / "local_data" / "vpc_local_data.json"
DEFAULT_AUDIT_CONFIG_FILE = HERE / "local_data" / "vpc_local_audit_config.yaml"
VPC_PACKAGE = "huaweicloud_compliance.providers.huaweicloud.services.vpc"
VPC_DIR = HERE.parent / "huaweicloud_compliance" / "providers" / "huaweicloud" / "services" / "vpc"
GET_PROVIDER = "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider"
ACCOUNT_ID = "123456789012"
LOCAL_NOW = "2026-11-08 00:00:00"

# The checks added for the Huawei baseline rules that had no existing check.
NEW_CHECK_IDS = [
    "vpc_flow_log_enabled",
    "vpc_network_acl_restricts_risky_ports",
    "vpc_peering_least_privilege",
    "vpc_security_group_required_tags",
]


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
    def __init__(self, message: str, status_code: int = 400, error_code: str = "VPC.0001"):
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code


# section in the local data -> (SDK model, client method, response class, response attribute)
MARKER_LISTS = {
    "subnets": ("Subnet", "list_subnets", "ListSubnetsResponse", "subnets"),
    "flow_logs": ("FlowLogResp", "list_flow_logs", "ListFlowLogsResponse", "flow_logs"),
    "firewall_groups": ("NeutronFirewallGroup", "neutron_list_firewall_groups", "NeutronListFirewallGroupsResponse", "firewall_groups"),
    "firewall_policies": ("NeutronFirewallPolicy", "neutron_list_firewall_policies", "NeutronListFirewallPoliciesResponse", "firewall_policies"),
    "firewall_rules": ("NeutronFirewallRule", "neutron_list_firewall_rules", "NeutronListFirewallRulesResponse", "firewall_rules"),
    "peerings": ("VpcPeering", "list_vpc_peerings", "ListVpcPeeringsResponse", "peerings"),
}
REGION_KEYS = set(MARKER_LISTS) | {
    "vpcs", "security_groups", "route_tables", "vpc_routes", "security_group_tags",
}


class LocalVPCClient:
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
        self._lock = threading.Lock()

    def _enter(self, method: str) -> None:
        with self._lock:
            self.calls.append(method)
        for key in (f"{self.region}:{method}", method):
            if key in self.fail:
                raise self.fail[key]

    def _marker_page(self, method: str, items: List[Any], request) -> List[Any]:
        limit = int(request.limit) if request.limit is not None else 2000
        if not 1 <= limit <= 2000:
            raise LocalApiError(f"{method}: limit must be between 1 and 2000")
        if self.page_cap:
            limit = min(limit, self.page_cap)
        start = 0
        if request.marker:
            ids = [i["id"] for i in items]
            if request.marker not in ids:
                raise LocalApiError(f"{method}: unknown marker {request.marker}")
            start = ids.index(request.marker) + 1
        return items[start:start + limit]

    def _paged(self, key: str, request):
        model, method, response_cls, attr = MARKER_LISTS[key]
        self._enter(method)
        page = self._marker_page(method, self.data.get(key, []), request)
        return getattr(sdk, response_cls)(**{attr: [build_model(getattr(sdk, model), i) for i in page]})

    # unpaged lists (the existing service does not page these)
    def list_vpcs(self, request):
        self._enter("list_vpcs")
        return sdk.ListVpcsResponse(vpcs=[build_model(sdk.Vpc, v) for v in self.data.get("vpcs", [])])

    def list_security_groups(self, request):
        self._enter("list_security_groups")
        return sdk.ListSecurityGroupsResponse(
            security_groups=[build_model(sdk.SecurityGroup, g) for g in self.data.get("security_groups", [])])

    # routes
    def list_route_tables(self, request):
        self._enter("list_route_tables")
        tables = self.data.get("route_tables", [])
        page = self._marker_page("list_route_tables", tables, request)
        # like the real API, the list does not contain the routes
        return sdk.ListRouteTablesResponse(routetables=[
            build_model(sdk.RouteTableListResp, {k: v for k, v in t.items() if k != "routes"}) for t in page])

    def show_route_table(self, request):
        self._enter("show_route_table")
        for table in self.data.get("route_tables", []):
            if table["id"] == request.routetable_id:
                return sdk.ShowRouteTableResponse(routetable=build_model(sdk.RouteTableResp, table))
        raise LocalApiError(f"route table {request.routetable_id} not found", 404)

    def list_vpc_routes(self, request):
        self._enter("list_vpc_routes")
        routes = [r for r in self.data.get("vpc_routes", []) if not request.type or r.get("type") == request.type]
        page = self._marker_page("list_vpc_routes", routes, request)
        return sdk.ListVpcRoutesResponse(routes=[build_model(sdk.VpcRoute, r) for r in page])

    # tags
    def list_security_groups_by_tags(self, request):
        self._enter("list_security_groups_by_tags")
        body = request.body
        if body is None or body.action != "filter":
            raise LocalApiError("action must be filter")
        limit = body.limit if body.limit is not None else 1000
        if not 1 <= limit <= 1000:
            raise LocalApiError("limit must be between 1 and 1000")
        if self.page_cap:
            limit = min(limit, self.page_cap)
        offset = body.offset or 0
        items = self.data.get("security_group_tags", [])
        return sdk.ListSecurityGroupsByTagsResponse(
            total_count=len(items),
            resources=[build_model(sdk.ListResourceResp, i) for i in items[offset:offset + limit]])


for _key in MARKER_LISTS:
    def _make(key):
        def call(self, request):
            return self._paged(key, request)
        call.__name__ = MARKER_LISTS[key][1]
        return call
    setattr(LocalVPCClient, MARKER_LISTS[_key][1], _make(_key))


# --------------------------------------------------------------------------- #
# Provider stand-in and service builder
# --------------------------------------------------------------------------- #
def build_provider(clients: Dict[str, LocalVPCClient], audit_config: Optional[Dict[str, Any]] = None):
    provider = mock.MagicMock()
    provider.identity = SimpleNamespace(account_id=ACCOUNT_ID, account_name="local-account")
    provider.audit_resources = []
    provider.audit_metadata = SimpleNamespace(expected_checks=[])
    provider.audit_config = dict(audit_config or {})
    default_region = next(iter(clients), "ap-southeast-1")
    provider.get_default_region = mock.MagicMock(return_value=default_region)
    provider.session = mock.MagicMock()
    provider.session.client = mock.MagicMock(
        return_value=clients.get(default_region, mock.MagicMock(region=default_region)))
    provider.generate_regional_clients = mock.MagicMock(return_value=dict(clients))
    return provider


class LocalCloud:
    """The real VPC service object filled from the local data file."""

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
            region: LocalVPCClient(region, region_data, page_cap, fail)
            for region, region_data in self.data["regions"].items()
        }
        self.vpc = VPC(build_provider(self.clients, config))


def discover_vpc_check_ids(only_new: bool = True) -> List[str]:
    """The new checks (default) or every folder in services/vpc that has a metadata file."""
    if only_new:
        return list(NEW_CHECK_IDS)
    return sorted(d.name for d in VPC_DIR.iterdir() if d.is_dir() and (d / f"{d.name}.metadata.json").is_file())


def run_check(check_id: str, vpc: VPC):
    """Run an unchanged check class against the given (local-data) VPC service."""
    with mock.patch(GET_PROVIDER, return_value=build_provider({})):
        module = importlib.import_module(f"{VPC_PACKAGE}.{check_id}.{check_id}")
        with mock.patch.object(module, "vpc_client", vpc), freeze_time(LOCAL_NOW):
            return getattr(module, check_id)().execute()
