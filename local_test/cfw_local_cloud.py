"""
Local, offline stand-in for Huawei Cloud CFW (Cloud Firewall).

The local data file holds what the CFW API returns. It is turned into real huaweicloudsdkcfw
model objects (a field the SDK does not have is rejected) and served by LocalCFWClient, which
plugs into the unchanged CFW service and checks.

    JSON file -> SDK model objects -> LocalCFWClient -> CFW service -> check

The local API enforces rules the real API has: ListFirewallDetail and ListAclRules page with
limit and offset, every per-firewall call needs a firewall that exists in the region, and any
dataset of a firewall can be denied.
"""
from __future__ import annotations

import copy
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import huaweicloudsdkcfw.v1.model as cfw_sdk

from huaweicloud_compliance.providers.huaweicloud.services.cfw.cfw_service import CFW
from local_test.regional_local_cloud import (
    ACCOUNT_ID,
    HERE,
    build_provider,
    discover_check_ids,
    run_service_check,
)
from local_test.shared_local_helpers import (
    LocalApiError,
    _Injection,
    build_items,
    build_model,
    load_local_data,
)

DEFAULT_DATA_FILE = HERE / "local_data" / "cfw_local_data.json"
REGION_KEYS = {
    "firewalls", "log_configs", "alarm_configs", "tags", "eip_counts", "vpcs", "acl_rules", "denied", "firewalls_denied",
}

__all__ = ["ACCOUNT_ID", "LocalApiError", "LocalCloud", "discover_cfw_check_ids", "run_check"]


class LocalCFWClient:
    """Serves SDK response objects like the CFW v1 API of one region."""

    def __init__(self, region, region_data, fail=None, throttle_once=None, page_cap=None):
        self.region = region
        self.page_cap = page_cap
        self._data = region_data
        self._inject = _Injection(fail, throttle_once)
        self._firewalls = build_items(cfw_sdk.GetFirewallInstanceData, "records", region_data.get("firewalls", []))
        self._ids = {f.fw_instance_id for f in self._firewalls}

    @property
    def calls(self) -> List[Dict[str, Any]]:
        return self._inject.calls

    def list_firewall_detail(self, request):
        limit, offset = request.limit, request.offset
        self._inject.enter("list_firewall_detail", f"offset{offset}:{self.region}", self.region, region=self.region, offset=offset)
        if limit is None or offset is None:
            raise LocalApiError("offset and limit are required", 400, "CFW.00109001")
        if self._data.get("firewalls_denied"):
            raise LocalApiError("access denied", 403, "APIGW.0301")
        size = min(limit, self.page_cap or limit)
        data = cfw_sdk.GetFirewallInstanceData(
            limit=size, offset=offset, total=len(self._firewalls), records=self._firewalls[offset: offset + size]
        )
        return cfw_sdk.ListFirewallDetailResponse(data=data)

    def _firewall_call(self, method: str, request, dataset: str, scope: Optional[str] = None):
        fw_id = request.fw_instance_id
        self._inject.enter(method, str(scope or fw_id), str(fw_id), region=self.region, fw_instance_id=fw_id,
                           enterprise_project_id=getattr(request, "enterprise_project_id", None))
        if fw_id not in self._ids:
            raise LocalApiError(f"firewall {fw_id} does not exist", 404, "CFW.00109004")
        if dataset in self._data.get("denied", {}).get(fw_id, []):
            raise LocalApiError("access denied", 403, "APIGW.0301")
        return fw_id

    def list_log_config(self, request):
        fw_id = self._firewall_call("list_log_config", request, "logs")
        return cfw_sdk.ListLogConfigResponse(data=build_model(cfw_sdk.LogConfigDto, self._data["log_configs"][fw_id]))

    def show_alarm_config(self, request):
        fw_id = self._firewall_call("show_alarm_config", request, "alarms")
        configs = build_items(cfw_sdk.ShowAlarmConfigResponse, "alarm_configs", self._data["alarm_configs"][fw_id])
        return cfw_sdk.ShowAlarmConfigResponse(alarm_configs=configs)

    def list_resource_tags(self, request):
        fw_id = self._firewall_call("list_resource_tags", request, "tags")
        return cfw_sdk.ListResourceTagsResponse(tags=build_items(cfw_sdk.ListResourceTagsResponse, "tags", self._data["tags"][fw_id]))

    def list_eip_count(self, request):
        self._firewall_call("list_eip_count", request, "protection", request.object_id)
        counts = self._data.get("eip_counts", {})
        if request.object_id not in counts:
            raise LocalApiError(f"object {request.object_id} does not exist", 404, "CFW.00109004")
        return cfw_sdk.ListEipCountResponse(data=build_model(cfw_sdk.EipCountRespData, counts[request.object_id]))

    def list_protected_vpcs(self, request):
        self._firewall_call("list_protected_vpcs", request, "protection", request.object_id)
        vpcs = self._data.get("vpcs", {})
        if request.object_id not in vpcs:
            raise LocalApiError(f"object {request.object_id} does not exist", 404, "CFW.00109004")
        return cfw_sdk.ListProtectedVpcsResponse(data=build_model(cfw_sdk.VPCProtectsVo, vpcs[request.object_id]))

    def list_acl_rules(self, request):
        fw_id = self._firewall_call("list_acl_rules", request, "acl", request.object_id)
        limit, offset = request.limit, request.offset
        if limit is None or offset is None or not 1 <= limit <= 1024:
            raise LocalApiError("limit must be 1-1024 and offset is required", 400, "CFW.00109001")
        rules = self._data.get("acl_rules", {}).get(request.object_id)
        if rules is None:
            raise LocalApiError(f"object {request.object_id} does not exist", 404, "CFW.00109004")
        size = min(limit, self.page_cap or limit)
        records = build_items(cfw_sdk.RuleAclListResponseDTOData, "records", rules)
        data = cfw_sdk.RuleAclListResponseDTOData(
            offset=offset, limit=size, total=len(records), object_id=request.object_id, records=records[offset: offset + size]
        )
        return cfw_sdk.ListAclRulesResponse(data=data)


class LocalCloud:
    """The real CFW service object filled from the local data file."""

    def __init__(self, data_file: Optional[Path] = None, audit_config=None, mutate: Optional[Callable] = None,
                 fail=None, throttle_once=None, page_cap=None):
        self.data = copy.deepcopy(load_local_data(data_file or DEFAULT_DATA_FILE))
        if mutate:
            mutate(self.data)
        unknown = set(self.data) - {"_readme", "regions"}
        if unknown:
            raise ValueError(f"Unknown section(s) {sorted(unknown)} in the local data")
        for region, region_data in self.data["regions"].items():
            extra = set(region_data) - REGION_KEYS
            if extra:
                raise ValueError(f"Unknown section(s) {sorted(extra)} for region {region}")
        self.clients = {r: LocalCFWClient(r, d, fail, throttle_once, page_cap) for r, d in self.data["regions"].items()}
        self.cfw = CFW(build_provider({"cfw": self.clients}, audit_config))
        self.region_of = {
            f["fw_instance_id"]: region for region, rd in self.data["regions"].items() for f in rd.get("firewalls", [])
        }

    @property
    def calls(self) -> List[Dict[str, Any]]:
        return [c for client in self.clients.values() for c in client.calls]


def discover_cfw_check_ids() -> List[str]:
    return discover_check_ids("cfw")


def run_check(check_id: str, cloud: LocalCloud):
    return run_service_check("cfw", check_id, "cfw_client", cloud.cfw)
