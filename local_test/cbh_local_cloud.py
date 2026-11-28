"""
Local, offline stand-in for Huawei Cloud CBH (bastion host) and the Cloud Eye alarm rules.

The local data file holds what the APIs return. It is turned into real huaweicloudsdkcbh /
huaweicloudsdkces model objects (a field the SDK does not have is rejected) and served by
LocalCBHClient / LocalCesClient, which plug into the unchanged CBH service and checks.

    JSON file -> SDK model objects -> local clients -> CBH service -> check

The local API enforces rules the real API has: ListInstances takes limit and offset as strings,
the alarm rules are listed per namespace, and every region has its own instances and rules.
"""
from __future__ import annotations

import copy
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import huaweicloudsdkcbh.v2.model as cbh_sdk
import huaweicloudsdkces.v2.model as ces_sdk

from huaweicloud_compliance.providers.huaweicloud.services.cbh.cbh_service import CBH, CES_NAMESPACE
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

DEFAULT_DATA_FILE = HERE / "local_data" / "cbh_local_data.json"
REGION_KEYS = {"instances", "alarms", "alarm_resources", "instances_denied", "alarms_denied"}

__all__ = ["ACCOUNT_ID", "LocalApiError", "LocalCloud", "discover_cbh_check_ids", "run_check"]


class LocalCBHClient:
    """Serves SDK response objects like the CBH v2 API of one region."""

    def __init__(self, region, region_data, fail=None, throttle_once=None, page_cap=None):
        self.region = region
        self.page_cap = page_cap
        self._data = region_data
        self._inject = _Injection(fail, throttle_once)
        self._instances = build_items(cbh_sdk.ListInstancesResponse, "instance", region_data.get("instances", []))

    @property
    def calls(self) -> List[Dict[str, Any]]:
        return self._inject.calls

    def list_instances(self, request):
        limit, offset = request.limit, request.offset
        self._inject.enter("list_instances", f"offset{offset}:{self.region}", self.region, region=self.region, offset=offset)
        if not isinstance(limit, str) or not isinstance(offset, str):
            raise LocalApiError("limit and offset are strings in this API", 400, "CBH.0001")
        if not 1 <= int(limit) <= 100 or int(offset) < 0:
            raise LocalApiError("limit must be 1-100 and offset >= 0", 400, "CBH.0001")
        if self._data.get("instances_denied"):
            raise LocalApiError("access denied", 403, "APIGW.0301")
        size = min(int(limit), self.page_cap or 100)
        page = self._instances[int(offset): int(offset) + size]
        return cbh_sdk.ListInstancesResponse(total=len(self._instances), instance=page)


class LocalCesClient:
    """Serves the Cloud Eye (CES v2) alarm rule calls of one region."""

    def __init__(self, region, region_data, fail=None, throttle_once=None):
        self.region = region
        self._data = region_data
        self._inject = _Injection(fail, throttle_once)
        self._alarms = build_items(ces_sdk.ListAlarmRulesResponse, "alarms", region_data.get("alarms", []))

    @property
    def calls(self) -> List[Dict[str, Any]]:
        return self._inject.calls

    def list_alarm_rules(self, request):
        self._inject.enter("list_alarm_rules", self.region, region=self.region, namespace=request.namespace)
        if self._data.get("alarms_denied"):
            raise LocalApiError("access denied", 403, "APIGW.0301")
        offset, limit = request.offset or 0, request.limit or 100
        matching = [a for a in self._alarms if a.namespace == request.namespace]
        return ces_sdk.ListAlarmRulesResponse(alarms=matching[offset: offset + limit], count=len(matching))

    def list_alarm_rule_resources(self, request):
        self._inject.enter("list_alarm_rule_resources", request.alarm_id, region=self.region)
        rows = self._data.get("alarm_resources", {}).get(request.alarm_id)
        if rows is None:
            raise LocalApiError(f"alarm rule {request.alarm_id} does not exist", 404, "CES.0016")
        resources = [build_items(ces_sdk.ListAlarmRuleResourcesResponse, "resources", [row])[0] for row in rows]
        offset, limit = request.offset or 0, request.limit or 100
        return ces_sdk.ListAlarmRuleResourcesResponse(resources=resources[offset: offset + limit], count=len(resources))


class LocalCloud:
    """The real CBH service object filled from the local data file."""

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
        self.clients = {r: LocalCBHClient(r, d, fail, throttle_once, page_cap) for r, d in self.data["regions"].items()}
        self.ces_clients = {r: LocalCesClient(r, d, fail, throttle_once) for r, d in self.data["regions"].items()}
        provider = build_provider({"cbh": self.clients, "ces": self.ces_clients}, audit_config)
        self.cbh = CBH(provider)
        self.region_of = {
            i["instance_id"]: region for region, rd in self.data["regions"].items() for i in rd.get("instances", [])
        }

    @property
    def calls(self) -> List[Dict[str, Any]]:
        return [c for client in (*self.clients.values(), *self.ces_clients.values()) for c in client.calls]


def discover_cbh_check_ids() -> List[str]:
    return discover_check_ids("cbh")


def run_check(check_id: str, cloud: LocalCloud):
    return run_service_check("cbh", check_id, "cbh_client", cloud.cbh)
