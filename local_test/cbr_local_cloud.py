"""
Local, offline stand-in for Huawei Cloud CBR (backup vaults and policies), with the EVS disk
lookup and the IAM critical operation protection that the CBR service also reads.

The local data file holds what the APIs return. It is turned into real huaweicloudsdkcbr /
huaweicloudsdkevs / huaweicloudsdkiam model objects (a field the SDK does not have is rejected)
and served by the local clients, which plug into the unchanged CBR service and checks.

    JSON file -> SDK model objects -> local clients -> CBR service -> check

The local API enforces rules the real API has: ListVault pages with limit and offset, vaults and
policies belong to a region, and every call can be denied.
"""
from __future__ import annotations

import copy
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import huaweicloudsdkcbr.v1.model as cbr_sdk
import huaweicloudsdkevs.v2.model as evs_sdk
import huaweicloudsdkiam.v3.model as iam_sdk

from huaweicloud_compliance.providers.huaweicloud.services.cbr.cbr_service import CBR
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

DEFAULT_DATA_FILE = HERE / "local_data" / "cbr_local_data.json"
REGION_KEYS = {"vaults", "policies", "volumes", "vaults_denied", "policies_denied", "volumes_denied"}

__all__ = ["ACCOUNT_ID", "LocalApiError", "LocalCloud", "discover_cbr_check_ids", "run_check"]


class LocalCBRClient:
    """Serves SDK response objects like the CBR v1 API of one region."""

    def __init__(self, region, region_data, fail=None, throttle_once=None, page_cap=None):
        self.region = region
        self.page_cap = page_cap
        self._data = region_data
        self._inject = _Injection(fail, throttle_once)
        self._vaults = build_items(cbr_sdk.ListVaultResponse, "vaults", region_data.get("vaults", []))
        self._policies = build_items(cbr_sdk.ListPoliciesResponse, "policies", region_data.get("policies", []))

    @property
    def calls(self) -> List[Dict[str, Any]]:
        return self._inject.calls

    def list_vault(self, request):
        limit, offset = request.limit or 100, request.offset or 0
        self._inject.enter("list_vault", f"offset{offset}:{self.region}", self.region, region=self.region, offset=offset)
        if not 1 <= limit <= 1000 or offset < 0:
            raise LocalApiError("limit must be 1-1000 and offset >= 0", 400, "BackupService.8001")
        if self._data.get("vaults_denied"):
            raise LocalApiError("access denied", 403, "APIGW.0301")
        size = min(limit, self.page_cap or 1000)
        return cbr_sdk.ListVaultResponse(vaults=self._vaults[offset: offset + size], count=len(self._vaults))

    def list_policies(self, request):
        self._inject.enter("list_policies", self.region, region=self.region)
        if self._data.get("policies_denied"):
            raise LocalApiError("access denied", 403, "APIGW.0301")
        return cbr_sdk.ListPoliciesResponse(policies=list(self._policies), count=len(self._policies))


class LocalEvsClient:
    """Serves ShowVolume of one region."""

    def __init__(self, region, region_data, fail=None, throttle_once=None):
        self.region = region
        self._data = region_data
        self._inject = _Injection(fail, throttle_once)

    @property
    def calls(self) -> List[Dict[str, Any]]:
        return self._inject.calls

    def show_volume(self, request):
        volume_id = request.volume_id
        self._inject.enter("show_volume", volume_id, region=self.region, volume_id=volume_id)
        if volume_id in self._data.get("volumes_denied", []):
            raise LocalApiError("access denied", 403, "APIGW.0301")
        volumes = self._data.get("volumes", {})
        if volume_id not in volumes:
            raise LocalApiError(f"volume {volume_id} does not exist", 404, "EVS.0404")
        return evs_sdk.ShowVolumeResponse(volume=build_model(evs_sdk.VolumeDetail, volumes[volume_id]))


class LocalIamClient:
    """Serves the IAM operation protection policy of the account."""

    def __init__(self, state, fail=None, throttle_once=None):
        self._state = state
        self._inject = _Injection(fail, throttle_once)

    @property
    def calls(self) -> List[Dict[str, Any]]:
        return self._inject.calls

    def show_domain_protect_policy(self, request):
        self._inject.enter("show_domain_protect_policy", request.domain_id, domain_id=request.domain_id)
        if request.domain_id != ACCOUNT_ID:
            raise LocalApiError("domain does not exist", 404, "IAM.0004")
        if self._state == "denied":
            raise LocalApiError("access denied", 403, "IAM.0003")
        policy = build_model(iam_sdk.ShowDomainProtectPolicyResponseBodyProtectPolicy, {"operation_protection": self._state})
        return iam_sdk.ShowDomainProtectPolicyResponse(protect_policy=policy)


class LocalCloud:
    """The real CBR service object filled from the local data file."""

    def __init__(self, data_file: Optional[Path] = None, audit_config=None, mutate: Optional[Callable] = None,
                 fail=None, throttle_once=None, page_cap=None):
        self.data = copy.deepcopy(load_local_data(data_file or DEFAULT_DATA_FILE))
        if mutate:
            mutate(self.data)
        unknown = set(self.data) - {"_readme", "regions", "operation_protection"}
        if unknown:
            raise ValueError(f"Unknown section(s) {sorted(unknown)} in the local data")
        for region, region_data in self.data["regions"].items():
            extra = set(region_data) - REGION_KEYS
            if extra:
                raise ValueError(f"Unknown section(s) {sorted(extra)} for region {region}")
        regions = self.data["regions"]
        self.clients = {r: LocalCBRClient(r, d, fail, throttle_once, page_cap) for r, d in regions.items()}
        self.evs_clients = {r: LocalEvsClient(r, d, fail, throttle_once) for r, d in regions.items()}
        self.iam_client = LocalIamClient(self.data.get("operation_protection", False), fail, throttle_once)
        provider = build_provider(
            {"cbr": self.clients, "evs": self.evs_clients, "iam": {"ap-southeast-1": self.iam_client}}, audit_config
        )
        self.cbr = CBR(provider)
        self.region_of = {
            item["id"]: region
            for region, rd in regions.items()
            for item in (*rd.get("vaults", []), *rd.get("policies", []))
        }

    @property
    def calls(self) -> List[Dict[str, Any]]:
        clients = (*self.clients.values(), *self.evs_clients.values(), self.iam_client)
        return [c for client in clients for c in client.calls]


def discover_cbr_check_ids() -> List[str]:
    return discover_check_ids("cbr")


def run_check(check_id: str, cloud: LocalCloud):
    return run_service_check("cbr", check_id, "cbr_client", cloud.cbr)
