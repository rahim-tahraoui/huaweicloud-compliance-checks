"""
Local, offline stand-in for Huawei Cloud RDS.

Nothing here touches the network. The local data file holds what the RDS API returns. It is
turned into real huaweicloudsdkrds model objects and served by LocalRDSClient, which plugs
into the unchanged RDS service (rds_service.py) and the unchanged check classes.

Flow used by the tests:
    JSON file -> SDK model objects -> LocalRDSClient -> RDS service -> check

LocalRDSClient also enforces rules the real API has: ListInstances pages with limit (1-100)
and offset, the audit log policy exists for MySQL only, parameters are read per instance, and
RDS is regional (every region has its own instances).

The SSL switch of an instance is written as ``ssl_enabled`` in the data file and stored in
whichever SDK field the installed SDK has for it (see SSL_FIELDS in rds_service.py).
"""
from __future__ import annotations

import copy
import importlib
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional
from unittest import mock

import huaweicloudsdkrds.v3.model as rds_sdk
from freezegun import freeze_time

from huaweicloud_compliance.providers.huaweicloud.services.rds.rds_service import (
    RDS,
    SSL_FIELDS,
)
from local_test.shared_local_helpers import (  # shared strict loader and failure injection
    LocalApiError,
    _Injection,
    _module_of,
    build_items,
    build_model,
    load_local_data,
)

HERE = Path(__file__).resolve().parent
DEFAULT_DATA_FILE = HERE / "local_data" / "rds_local_data.json"
RDS_PACKAGE = "huaweicloud_compliance.providers.huaweicloud.services.rds"
RDS_DIR = (
    HERE.parent / "huaweicloud_compliance" / "providers" / "huaweicloud" / "services" / "rds"
)
GET_PROVIDER = "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider"
ACCOUNT_ID = "123456789012"
LOCAL_NOW = "2026-11-08 00:00:00"
REGION_KEYS = {"instances", "auditlog_policies", "configurations", "auditlog_denied", "configuration_denied"}

__all__ = ["LocalApiError", "LocalCloud", "build_items", "build_model", "discover_rds_check_ids", "run_check"]


def ssl_field() -> Optional[str]:
    """The field of the SDK instance model that holds the SSL switch (None: the SDK has none)."""
    item = rds_sdk.ListInstancesResponse.openapi_types["instances"]  # list[<instance model>]
    model = getattr(_module_of(rds_sdk.ListInstancesResponse), item[5:-1])
    return next((f for f in SSL_FIELDS if f in model.openapi_types), None)


def build_instance(data: Dict[str, Any]):
    data = dict(data)
    ssl = data.pop("ssl_enabled", None)
    field = ssl_field()
    if ssl is not None and field:
        data[field] = ssl
    return build_items(rds_sdk.ListInstancesResponse, "instances", [data])[0]


class LocalRDSClient:
    """Serves SDK response objects like the RDS v3 API of one region."""

    def __init__(
        self,
        region: str,
        region_data: Dict[str, Any],
        fail: Optional[Dict[str, Exception]] = None,
        throttle_once: Optional[set] = None,
        page_cap: Optional[int] = None,
    ):
        unknown = set(region_data) - REGION_KEYS
        if unknown:
            raise ValueError(f"Unknown section(s) {sorted(unknown)} for region {region}")
        self.region = region
        self.page_cap = page_cap
        self._data = region_data
        self._inject = _Injection(fail, throttle_once)
        self._instances = [build_instance(d) for d in region_data.get("instances", [])]
        self._engine = {i.id: (i.datastore.type or "").lower() for i in self._instances}

    @property
    def calls(self) -> List[Dict[str, Any]]:
        return self._inject.calls

    def list_instances(self, request):
        limit = getattr(request, "limit", None) or 100
        offset = getattr(request, "offset", None) or 0
        self._inject.enter(
            "list_instances", f"offset{offset}:{self.region}", self.region,
            region=self.region, offset=offset, limit=limit,
        )
        if not 1 <= limit <= 100:
            raise LocalApiError("limit must be between 1 and 100", 400, "DBS.200001")
        if offset < 0:
            raise LocalApiError("offset must not be negative", 400, "DBS.200001")
        if self.page_cap:
            limit = min(limit, self.page_cap)
        page = self._instances[offset:offset + limit]
        return rds_sdk.ListInstancesResponse(instances=page, total_count=len(self._instances))

    def _instance_call(self, method: str, request, engine: str):
        instance_id = getattr(request, "instance_id", None)
        self._inject.enter(method, str(instance_id), region=self.region, instance_id=instance_id)
        if instance_id not in self._engine:
            raise LocalApiError(f"instance {instance_id} does not exist", 404, "DBS.200412")
        if self._engine[instance_id] != engine:
            raise LocalApiError(f"{method} is not supported for {self._engine[instance_id]}", 400, "DBS.280238")
        return instance_id

    def show_auditlog_policy(self, request):
        instance_id = self._instance_call("show_auditlog_policy", request, "mysql")
        if instance_id in self._data.get("auditlog_denied", []):
            raise LocalApiError("access denied", 403, "APIGW.0301")
        return build_model(rds_sdk.ShowAuditlogPolicyResponse, self._data["auditlog_policies"][instance_id])

    def show_instance_configuration(self, request):
        instance_id = self._instance_call("show_instance_configuration", request, "postgresql")
        if instance_id in self._data.get("configuration_denied", []):
            raise LocalApiError("access denied", 403, "APIGW.0301")
        params = build_items(
            rds_sdk.ShowInstanceConfigurationResponse, "configuration_parameters",
            self._data["configurations"][instance_id],
        )
        return rds_sdk.ShowInstanceConfigurationResponse(configuration_parameters=params)


def build_provider(clients: Dict[str, LocalRDSClient], audit_config: Optional[Dict[str, Any]] = None):
    provider = mock.MagicMock()
    provider.identity = SimpleNamespace(
        account_id=ACCOUNT_ID, account_name="local-account", domain_id=ACCOUNT_ID, user_id=""
    )
    provider.audit_resources = []
    provider.audit_metadata = SimpleNamespace(expected_checks=[])
    provider.audit_config = dict(audit_config or {})
    default_region = next(iter(clients), "ap-southeast-1")
    provider.get_default_region = mock.MagicMock(return_value=default_region)
    provider.session = mock.MagicMock()
    provider.session.client = mock.MagicMock(
        side_effect=lambda service, region=None: clients.get(region) or mock.MagicMock(region=region or default_region)
    )
    provider.generate_regional_clients = mock.MagicMock(return_value=dict(clients))
    return provider


class LocalCloud:
    """The real RDS service object filled from the local data file."""

    def __init__(
        self,
        data_file: Optional[Path] = None,
        audit_config: Optional[Dict[str, Any]] = None,
        mutate: Optional[Callable[[Dict[str, Any]], None]] = None,
        fail: Optional[Dict[str, Exception]] = None,
        throttle_once: Optional[set] = None,
        page_cap: Optional[int] = None,
    ):
        self.data = copy.deepcopy(load_local_data(data_file or DEFAULT_DATA_FILE))
        if mutate:
            mutate(self.data)
        unknown = set(self.data) - {"_readme", "regions"}
        if unknown:
            raise ValueError(f"Unknown section(s) {sorted(unknown)} in the local data")
        self.clients = {
            region: LocalRDSClient(region, region_data, fail, throttle_once, page_cap)
            for region, region_data in self.data["regions"].items()
        }
        self.rds = RDS(build_provider(self.clients, audit_config))
        # resource id -> region it was defined in (used to verify region attribution)
        self.region_of = {
            i["id"]: region for region, rd in self.data["regions"].items() for i in rd.get("instances", [])
        }

    @property
    def calls(self) -> List[Dict[str, Any]]:
        return [c for client in self.clients.values() for c in client.calls]


def discover_rds_check_ids() -> List[str]:
    """Every folder in services/rds that has a <name>.metadata.json is a check."""
    return sorted(
        d.name for d in RDS_DIR.iterdir()
        if d.is_dir() and (d / f"{d.name}.metadata.json").is_file()
    )


def run_check(check_id: str, cloud: LocalCloud):
    """Run an unchanged check class against the given (local-data) RDS service."""
    with mock.patch(GET_PROVIDER, return_value=build_provider({})):
        module = importlib.import_module(f"{RDS_PACKAGE}.{check_id}.{check_id}")
        with mock.patch.object(module, "rds_client", cloud.rds), freeze_time(LOCAL_NOW):
            return getattr(module, check_id)().execute()
