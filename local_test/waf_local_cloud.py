"""
Local, offline stand-in for Huawei Cloud WAF (API v1).

Nothing here touches the network. The local data file holds what the WAF API
returns for each region. It is turned into real huaweicloudsdkwaf model objects
and served by LocalWAFClient, which plugs into the unchanged WAF service
(waf_service.py) and the unchanged check classes.

    JSON file -> SDK model objects -> LocalWAFClient (one per region)
              -> WAF service -> check classes -> findings

Behaviours of the real API that are reproduced, so mistakes cannot hide:
  * list calls take page + pagesize and pagesize must be 1-100;
  * the dedicated-mode domain list takes page and pagesize as strings (like the SDK);
  * the domain list does not return TLS, protocol or certificate (ShowHost does);
  * the certificate list returns CCM (SCM) certificates only when query_scm is true,
    and 'host' selects certificates by whether a domain uses them;
  * full logging (LTS) is looked up per enterprise project.

The check that also needs ECS and VPC (waf_origin_ecs_allows_only_waf_ips) gets
those from the 'ecs_instances' and 'security_groups' sections, written in the
shape of the repo's own service models.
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

import huaweicloudsdkwaf.v1.model as sdk
import yaml
from freezegun import freeze_time

from huaweicloud_compliance.providers.huaweicloud.services.ecs.ecs_service import Instance as EcsInstance
from huaweicloud_compliance.providers.huaweicloud.services.vpc.vpc_service import SecurityGroups
from huaweicloud_compliance.providers.huaweicloud.services.waf.waf_service import WAF

HERE = Path(__file__).resolve().parent
DEFAULT_DATA_FILE = HERE / "local_data" / "waf_local_data.json"
DEFAULT_AUDIT_CONFIG_FILE = HERE / "local_data" / "waf_local_audit_config.yaml"
WAF_PACKAGE = "huaweicloud_compliance.providers.huaweicloud.services.waf"
WAF_DIR = HERE.parent / "huaweicloud_compliance" / "providers" / "huaweicloud" / "services" / "waf"
GET_PROVIDER = "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider"
ACCOUNT_ID = "123456789012"
LOCAL_NOW = "2026-11-08 00:00:00"

# The checks added for the Huawei baseline rules that had no existing check.
NEW_CHECK_IDS = [
    "waf_lts_logging_enabled",
    "waf_domain_protection_enabled",
    "waf_geolocation_policy_configured",
    "waf_origin_ecs_allows_only_waf_ips",
    "waf_policy_block_mode_enabled",
    "waf_event_alarm_notification_enabled",
    "waf_domain_has_protection_policy",
    "waf_policy_protection_rules_configured",
    "waf_certificate_managed_in_ccm",
    "waf_domain_tls_version_secure",
    "waf_policy_cc_protection_enabled",
    "waf_policy_information_leakage_prevention_configured",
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
    def __init__(self, message: str, status_code: int = 400, error_code: str = "WAF.0001"):
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code


REGION_KEYS = {
    "instances", "hosts", "premium_hosts", "host_details", "premium_host_details", "policies", "rules",
    "lts", "notice_configs", "certificates", "source_ips",
}
# rule type -> (client method, SDK item model, response class)
RULE_APIS = {
    "cc": ("list_cc_rules", "CcrulesListInfo", "ListCcRulesResponse"),
    "custom": ("list_custom_rules", "CustomRule", "ListCustomRulesResponse"),
    "whiteblackip": ("list_whiteblackip_rule", "WhiteBlackIpResponseBody", "ListWhiteblackipRuleResponse"),
    "geoip": ("list_geoip_rule", "GeOIpItem", "ListGeoipRuleResponse"),
    "antileakage": ("list_antileakage_rules", "LeakageListInfo", "ListAntileakageRulesResponse"),
    "privacy": ("list_privacy_rule", "PrivacyResponseBody", "ListPrivacyRuleResponse"),
}


class LocalWAFClient:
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

    def _page(self, method: str, items: List[Any], request, as_text: bool = False) -> List[Any]:
        page = int(request.page) if request.page is not None else 1
        size = int(request.pagesize) if request.pagesize is not None else 10
        if not 1 <= size <= 100:
            raise LocalApiError(f"{method}: pagesize must be between 1 and 100")
        if page < 1:
            raise LocalApiError(f"{method}: page must be 1 or more")
        if as_text and not (isinstance(request.page, str) and isinstance(request.pagesize, str)):
            raise LocalApiError(f"{method}: page and pagesize are strings in this API")
        if self.page_cap:
            size = min(size, self.page_cap)
        start = (page - 1) * size
        return items[start:start + size]

    # ---- dedicated instances (existing service call)
    def list_instance(self, request):
        self._enter("list_instance")
        return sdk.ListInstanceResponse(
            total=len(self.data.get("instances", [])), purchased=True,
            items=[build_model(sdk.Instance, i) for i in self.data.get("instances", [])])

    # ---- domains
    def _strip(self, item: Dict[str, Any]) -> Dict[str, Any]:
        return {k: v for k, v in item.items() if k not in ("tls", "certificateid", "protocol")}

    def list_host(self, request):
        self._enter("list_host")
        items = self.data.get("hosts", [])
        page = self._page("list_host", items, request)
        return sdk.ListHostResponse(total=len(items), items=[build_model(sdk.CloudWafHostItem, self._strip(h)) for h in page])

    def list_premium_host(self, request):
        self._enter("list_premium_host")
        items = self.data.get("premium_hosts", [])
        page = self._page("list_premium_host", items, request, as_text=True)
        return sdk.ListPremiumHostResponse(total=len(items), items=[build_model(sdk.SimplePremiumWafHost, self._strip(h)) for h in page])

    def show_host(self, request):
        self._enter("show_host")
        detail = self.data.get("host_details", {}).get(request.instance_id)
        if detail is None:
            raise LocalApiError(f"domain {request.instance_id} not found", 404)
        return sdk.ShowHostResponse(**{k: _convert(v, sdk.ShowHostResponse.openapi_types[k]) for k, v in detail.items()})

    def show_premium_host(self, request):
        self._enter("show_premium_host")
        detail = self.data.get("premium_host_details", {}).get(request.host_id)
        if detail is None:
            raise LocalApiError(f"domain {request.host_id} not found", 404)
        return build_model(sdk.ShowPremiumHostResponse, detail)

    # ---- policies and rules
    def list_policy(self, request):
        self._enter("list_policy")
        items = self.data.get("policies", [])
        page = self._page("list_policy", items, request)
        return sdk.ListPolicyResponse(total=len(items), items=[build_model(sdk.PolicyResponse, p) for p in page])

    def _rules(self, rule_type: str, request):
        method, model, response = RULE_APIS[rule_type]
        self._enter(method)
        if not request.policy_id:
            raise LocalApiError(f"{method}: policy_id is required")
        items = self.data.get("rules", {}).get(rule_type, {}).get(request.policy_id, [])
        page = self._page(method, items, request)
        return getattr(sdk, response)(total=len(items), items=[build_model(getattr(sdk, model), r) for r in page])

    # ---- logging, alarms, certificates, back-to-origin IPs
    def show_lts_info_config(self, request):
        self._enter("show_lts_info_config")
        config = self.data.get("lts", {}).get(request.enterprise_project_id)
        if config is None:
            raise LocalApiError(f"no LTS configuration for project {request.enterprise_project_id}", 404)
        return build_model(sdk.ShowLtsInfoConfigResponse, config)

    def list_notice_configs(self, request):
        self._enter("list_notice_configs")
        return sdk.ListNoticeConfigsResponse(
            items=[build_model(sdk.AlertNoticeConfigResponse, n) for n in self.data.get("notice_configs", [])])

    def list_certificates(self, request):
        self._enter("list_certificates")
        certificates = self.data.get("certificates", {})
        items = list(certificates.get("waf", [])) + (list(certificates.get("scm", [])) if request.query_scm else [])
        bound = bool(request.host)
        items = [c for c in items if bool(c.get("bind_host")) == bound]  # the pessimistic reading of 'host'
        page = self._page("list_certificates", items, request)
        return sdk.ListCertificatesResponse(total=len(items), items=[build_model(sdk.CertificateBody, c) for c in page])

    def show_source_ip(self, request):
        self._enter("show_source_ip")
        return sdk.ShowSourceIpResponse(
            source_ip=[build_model(sdk.IpsItem, i) for i in self.data.get("source_ips", [])], last_modify=1700000000000)


for _type, (_method, _model, _response) in RULE_APIS.items():
    def _make(rule_type):
        def call(self, request):
            return self._rules(rule_type, request)
        return call
    setattr(LocalWAFClient, _method, _make(_type))


# --------------------------------------------------------------------------- #
# Provider stand-in and service builder
# --------------------------------------------------------------------------- #
def build_provider(clients: Dict[str, LocalWAFClient], audit_config: Optional[Dict[str, Any]] = None):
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
    """The real WAF service object filled from the local data file."""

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
            region: LocalWAFClient(region, region_data, page_cap, fail)
            for region, region_data in self.data["regions"].items()
        }
        self.waf = WAF(build_provider(self.clients, config))
        # Stand-ins for the two other services used by waf_origin_ecs_allows_only_waf_ips.
        self.ecs = SimpleNamespace(instances={i["id"]: EcsInstance(**i) for i in self.data.get("ecs_instances", [])})
        self.vpc = SimpleNamespace(security_groups={g["id"]: SecurityGroups(**g) for g in self.data.get("security_groups", [])})


def discover_waf_check_ids(only_new: bool = True) -> List[str]:
    """The new checks (default) or every folder in services/waf that has a metadata file."""
    if only_new:
        return list(NEW_CHECK_IDS)
    return sorted(d.name for d in WAF_DIR.iterdir() if d.is_dir() and (d / f"{d.name}.metadata.json").is_file())


def run_check(check_id: str, cloud: LocalCloud):
    """Run an unchanged check class against the local-data services."""
    with mock.patch(GET_PROVIDER, return_value=build_provider({})):
        module = importlib.import_module(f"{WAF_PACKAGE}.{check_id}.{check_id}")
        patches = [mock.patch.object(module, "waf_client", cloud.waf)]
        if hasattr(module, "ecs_client"):
            patches.append(mock.patch.object(module, "ecs_client", cloud.ecs))
        if hasattr(module, "vpc_client"):
            patches.append(mock.patch.object(module, "vpc_client", cloud.vpc))
        with freeze_time(LOCAL_NOW):
            for patch in patches:
                patch.start()
            try:
                return getattr(module, check_id)().execute()
            finally:
                for patch in patches:
                    patch.stop()
