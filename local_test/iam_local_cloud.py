"""
Local, offline stand-in for Huawei Cloud IAM.

Nothing here touches the network. The local data file holds what the IAM API
returns. It is turned into real huaweicloudsdkiam model objects and served by
LocalIAMClient, which plugs into the unchanged IAM service (iam_service.py) and
the unchanged check classes.

Flow used by the tests:
    JSON file -> SDK model objects -> LocalIAMClient -> IAM service -> check

LocalIAMClient also enforces the limits the real API has (a required domain_id,
per_page ranges, page together with per_page), so a request the real cloud would
reject fails here too.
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

import huaweicloudsdkiam.v3.model as sdk
import yaml
from freezegun import freeze_time

from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_service import IAM

HERE = Path(__file__).resolve().parent
DEFAULT_DATA_FILE = HERE / "local_data" / "iam_local_data.json"
DEFAULT_AUDIT_CONFIG_FILE = HERE / "local_data" / "iam_local_audit_config.yaml"
IAM_PACKAGE = "huaweicloud_compliance.providers.huaweicloud.services.iam"
IAM_DIR = (
    HERE.parent / "huaweicloud_compliance" / "providers" / "huaweicloud" / "services" / "iam"
)
GET_PROVIDER = "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider"
ACCOUNT_ID = "123456789012"
# Checks run with this clock so password and key ages never change over time.
LOCAL_NOW = "2026-11-08 00:00:00"


# --------------------------------------------------------------------------- #
# JSON -> SDK models (strict: unknown fields are rejected)
# --------------------------------------------------------------------------- #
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
    """What the SDK raises for an API error (carries status_code and error_code)."""

    def __init__(self, message: str, status_code: int = 400, error_code: str = "IAM.0001"):
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code


# --------------------------------------------------------------------------- #
# Local client
# --------------------------------------------------------------------------- #
class LocalIAMClient:
    """Serves SDK response objects like the IAM API, including its paging rules."""

    def __init__(
        self,
        data: Dict[str, Any],
        page_cap: Optional[int] = None,
        fail: Optional[Dict[str, Exception]] = None,
        throttle_once: Optional[set] = None,
    ):
        self.region = "ap-southeast-1"
        self.page_cap = page_cap
        self.data = data
        self.fail = dict(fail or {})
        self.throttle_once = set(throttle_once or ())
        self.calls: List[Dict[str, Any]] = []
        self._lock = threading.Lock()

    # -- bookkeeping --------------------------------------------------------
    def _enter(self, method: str, request, **extra) -> None:
        with self._lock:
            self.calls.append({"method": method, **extra})
            throttled = method in self.throttle_once
            self.throttle_once.discard(method)
        if throttled:
            raise LocalApiError("Throttling", status_code=429, error_code="Throttling")
        scoped = f"{method}:{extra.get('scope')}" if extra.get("scope") else None
        if scoped in self.fail:
            raise self.fail[scoped]
        if method in self.fail:
            raise self.fail[method]

    @staticmethod
    def _require_domain(request) -> None:
        if not getattr(request, "domain_id", None):
            # The real call has {domain_id} in its URL; without it the URL is invalid.
            raise LocalApiError("domain_id is required", 404, "IAM.0004")

    def _page(self, items: list, request, max_per_page: int, label: str):
        page, per_page = getattr(request, "page", None), getattr(request, "per_page", None)
        if (page is None) != (per_page is None):
            raise LocalApiError(f"{label}: page and per_page must be given together")
        if page is None:
            return items[:max_per_page], len(items)
        if page < 1 or not 1 <= per_page <= max_per_page:
            raise LocalApiError(f"{label}: per_page must be between 1 and {max_per_page}")
        if self.page_cap:
            per_page = min(per_page, self.page_cap)
        start = (page - 1) * per_page
        return items[start:start + per_page], len(items)

    # -- domain settings ----------------------------------------------------
    def show_domain_password_policy(self, request):
        self._enter("show_domain_password_policy", request)
        self._require_domain(request)
        return sdk.ShowDomainPasswordPolicyResponse(
            password_policy=build_model(sdk.PasswordPolicyResult, self.data["password_policy"]))

    def show_domain_protect_policy(self, request):
        self._enter("show_domain_protect_policy", request)
        self._require_domain(request)
        return sdk.ShowDomainProtectPolicyResponse(
            protect_policy=build_model(sdk.ShowDomainProtectPolicyResponseBodyProtectPolicy, self.data["protect_policy"]))

    def show_domain_login_policy(self, request):
        self._enter("show_domain_login_policy", request)
        self._require_domain(request)
        return sdk.ShowDomainLoginPolicyResponse(
            login_policy=build_model(sdk.LoginPolicyResult, self.data["login_policy"]))

    def show_domain_console_acl_policy(self, request):
        self._enter("show_domain_console_acl_policy", request)
        self._require_domain(request)
        return sdk.ShowDomainConsoleAclPolicyResponse(
            console_acl_policy=build_model(sdk.ConsoleAclPolicyResult, self.data["console_acl_policy"]))

    def show_domain_api_acl_policy(self, request):
        self._enter("show_domain_api_acl_policy", request)
        self._require_domain(request)
        return sdk.ShowDomainApiAclPolicyResponse(
            api_acl_policy=build_model(sdk.AclPolicyResult, self.data["api_acl_policy"]))

    # -- users --------------------------------------------------------------
    def keystone_list_users(self, request):
        self._enter("keystone_list_users", request)
        return sdk.KeystoneListUsersResponse(
            users=[build_model(sdk.KeystoneListUsersResult, u) for u in self.data["users"]])

    def show_user(self, request):
        self._enter("show_user", request, user_id=request.user_id)
        detail = self.data["user_details"].get(request.user_id)
        if detail is None:
            raise LocalApiError(f"user {request.user_id} not found", 404, "IAM.0004")
        return sdk.ShowUserResponse(user=build_model(sdk.ShowUserResult, detail))

    def list_permanent_access_keys(self, request):
        self._enter("list_permanent_access_keys", request, user_id=request.user_id)
        if request.user_id in self.data.get("access_key_errors", []):
            raise LocalApiError("access denied", 403, "IAM.0003")
        keys = self.data["access_keys"].get(request.user_id, [])
        return sdk.ListPermanentAccessKeysResponse(credentials=[
            build_model(sdk.Credentials, {**k, "user_id": request.user_id}) for k in keys])

    def list_user_mfa_devices(self, request):
        self._enter("list_user_mfa_devices", request)
        return sdk.ListUserMfaDevicesResponse(
            virtual_mfa_devices=[build_model(sdk.MfaDeviceResult, d) for d in self.data["mfa_devices"]])

    def list_user_login_protects(self, request):
        self._enter("list_user_login_protects", request)
        return sdk.ListUserLoginProtectsResponse(
            login_protects=[build_model(sdk.LoginProtectResult, p) for p in self.data["login_protects"]])

    def show_user_login_protect(self, request):
        self._enter("show_user_login_protect", request, user_id=request.user_id)
        root = self.data.get("root_login_protect")
        if not root or root["user_id"] != request.user_id:
            raise LocalApiError("not found", 404, "IAM.0004")
        return sdk.ShowUserLoginProtectResponse(login_protect=build_model(sdk.LoginProtectResult, root))

    # -- groups, agencies ---------------------------------------------------
    def keystone_list_groups(self, request):
        self._enter("keystone_list_groups", request)
        return sdk.KeystoneListGroupsResponse(
            groups=[build_model(sdk.KeystoneGroupResult, g) for g in self.data["groups"]])

    def keystone_list_users_for_group_by_admin(self, request):
        self._enter("keystone_list_users_for_group_by_admin", request, group_id=request.group_id)
        if request.group_id in self.data.get("group_member_errors", []):
            raise LocalApiError("access denied", 403, "IAM.0003")
        members = self.data["group_members"].get(request.group_id, [])
        return sdk.KeystoneListUsersForGroupByAdminResponse(
            users=[build_model(sdk.KeystoneUserResult, m) for m in members])

    def list_agencies(self, request):
        self._enter("list_agencies", request)
        page, _ = self._page(self.data["agencies"], request, 500, "list_agencies")
        return sdk.ListAgenciesResponse(agencies=[build_model(sdk.AgencyListResult, a) for a in page])

    # -- permissions --------------------------------------------------------
    def keystone_list_permissions(self, request):
        self._enter("keystone_list_permissions", request, permission_type=request.permission_type)
        if request.permission_type == "role":
            items = self.data["system_roles"]
        elif request.domain_id:
            items = []
        else:
            items = []
        page, total = self._page(items, request, 300, "keystone_list_permissions")
        return sdk.KeystoneListPermissionsResponse(
            roles=[build_model(sdk.RoleResult, r) for r in page], total_number=total)

    def list_custom_policies(self, request):
        self._enter("list_custom_policies", request)
        page, total = self._page(self.data["custom_policies"], request, 300, "list_custom_policies")
        return sdk.ListCustomPoliciesResponse(
            roles=[build_model(sdk.ListPolicyRoleResult, r) for r in page], total_number=total)

    def keystone_show_permission(self, request):
        self._enter("keystone_show_permission", request, role_id=request.role_id)
        item = self.data["permissions_by_id"].get(request.role_id)
        if item is None:
            raise LocalApiError(f"role {request.role_id} not found", 404, "IAM.0004")
        return sdk.KeystoneShowPermissionResponse(role=build_model(sdk.RoleResult, item))

    def show_domain_role_assignments(self, request):
        self._enter("show_domain_role_assignments", request, scope=request.scope, is_inherited=request.is_inherited)
        self._require_domain(request)
        if request.scope == "domain":
            section = "all_projects" if request.is_inherited else "domain"
        elif request.scope in ("project", "enterprise_project"):
            section = request.scope
        else:
            raise LocalApiError("scope is required in the local API")
        page, total = self._page(self.data["role_assignments"].get(section, []), request, 50, "show_domain_role_assignments")
        return sdk.ShowDomainRoleAssignmentsResponse(
            total_num=total, role_assignments=[build_model(sdk.RoleAssignmentBody, a) for a in page])


# --------------------------------------------------------------------------- #
# Provider stand-in and service builder
# --------------------------------------------------------------------------- #
def build_provider(client, audit_config: Optional[Dict[str, Any]] = None, caller_user_id: str = "", domain_id: str = ACCOUNT_ID):
    provider = mock.MagicMock()
    provider.identity = SimpleNamespace(
        account_id=ACCOUNT_ID, account_name="local-account", domain_id=domain_id, user_id=caller_user_id)
    provider.audit_resources = []
    provider.audit_metadata = SimpleNamespace(expected_checks=[])
    provider.audit_config = dict(audit_config or {})
    region = getattr(client, "region", "ap-southeast-1")
    provider.get_default_region = mock.MagicMock(return_value=region)
    provider.session = mock.MagicMock()
    provider.session.client = mock.MagicMock(return_value=client)
    provider.generate_regional_clients = mock.MagicMock(return_value={})
    return provider


class LocalCloud:
    """The real IAM service object filled from the local data file."""

    def __init__(
        self,
        data_file: Optional[Path] = None,
        page_cap: Optional[int] = None,
        audit_config: Optional[Dict[str, Any]] = None,
        mutate: Optional[Callable[[Dict[str, Any]], None]] = None,
        caller_user_id: Optional[str] = None,
        fail: Optional[Dict[str, Exception]] = None,
        throttle_once: Optional[set] = None,
        use_local_audit_config: bool = True,
    ):
        self.data = copy.deepcopy(load_local_data(data_file))
        if mutate:
            mutate(self.data)
        config = load_local_audit_config() if use_local_audit_config else {}
        config.update(audit_config or {})
        caller = self.data["identity"]["caller_user_id"] if caller_user_id is None else caller_user_id
        self.client = LocalIAMClient(self.data, page_cap, fail, throttle_once)
        self.iam = IAM(build_provider(self.client, config, caller, self.data["identity"]["domain_id"]))


# --------------------------------------------------------------------------- #
# Running checks
# --------------------------------------------------------------------------- #
def discover_iam_check_ids() -> List[str]:
    """Every folder in services/iam that has a <n>.metadata.json is a check."""
    return sorted(
        d.name for d in IAM_DIR.iterdir()
        if d.is_dir() and (d / f"{d.name}.metadata.json").is_file()
    )


def run_check(check_id: str, iam: IAM):
    """Run an unchanged check class against the given (local-data) IAM service."""
    with mock.patch(GET_PROVIDER, return_value=build_provider(mock.MagicMock())):
        module = importlib.import_module(f"{IAM_PACKAGE}.{check_id}.{check_id}")
        with mock.patch.object(module, "iam_client", iam), freeze_time(LOCAL_NOW):
            return getattr(module, check_id)().execute()
