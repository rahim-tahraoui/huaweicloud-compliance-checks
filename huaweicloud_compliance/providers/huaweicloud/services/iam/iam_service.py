import fnmatch
import ipaddress
import re
import threading
import time
from datetime import datetime, timezone
from typing import Any, ClassVar, Dict, List, Optional, Set, Tuple

from huaweicloud_compliance.config.config import load_service_audit_config
from huaweicloud_compliance.lib.logger import logger
from huaweicloud_compliance.lib.scan_filters.scan_filters import is_resource_filtered
from huaweicloud_compliance.providers.huaweicloud.lib.service.service import HuaweiCloudService
from huaweicloud_compliance.providers.huaweicloud.models import HuaweiCloudBaseModel

# Page sizes follow the limits documented in the Huawei Cloud IAM SDK models.
ASSIGNMENTS_PAGE_SIZE = 50  # ShowDomainRoleAssignments: per_page 1-50
PERMISSIONS_PAGE_SIZE = 300  # KeystoneListPermissions / ListCustomPolicies: 1-300
AGENCIES_PAGE_SIZE = 500  # ListAgencies: 1-500
MAX_PAGES = 1000  # safety stop for a misbehaving paginated API
CONCURRENT_API_CALLS = 5  # IAM is rate limited; keep per-user calls gentle
THROTTLE_RETRIES = 3
THROTTLE_BACKOFF_SECONDS = 1.0

# Built-in defaults of the check inputs. They mirror config/audit_config/iam.yaml, so
# deleting a value (or the whole file) does not change how the checks behave.
IAM_CONFIG_DEFAULTS: Dict[str, Any] = {
    "iam_root_user_id": "",
    "iam_password_min_length": 8,
    "iam_password_min_char_types": 3,
    "iam_password_max_consecutive_identical_chars": 2,
    "iam_password_require_not_username": True,
    "iam_password_max_age_days": 180,
    "iam_access_key_max_age_days": 90,
    "iam_access_key_management_expected": True,
    "iam_admin_permissions": ["admin", "te_admin", "Tenant Administrator"],
    "iam_login_policy_max_failed_attempts": 5,
    "iam_login_policy_min_lockout_minutes": 15,
    "iam_login_policy_max_session_timeout_minutes": 60,
    "iam_acl_types": ["console", "api"],
    "iam_least_privilege_allowed_wildcard_services": [],
    "iam_group_required_permissions": [],
    "iam_agency_required_permissions": [],
    "iam_policy_intended_attachments": [],
    "iam_role_intended_attachments": [],
}

ALL_ACTION_WILDCARDS = {"*", "*:*", "*:*:*"}
SERVICE_WILDCARD = re.compile(r"^[a-z0-9_\-]+:\*(:\*)?$")


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #
def _str(value) -> str:
    """Return value only if it is a string (SDK fields can be None or absent)."""
    return value if isinstance(value, str) else ""


def _list(value) -> list:
    return list(value) if isinstance(value, (list, tuple)) else []


def parse_iam_time(value) -> Optional[datetime]:
    """Parse the timestamp formats returned by the IAM API into an aware UTC datetime."""
    text = _str(value).strip()
    if not text:
        return None
    candidate = text.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        parsed = None
        for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f"):
            try:
                parsed = datetime.strptime(text.replace("Z", ""), fmt)
                break
            except ValueError:
                continue
        if parsed is None:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def mask_access_key(access: str) -> str:
    """Show only the edges of an access key id (for example ``HPUA****WXYZ``)."""
    if len(access) <= 8:
        return "****"
    return f"{access[:4]}****{access[-4:]}"


def matches(name_or_pattern: str, *candidates: str) -> bool:
    """Case-insensitive exact or glob (``*``, ``?``) match against any candidate."""
    pattern = _str(name_or_pattern).strip().lower()
    if not pattern:
        return False
    return any(
        fnmatch.fnmatchcase(candidate.lower(), pattern)
        for candidate in candidates
        if candidate
    )


def _is_open_range(start: str, end: str) -> bool:
    try:
        first, last = ipaddress.ip_address(start.strip()), ipaddress.ip_address(end.strip())
    except ValueError:
        return False
    if first.version != last.version:
        return False
    full = (1 << first.max_prefixlen) - 1
    return int(first) == 0 and int(last) == full


def _is_open_netmask(value: str) -> bool:
    try:
        return ipaddress.ip_network(value.strip(), strict=False).prefixlen == 0
    except ValueError:
        return False


# --------------------------------------------------------------------------- #
# Service
# --------------------------------------------------------------------------- #
class IAM(HuaweiCloudService):
    """
    IAM (Identity and Access Management) service class for Huawei Cloud.

    IAM is a global service, so everything is read once. The service collects the
    domain security settings (password policy, login policy, ACLs, protection
    policy), the users with their access keys, MFA and login protection state, the
    user groups and their members, the agencies, the permissions that are in use
    and every authorization record, so that checks can join them in memory.

    A dataset that could not be read (for example missing IAM permissions) is
    listed in ``self.unavailable`` and checks report MANUAL for it instead of a
    misleading PASS or FAIL.
    """

    def __init__(self, provider):
        super().__init__(__class__.__name__, provider, global_service=True)

        # Check inputs live in config/audit_config/iam.yaml. Values the user passed
        # through the normal config file (--config-file) take precedence over that file.
        user_config = self.audit_config if isinstance(self.audit_config, dict) else {}
        self.audit_config = {**load_service_audit_config("huaweicloud", "iam"), **user_config}

        self.domain_id = provider.identity.domain_id if provider.identity else ""
        self.caller_user_id = provider.identity.user_id if provider.identity else ""
        self._api_slots = threading.BoundedSemaphore(CONCURRENT_API_CALLS)

        # Datasets that could not be read (names such as "role_assignments").
        self.unavailable: Set[str] = set()

        self.password_policy: Optional[PasswordPolicy] = None
        self.login_policy: Optional[LoginPolicy] = None
        self.console_acl: Optional[AclPolicy] = None
        self.api_acl: Optional[AclPolicy] = None
        self.protect_policy: Optional[ProtectPolicy] = None
        self.operation_protection = OperationProtection(account_id=self.domain_id)
        self.users: List[IAMUser] = []
        self.mfa_devices: List[MFADevice] = []
        self.login_protects: Dict[str, LoginProtect] = {}
        self.groups: List[Group] = []
        self.agencies: List[Agency] = []
        self.permissions: Dict[str, Permission] = {}
        self.role_assignments: List[RoleAssignment] = []
        # Enterprise project authorizations are optional (accounts without the
        # feature answer with an error); a gap there is reported, not fatal.
        self.enterprise_project_assignments_complete = True

        # The account (root) user.
        self.root_user_id = ""
        self.root_user_source = ""
        self.root_access_keys: Optional[List[AccessKey]] = None
        self.root_login_protect: Optional[LoginProtect] = None

        self._get_password_policy()
        self._get_protect_policy()
        self._get_login_policy()
        self._get_acl_policies()
        self._list_users()
        self._list_mfa_devices()
        self._list_login_protects()
        self._list_groups()
        self._list_agencies()
        self._list_permissions()
        self._list_role_assignments()
        self._resolve_assigned_permissions()
        self.__threading_call__(self._load_user_details, list(self.users))
        self._resolve_root_user()

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #
    def _api(self, func, request):
        """Call the IAM API, retrying throttled or transient failures with a short pause."""
        with self._api_slots:
            for attempt in range(THROTTLE_RETRIES + 1):
                try:
                    return func(request)
                except Exception as error:
                    if attempt >= THROTTLE_RETRIES or not self._is_retriable_error(error):
                        raise
                    time.sleep(THROTTLE_BACKOFF_SECONDS * (attempt + 1))

    def _collect_pages(self, func, build_request, items_attr: str, total_attr: Optional[str] = None) -> list:
        """Collect every item of a page/per_page API.

        Paging stops when a page adds nothing new (which also protects against an API
        that ignores the page number) or when the reported total has been reached. It does
        not rely on a page being shorter than the requested size, so a server that returns
        fewer items per page than documented still yields every item.
        """
        collected: list = []
        seen: Set[str] = set()
        for page in range(1, MAX_PAGES + 1):
            response = self._api(func, build_request(page))
            items = _list(getattr(response, items_attr, None)) if response else []
            new = []
            for item in items:
                key = _str(getattr(item, "id", None)) or str(id(item))
                if key not in seen:
                    seen.add(key)
                    new.append(item)
            collected.extend(new)
            total = getattr(response, total_attr, None) if (total_attr and response) else None
            if not new or (isinstance(total, int) and len(collected) >= total):
                break
        return collected

    def _fail(self, dataset: str, error: Exception) -> None:
        self.unavailable.add(dataset)
        logger.error(
            f"IAM - {dataset} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
        )

    # Check inputs ----------------------------------------------------- #
    def config_value(self, name: str):
        config = self.audit_config if isinstance(self.audit_config, dict) else {}
        return config.get(name, IAM_CONFIG_DEFAULTS.get(name))

    def config_int(self, name: str, minimum: int = 0) -> int:
        """Integer input; anything that is not a number >= minimum falls back to the default."""
        value = self.config_value(name)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value < minimum:
            value = IAM_CONFIG_DEFAULTS[name]
        return int(value)

    def config_bool(self, name: str) -> bool:
        value = self.config_value(name)
        return value if isinstance(value, bool) else bool(IAM_CONFIG_DEFAULTS[name])

    def config_list(self, name: str) -> List[str]:
        value = self.config_value(name)
        if isinstance(value, str):
            value = [value]
        if not isinstance(value, (list, tuple)):
            value = IAM_CONFIG_DEFAULTS[name]
        return [str(item).strip() for item in value if str(item).strip()]

    def config_rules(self, name: str) -> List[Dict[str, Any]]:
        """List-of-mappings input. Entries that are not mappings are ignored."""
        value = self.config_value(name)
        if not isinstance(value, (list, tuple)):
            return []
        return [rule for rule in value if isinstance(rule, dict)]

    # ------------------------------------------------------------------ #
    # Domain security settings
    # ------------------------------------------------------------------ #
    def _get_password_policy(self):
        """Get the domain password policy."""
        if not self.client:
            return
        logger.info(f"IAM - Getting Password Policy from {self.region}...")
        try:
            from huaweicloudsdkiam.v3 import ShowDomainPasswordPolicyRequest

            # domain_id is part of the URL; without it the API call cannot succeed.
            request = ShowDomainPasswordPolicyRequest(domain_id=self.domain_id)
            response = self._call_with_retries(
                self.client.show_domain_password_policy, request
            )
            policy = getattr(response, "password_policy", None) if response else None
            if policy:
                self.password_policy = PasswordPolicy(
                    minimum_password_length=getattr(policy, "minimum_password_length", 0) or 0,
                    maximum_password_length=getattr(policy, "maximum_password_length", 0) or 0,
                    minimum_password_age=getattr(policy, "minimum_password_age", 0) or 0,
                    password_validity_period=getattr(policy, "password_validity_period", 0) or 0,
                    password_char_combination=getattr(policy, "password_char_combination", 0) or 0,
                    maximum_consecutive_identical_chars=getattr(
                        policy, "maximum_consecutive_identical_chars", 0
                    )
                    or 0,
                    number_of_recent_passwords_disallowed=getattr(
                        policy, "number_of_recent_passwords_disallowed", 0
                    )
                    or 0,
                    password_not_username_or_invert=getattr(
                        policy, "password_not_username_or_invert", False
                    )
                    or False,
                )
            else:
                self.unavailable.add("password_policy")
        except Exception as error:
            self._fail("password_policy", error)

    def _get_protect_policy(self):
        """Get the operation protection policy and the user self-service settings."""
        if not self.client:
            return
        logger.info(f"IAM - Getting Operation Protection Policy from {self.region}...")
        try:
            from huaweicloudsdkiam.v3 import ShowDomainProtectPolicyRequest

            request = ShowDomainProtectPolicyRequest(domain_id=self.domain_id)
            response = self._call_with_retries(
                self.client.show_domain_protect_policy, request
            )
            policy = getattr(response, "protect_policy", None) if response else None
            if policy:
                enabled = bool(getattr(policy, "operation_protection", False))
                self.operation_protection = OperationProtection(
                    account_id=self.domain_id, enabled=enabled
                )
                allow_user = getattr(policy, "allow_user", None)
                manage_accesskey = getattr(allow_user, "manage_accesskey", None)
                self.protect_policy = ProtectPolicy(
                    operation_protection=enabled,
                    manage_accesskey=manage_accesskey if isinstance(manage_accesskey, bool) else None,
                    verification_method=_str(getattr(policy, "scene", None)),
                )
            else:
                self.unavailable.add("protect_policy")
        except Exception as error:
            self._fail("protect_policy", error)

    def _get_login_policy(self):
        """Get the login authentication policy (lockout, session timeout...)."""
        if not self.client:
            return
        logger.info(f"IAM - Getting Login Policy from {self.region}...")
        try:
            from huaweicloudsdkiam.v3 import ShowDomainLoginPolicyRequest

            request = ShowDomainLoginPolicyRequest(domain_id=self.domain_id)
            response = self._call_with_retries(self.client.show_domain_login_policy, request)
            policy = getattr(response, "login_policy", None) if response else None
            if policy:
                self.login_policy = LoginPolicy(
                    account_validity_period=getattr(policy, "account_validity_period", 0) or 0,
                    login_failed_times=getattr(policy, "login_failed_times", 0) or 0,
                    lockout_duration=getattr(policy, "lockout_duration", 0) or 0,
                    period_with_login_failures=getattr(policy, "period_with_login_failures", 0) or 0,
                    session_timeout=getattr(policy, "session_timeout", 0) or 0,
                    show_recent_login_info=bool(getattr(policy, "show_recent_login_info", False)),
                )
            else:
                self.unavailable.add("login_policy")
        except Exception as error:
            self._fail("login_policy", error)

    def _get_acl_policies(self):
        """Get the console and API access control (allowed address) policies."""
        if not self.client:
            return
        logger.info(f"IAM - Getting Access Control Policies from {self.region}...")
        for dataset, request_name, method, response_attr in (
            ("console_acl", "ShowDomainConsoleAclPolicyRequest", "show_domain_console_acl_policy", "console_acl_policy"),
            ("api_acl", "ShowDomainApiAclPolicyRequest", "show_domain_api_acl_policy", "api_acl_policy"),
        ):
            try:
                import huaweicloudsdkiam.v3 as iam_sdk

                request = getattr(iam_sdk, request_name)(domain_id=self.domain_id)
                response = self._call_with_retries(getattr(self.client, method), request)
                acl = getattr(response, response_attr, None) if response else None
                if acl is None:
                    self.unavailable.add(dataset)
                    continue
                netmasks = [
                    _str(getattr(item, "address_netmask", None))
                    for item in _list(getattr(acl, "allow_address_netmasks", None))
                ] + [
                    _str(getattr(item, "address_netmask", None))
                    for item in _list(getattr(acl, "allow_address_netmasks_ipv6", None))
                ]
                ranges = [
                    _str(getattr(item, "ip_range", None))
                    for item in _list(getattr(acl, "allow_ip_ranges", None))
                ] + [
                    _str(getattr(item, "ip_range", None))
                    for item in _list(getattr(acl, "allow_ip_ranges_ipv6", None))
                ]
                endpoints = [
                    _str(getattr(item, "vpc_endpoint_id", None))
                    for item in _list(getattr(acl, "allow_vpc_endpoints", None))
                ]
                policy = AclPolicy(
                    address_netmasks=[n for n in netmasks if n],
                    ip_ranges=[r for r in ranges if r],
                    vpc_endpoints=[e for e in endpoints if e],
                )
                setattr(self, dataset, policy)
            except Exception as error:
                self._fail(dataset, error)

    # ------------------------------------------------------------------ #
    # Users, MFA, login protection
    # ------------------------------------------------------------------ #
    def _list_users(self):
        """List all IAM users in the domain."""
        if not self.client:
            return
        logger.info(f"IAM - Listing Users in {self.region}...")
        try:
            from huaweicloudsdkiam.v3 import KeystoneListUsersRequest

            response = self._call_with_retries(
                self.client.keystone_list_users, KeystoneListUsersRequest()
            )
            for user_data in _list(getattr(response, "users", None)) if response else []:
                if not self.audit_resources or is_resource_filtered(
                    user_data.id, self.audit_resources
                ):
                    self.users.append(
                        IAMUser(
                            id=user_data.id,
                            name=getattr(user_data, "name", None) or user_data.id,
                            enabled=getattr(user_data, "enabled", True),
                            password_expires_at=getattr(user_data, "password_expires_at", None),
                            access_mode=_str(getattr(user_data, "access_mode", None)),
                        )
                    )
        except Exception as error:
            self._fail("users", error)

    def _list_mfa_devices(self):
        """List all virtual MFA devices in the domain."""
        if not self.client:
            return
        logger.info(f"IAM - Listing MFA Devices in {self.region}...")
        try:
            from huaweicloudsdkiam.v3 import ListUserMfaDevicesRequest

            response = self._call_with_retries(
                self.client.list_user_mfa_devices, ListUserMfaDevicesRequest()
            )
            for device_data in _list(getattr(response, "virtual_mfa_devices", None)) if response else []:
                self.mfa_devices.append(
                    MFADevice(
                        serial_number=getattr(device_data, "serial_number", None) or "",
                        user_id=getattr(device_data, "user_id", None) or "",
                    )
                )
        except Exception as error:
            self._fail("mfa_devices", error)

    def _list_login_protects(self):
        """List the login protection setting of every IAM user."""
        if not self.client:
            return
        logger.info(f"IAM - Listing Login Protection in {self.region}...")
        try:
            from huaweicloudsdkiam.v3 import ListUserLoginProtectsRequest

            response = self._call_with_retries(
                self.client.list_user_login_protects, ListUserLoginProtectsRequest()
            )
            for item in _list(getattr(response, "login_protects", None)) if response else []:
                user_id = _str(getattr(item, "user_id", None))
                if user_id:
                    self.login_protects[user_id] = LoginProtect(
                        user_id=user_id,
                        enabled=bool(getattr(item, "enabled", False)),
                        verification_method=_str(getattr(item, "verification_method", None)),
                    )
        except Exception as error:
            self._fail("login_protects", error)

    def _load_user_details(self, user: "IAMUser"):
        """Read the user detail record (root flag, password change time) and the access keys."""
        try:
            from huaweicloudsdkiam.v3 import ShowUserRequest

            response = self._api(self.client.show_user, ShowUserRequest(user_id=user.id))
            detail = getattr(response, "user", None) if response else None
            if detail is not None:
                user.is_root = bool(getattr(detail, "is_domain_owner", False))
                user.pwd_create_time = _str(getattr(detail, "pwd_create_time", None)) or None
                user.create_time = _str(getattr(detail, "create_time", None)) or None
                user.last_login_time = _str(getattr(detail, "last_login_time", None)) or None
                user.access_mode = _str(getattr(detail, "access_mode", None)) or user.access_mode
                user.details_loaded = True
        except Exception as error:
            logger.error(f"IAM - user {user.id} detail -- {error.__class__.__name__}: {error}")
        user.access_keys = self._fetch_access_keys(user.id)

    def _fetch_access_keys(self, user_id: str) -> Optional[List["AccessKey"]]:
        """Return the permanent access keys of a user, or None when they cannot be read."""
        try:
            from huaweicloudsdkiam.v3 import ListPermanentAccessKeysRequest

            response = self._api(
                self.client.list_permanent_access_keys,
                ListPermanentAccessKeysRequest(user_id=user_id),
            )
            items = _list(getattr(response, "credentials", None)) if response else []
            return [
                AccessKey(
                    access=_str(getattr(item, "access", None)),
                    status=_str(getattr(item, "status", None)).lower(),
                    create_time=_str(getattr(item, "create_time", None)) or None,
                    description=_str(getattr(item, "description", None)),
                )
                for item in items
            ]
        except Exception as error:
            logger.error(f"IAM - access keys of {user_id} -- {error.__class__.__name__}: {error}")
            return None

    def _resolve_root_user(self):
        """Find the account (root) user: config, then the calling user, then the user list."""
        configured = _str(self.config_value("iam_root_user_id")).strip()
        if configured:
            self.root_user_id, self.root_user_source = configured, "config"
        else:
            for user in self.users:
                if user.is_root:
                    self.root_user_id, self.root_user_source = user.id, "user-list"
                    break
        if not self.root_user_id and self.caller_user_id and self.client:
            try:
                from huaweicloudsdkiam.v3 import ShowUserRequest

                response = self._api(
                    self.client.show_user, ShowUserRequest(user_id=self.caller_user_id)
                )
                detail = getattr(response, "user", None) if response else None
                if detail is not None and getattr(detail, "is_domain_owner", False) is True:
                    self.root_user_id, self.root_user_source = self.caller_user_id, "caller"
            except Exception as error:
                logger.error(f"IAM - caller lookup -- {error.__class__.__name__}: {error}")
        if not self.root_user_id:
            return

        known = next((u for u in self.users if u.id == self.root_user_id), None)
        if known is not None:
            known.is_root = True
            self.root_access_keys = known.access_keys
        else:
            self.root_access_keys = self._fetch_access_keys(self.root_user_id)
        self.root_login_protect = self.login_protects.get(self.root_user_id)
        if self.root_login_protect is None:
            try:
                from huaweicloudsdkiam.v3 import ShowUserLoginProtectRequest

                response = self._api(
                    self.client.show_user_login_protect,
                    ShowUserLoginProtectRequest(user_id=self.root_user_id),
                )
                item = getattr(response, "login_protect", None) if response else None
                if item is not None:
                    self.root_login_protect = LoginProtect(
                        user_id=self.root_user_id,
                        enabled=bool(getattr(item, "enabled", False)),
                        verification_method=_str(getattr(item, "verification_method", None)),
                    )
            except Exception as error:
                logger.error(f"IAM - root login protection -- {error.__class__.__name__}: {error}")

    # ------------------------------------------------------------------ #
    # Groups, agencies, permissions and authorization records
    # ------------------------------------------------------------------ #
    def _list_groups(self):
        """List user groups and the members of each group."""
        if not self.client:
            return
        logger.info(f"IAM - Listing Groups in {self.region}...")
        try:
            from huaweicloudsdkiam.v3 import KeystoneListGroupsRequest

            response = self._call_with_retries(
                self.client.keystone_list_groups,
                KeystoneListGroupsRequest(domain_id=self.domain_id or None),
            )
            for item in _list(getattr(response, "groups", None)) if response else []:
                group_id = _str(getattr(item, "id", None))
                if group_id:
                    self.groups.append(
                        Group(
                            id=group_id,
                            name=_str(getattr(item, "name", None)) or group_id,
                            description=_str(getattr(item, "description", None)),
                        )
                    )
        except Exception as error:
            self._fail("groups", error)
            return
        self.__threading_call__(self._list_group_members, list(self.groups))

    def _list_group_members(self, group: "Group"):
        try:
            from huaweicloudsdkiam.v3 import KeystoneListUsersForGroupByAdminRequest

            response = self._api(
                self.client.keystone_list_users_for_group_by_admin,
                KeystoneListUsersForGroupByAdminRequest(group_id=group.id),
            )
            group.member_ids = [
                _str(getattr(user, "id", None))
                for user in _list(getattr(response, "users", None)) if response
                if _str(getattr(user, "id", None))
            ]
            group.members_loaded = True
        except Exception as error:
            self._fail("group_members", error)

    def _list_agencies(self):
        """List agencies (page by page, 500 per page)."""
        if not self.client:
            return
        logger.info(f"IAM - Listing Agencies in {self.region}...")
        try:
            from huaweicloudsdkiam.v3 import ListAgenciesRequest

            items = self._collect_pages(
                self.client.list_agencies,
                lambda page: ListAgenciesRequest(
                    domain_id=self.domain_id or None, page=page, per_page=AGENCIES_PAGE_SIZE
                ),
                "agencies",
            )
            for item in items:
                agency_id = _str(getattr(item, "id", None))
                self.agencies.append(
                    Agency(
                        id=agency_id,
                        name=_str(getattr(item, "name", None)) or agency_id,
                        trust_domain_name=_str(getattr(item, "trust_domain_name", None)),
                        description=_str(getattr(item, "description", None)),
                    )
                )
        except Exception as error:
            self._fail("agencies", error)

    def _list_permissions(self):
        """Read system roles and custom policies. System policies are resolved on demand."""
        if not self.client:
            return
        logger.info(f"IAM - Listing Permissions in {self.region}...")
        try:
            from huaweicloudsdkiam.v3 import KeystoneListPermissionsRequest

            for item in self._collect_pages(
                self.client.keystone_list_permissions,
                lambda page: KeystoneListPermissionsRequest(
                    permission_type="role", page=page, per_page=PERMISSIONS_PAGE_SIZE
                ),
                "roles",
                "total_number",
            ):
                self._store_permission(item, kind="role", custom=False)
        except Exception as error:
            self._fail("system_roles", error)

        try:
            from huaweicloudsdkiam.v3 import ListCustomPoliciesRequest

            for item in self._collect_pages(
                self.client.list_custom_policies,
                lambda page: ListCustomPoliciesRequest(page=page, per_page=PERMISSIONS_PAGE_SIZE),
                "roles",
                "total_number",
            ):
                self._store_permission(item, kind="policy", custom=True)
        except Exception as error:
            self._fail("custom_policies", error)

    def _store_permission(self, item, kind: str, custom: bool) -> Optional["Permission"]:
        permission_id = _str(getattr(item, "id", None))
        if not permission_id:
            return None
        policy = getattr(item, "policy", None)
        statements = []
        for statement in _list(getattr(policy, "statement", None)):
            statements.append(
                PolicyStatement(
                    effect=_str(getattr(statement, "effect", None)) or "Allow",
                    actions=[a for a in _list(getattr(statement, "action", None)) if isinstance(a, str)],
                    resources=_flatten_resources(getattr(statement, "resource", None)),
                    has_condition=bool(getattr(statement, "condition", None)),
                )
            )
        permission = Permission(
            id=permission_id,
            name=_str(getattr(item, "name", None)) or permission_id,
            display_name=_str(getattr(item, "display_name", None)),
            kind=kind,
            custom=custom,
            statements=statements,
        )
        self.permissions[permission_id] = permission
        return permission

    def _list_role_assignments(self):
        """Read every authorization record of the account (50 records per page)."""
        if not self.client:
            return
        logger.info(f"IAM - Listing Role Assignments in {self.region}...")
        from huaweicloudsdkiam.v3 import ShowDomainRoleAssignmentsRequest

        # Global-service, all-project, project-specific and enterprise project grants
        # are separate query scopes in the API.
        scopes = [
            ("domain", {"scope": "domain", "is_inherited": False}, True),
            ("all_projects", {"scope": "domain", "is_inherited": True}, True),
            ("project", {"scope": "project"}, True),
            ("enterprise_project", {"scope": "enterprise_project"}, False),
        ]
        seen: Set[tuple] = set()
        for label, filters, required in scopes:
            try:
                collected = 0
                for page in range(1, MAX_PAGES + 1):
                    before = len(seen)
                    response = self._api(
                        self.client.show_domain_role_assignments,
                        ShowDomainRoleAssignmentsRequest(
                            domain_id=self.domain_id,
                            page=page,
                            per_page=ASSIGNMENTS_PAGE_SIZE,
                            **filters,
                        ),
                    )
                    items = _list(getattr(response, "role_assignments", None)) if response else []
                    for item in items:
                        assignment = self._parse_assignment(item, label)
                        if assignment is None:
                            continue
                        key = (assignment.subject_type, assignment.subject_id, assignment.role_id, assignment.scope_type, assignment.scope_id)
                        if key not in seen:
                            seen.add(key)
                            self.role_assignments.append(assignment)
                    collected += len(items)
                    total = getattr(response, "total_num", None) if response else None
                    # Stop when nothing new came back (also covers an API that ignores
                    # the page number) or when the reported total has been read.
                    if len(seen) == before or (isinstance(total, int) and collected >= total):
                        break
            except Exception as error:
                if required:
                    self._fail("role_assignments", error)
                else:
                    self.enterprise_project_assignments_complete = False
                    logger.warning(f"IAM - {label} role assignments not available: {error}")

    @staticmethod
    def _parse_assignment(item, scope_label: str) -> Optional["RoleAssignment"]:
        role_id = _str(getattr(getattr(item, "role", None), "id", None))
        subject_type, subject_id = "", ""
        for candidate in ("user", "group", "agency"):
            subject_id = _str(getattr(getattr(item, candidate, None), "id", None))
            if subject_id:
                subject_type = candidate
                break
        if not role_id or not subject_id:
            return None
        scope = getattr(item, "scope", None)
        scope_type, scope_id = scope_label, ""
        for candidate in ("project", "domain", "enterprise_project"):
            found = _str(getattr(getattr(scope, candidate, None), "id", None))
            if found:
                scope_type, scope_id = candidate, found
                break
        return RoleAssignment(
            subject_type=subject_type,
            subject_id=subject_id,
            role_id=role_id,
            scope_type=scope_type,
            scope_id=scope_id,
            inherited=bool(getattr(item, "is_inherited", False)),
        )

    def _resolve_assigned_permissions(self):
        """Look up the permissions in use that the role and custom policy lists did not contain."""
        missing = sorted({a.role_id for a in self.role_assignments} - set(self.permissions))
        if missing:
            self.__threading_call__(self._show_permission, missing)

    def _show_permission(self, role_id: str):
        try:
            from huaweicloudsdkiam.v3 import KeystoneShowPermissionRequest

            response = self._api(
                self.client.keystone_show_permission, KeystoneShowPermissionRequest(role_id=role_id)
            )
            item = getattr(response, "role", None) if response else None
            if item is not None:
                fine_grained = _str(getattr(item, "flag", None)) == "fine_grained"
                self._store_permission(item, kind="policy" if fine_grained else "role", custom=False)
                return
        except Exception as error:
            logger.error(f"IAM - permission {role_id} -- {error.__class__.__name__}: {error}")
        # Keep the id so the record is still reported (the name is unknown).
        self.permissions[role_id] = Permission(id=role_id, name=role_id, kind="unknown")

    # ------------------------------------------------------------------ #
    # Lookups used by the checks
    # ------------------------------------------------------------------ #
    @property
    def regular_users(self) -> List["IAMUser"]:
        """IAM users, without the account (root) user."""
        return [u for u in self.users if not u.is_root and u.id != self.root_user_id]

    def permission_of(self, role_id: str) -> "Permission":
        return self.permissions.get(role_id) or Permission(id=role_id, name=role_id, kind="unknown")

    def assignments_of(self, subject_type: str, subject_id: str) -> List["RoleAssignment"]:
        return [
            a for a in self.role_assignments
            if a.subject_type == subject_type and a.subject_id == subject_id
        ]

    def groups_of_user(self, user_id: str) -> List["Group"]:
        return [g for g in self.groups if user_id in g.member_ids]

    def is_admin_permission(self, permission: "Permission") -> bool:
        names = self.config_list("iam_admin_permissions")
        if any(matches(n, permission.name, permission.display_name) for n in names):
            return True
        return permission.grants_everything

    def principal_names(self, subject_type: str) -> Dict[str, List[str]]:
        """Map principal id -> [names] for users, groups or agencies."""
        if subject_type == "user":
            return {u.id: [u.name] for u in self.users}
        if subject_type == "group":
            return {g.id: [g.name] for g in self.groups}
        return {a.id: [a.name] for a in self.agencies}


def _flatten_resources(value) -> List[str]:
    """Statement resources can be a string, a list or a mapping; return a flat list of strings."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        flat: List[str] = []
        for item in value:
            flat.extend(_flatten_resources(item))
        return flat
    if isinstance(value, dict):
        flat = []
        for item in value.values():
            flat.extend(_flatten_resources(item))
        return flat
    return []


# --------------------------------------------------------------------------- #
# Models
# --------------------------------------------------------------------------- #
class PasswordPolicy(HuaweiCloudBaseModel):
    """IAM Password Policy model."""

    minimum_password_length: int = 0
    maximum_password_length: int = 0
    minimum_password_age: int = 0
    password_validity_period: int = 0
    password_char_combination: int = 0
    maximum_consecutive_identical_chars: int = 0
    number_of_recent_passwords_disallowed: int = 0
    password_not_username_or_invert: bool = False


class LoginPolicy(HuaweiCloudBaseModel):
    """IAM login authentication policy (account lockout, session timeout)."""

    account_validity_period: int = 0
    login_failed_times: int = 0
    lockout_duration: int = 0
    period_with_login_failures: int = 0
    session_timeout: int = 0
    show_recent_login_info: bool = False


class AclPolicy(HuaweiCloudBaseModel):
    """Allowed addresses of the console or API access control policy."""

    address_netmasks: List[str] = []
    ip_ranges: List[str] = []
    vpc_endpoints: List[str] = []

    @property
    def allows_all_addresses(self) -> bool:
        if any(_is_open_netmask(n) for n in self.address_netmasks):
            return True
        for ip_range in self.ip_ranges:
            start, _, end = ip_range.partition("-")
            if end and _is_open_range(start, end):
                return True
        return False

    @property
    def is_restricted(self) -> bool:
        has_entries = bool(self.address_netmasks or self.ip_ranges or self.vpc_endpoints)
        return has_entries and not self.allows_all_addresses


class ProtectPolicy(HuaweiCloudBaseModel):
    """Operation protection and user self-service settings of the account."""

    operation_protection: bool = False
    # Whether IAM users may manage their own access keys (None when not returned).
    manage_accesskey: Optional[bool] = None
    verification_method: str = ""


class AccessKey(HuaweiCloudBaseModel):
    """A permanent access key (AK) of a user."""

    # The access key id is a credential identifier; it is masked in finding output.
    sensitive_fields: ClassVar[Tuple[str, ...]] = ("access",)

    access: str = ""
    status: str = ""
    create_time: Optional[str] = None
    description: str = ""

    @property
    def is_active(self) -> bool:
        return self.status == "active"

    @property
    def masked(self) -> str:
        return mask_access_key(self.access)


class IAMUser(HuaweiCloudBaseModel):
    """IAM User model."""

    id: str
    name: str
    enabled: bool = True
    password_expires_at: Optional[str] = None
    # default (console + programmatic), console or programmatic.
    access_mode: str = ""
    is_root: bool = False
    pwd_create_time: Optional[str] = None
    create_time: Optional[str] = None
    last_login_time: Optional[str] = None
    details_loaded: bool = False
    # None means the access keys could not be read.
    access_keys: Optional[List[AccessKey]] = None

    @property
    def has_console_access(self) -> bool:
        return self.access_mode in ("", "default", "console")

    @property
    def active_access_keys(self) -> List[AccessKey]:
        return [k for k in (self.access_keys or []) if k.is_active]


class MFADevice(HuaweiCloudBaseModel):
    """IAM MFA Device model."""

    serial_number: str
    user_id: str


class LoginProtect(HuaweiCloudBaseModel):
    """Login protection (second verification at sign-in) of one user."""

    user_id: str
    enabled: bool = False
    verification_method: str = ""


class OperationProtection(HuaweiCloudBaseModel):
    """IAM account operation protection model."""

    account_id: str = ""
    enabled: bool = False


class Group(HuaweiCloudBaseModel):
    """IAM user group."""

    id: str
    name: str
    description: str = ""
    member_ids: List[str] = []
    members_loaded: bool = False


class Agency(HuaweiCloudBaseModel):
    """IAM agency (delegation)."""

    id: str
    name: str
    trust_domain_name: str = ""
    description: str = ""


class PolicyStatement(HuaweiCloudBaseModel):
    """One statement of a permission (policy) document."""

    effect: str = "Allow"
    actions: List[str] = []
    resources: List[str] = []
    has_condition: bool = False

    @property
    def is_allow(self) -> bool:
        return self.effect.lower() == "allow"

    @property
    def resource_is_unrestricted(self) -> bool:
        if not self.resources:
            return True
        return any(
            r.strip() == "*" or set(r.strip().split(":")) == {"*"} for r in self.resources
        )

    @property
    def grants_all_actions(self) -> bool:
        return any(a.strip().lower() in ALL_ACTION_WILDCARDS for a in self.actions)

    @property
    def service_wildcards(self) -> List[str]:
        """Services for which every action is granted (``ecs:*:*``)."""
        return [
            a.strip().lower().split(":")[0]
            for a in self.actions
            if SERVICE_WILDCARD.match(a.strip().lower())
        ]


class Permission(HuaweiCloudBaseModel):
    """A system role, system policy or custom policy."""

    id: str
    name: str
    display_name: str = ""
    # role (coarse-grained), policy (fine-grained or custom) or unknown.
    kind: str = "unknown"
    custom: bool = False
    statements: List[PolicyStatement] = []

    @property
    def label(self) -> str:
        return self.display_name or self.name

    @property
    def grants_everything(self) -> bool:
        return any(
            s.is_allow and s.grants_all_actions and s.resource_is_unrestricted
            for s in self.statements
        )

    def is_named(self, wanted: str) -> bool:
        return matches(wanted, self.id, self.name, self.display_name)


class RoleAssignment(HuaweiCloudBaseModel):
    """An authorization record: a permission granted to a user, group or agency."""

    subject_type: str  # user | group | agency
    subject_id: str
    role_id: str
    scope_type: str = ""  # domain | project | enterprise_project
    scope_id: str = ""
    inherited: bool = False
