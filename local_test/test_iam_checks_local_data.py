"""
Run every IAM check against the local cloud (no network, no credentials).

    pytest local_test/test_iam_checks_local_data.py -v

The check classes and iam_service.py are the real, unchanged ones. Only the
Huawei Cloud client is replaced by local_test/iam_local_cloud.py.
"""
import json
from unittest import mock

import huaweicloudsdkiam.v3.model as sdk
import pytest
import yaml

from huaweicloud_compliance.config.config import (
    load_service_audit_config,
    service_audit_config_directory,
)
from huaweicloud_compliance.providers.huaweicloud.services.iam import iam_service
from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_service import (
    IAM_CONFIG_DEFAULTS,
)
from local_test.iam_local_cloud import (
    ACCOUNT_ID,
    HERE,
    IAM_DIR,
    LocalApiError,
    LocalCloud,
    build_model,
    discover_iam_check_ids,
    run_check,
)

EXPECTED = {
    k: v
    for k, v in json.loads((HERE / "expected_iam_results.json").read_text(encoding="utf-8")).items()
    if not k.startswith("_")
}
CHECK_IDS = discover_iam_check_ids()
DENIED = LocalApiError("access denied", 403, "IAM.0003")


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr(iam_service, "THROTTLE_BACKOFF_SECONDS", 0)


@pytest.fixture(scope="module")
def cloud():
    return LocalCloud()


@pytest.fixture(scope="module")
def cloud_paged():
    """Same data, but the local API returns at most 2 items per page."""
    return LocalCloud(page_cap=2)


def statuses(findings):
    result = {f.resource_id: f.status for f in findings}
    assert len(result) == len(findings), "a check returned two findings for the same resource"
    return result


def result_of(check_id, **cloud_args):
    return statuses(run_check(check_id, LocalCloud(**cloud_args).iam))


# ------------------------------------------------------------------ base scenario
@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_check_results_match_expected(check_id, cloud):
    assert check_id in EXPECTED, f"Add expected results for {check_id} to expected_iam_results.json"
    assert statuses(run_check(check_id, cloud.iam)) == EXPECTED[check_id]


@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_results_do_not_change_when_api_is_paginated(check_id, cloud_paged):
    assert statuses(run_check(check_id, cloud_paged.iam)) == EXPECTED[check_id]


@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_findings_have_region_arn_and_text(check_id, cloud):
    findings = run_check(check_id, cloud.iam)
    assert findings
    for f in findings:
        assert f.region == "ap-southeast-1"
        assert f.resource_arn.startswith(f"HUAWEICLOUD::IAM::{ACCOUNT_ID}:")
        assert f.status in ("PASS", "FAIL", "MANUAL")
        assert f.status_extended


def test_check_folders_and_expectations_agree():
    assert set(EXPECTED) == set(CHECK_IDS), "expected_iam_results.json and the check folders differ"


# ------------------------------------------------------------------ the Huawei baseline list
BASELINE = {f"HC.IAM.{n:03d}" for n in range(1, 25)}
EXISTING_CHECK_FOR = {
    "HC.IAM.006": "iam_password_policy_reuse_prevention",
    "HC.IAM.008": "iam_password_policy_minimum_age",
}


def test_every_baseline_rule_has_a_check():
    covered = {}
    for check_id in CHECK_IDS:
        notes = json.loads((IAM_DIR / check_id / f"{check_id}.metadata.json").read_text())["Notes"]
        for rule in BASELINE:
            if f"Huawei baseline rule {rule}." in notes:
                covered[rule] = check_id
    covered.update(EXISTING_CHECK_FOR)
    assert set(covered) == BASELINE, f"missing: {sorted(BASELINE - set(covered))}"
    assert set(EXISTING_CHECK_FOR.values()) <= set(CHECK_IDS)


# ------------------------------------------------------------------ service (local API -> service models)
def test_service_collects_every_dataset(cloud):
    iam = cloud.iam
    assert len(iam.users) == 7 and len(iam.groups) == 5 and len(iam.agencies) == 3
    assert len(iam.role_assignments) == 9
    assert iam.unavailable == {"group_members"}  # the one group with an unreadable member list
    assert {p.name for p in iam.permissions.values() if p.custom} == {
        "custom_wildcard", "custom_ecs_all", "custom_obs_read", "custom_ecs_scoped", "custom_deny_all", "custom_no_resource",
    }
    kinds = {p.display_name: p.kind for p in iam.permissions.values()}
    assert kinds["Tenant Guest"] == "role" and kinds["OBS Administrator"] == "policy"
    assert iam.password_policy.minimum_password_length == 8
    assert iam.protect_policy.manage_accesskey is True


def test_root_user_is_detected_from_the_calling_credentials(cloud):
    assert (cloud.iam.root_user_id, cloud.iam.root_user_source) == ("root-0001", "caller")
    assert [k.status for k in cloud.iam.root_access_keys] == ["active"]
    assert "root-0001" not in {u.id for u in cloud.iam.regular_users}


def test_root_user_is_found_in_the_user_list_when_the_caller_is_not_root():
    def add_root(data):
        data["users"].append({"id": "root-0001", "name": "account-owner", "enabled": True, "access_mode": "default"})

    iam = LocalCloud(mutate=add_root, caller_user_id="u-alice").iam
    assert (iam.root_user_id, iam.root_user_source) == ("root-0001", "user-list")
    assert "root-0001" not in {u.id for u in iam.regular_users}
    findings = run_check("iam_user_single_active_access_key", iam)
    assert "root-0001" not in {f.resource_id for f in findings}


def test_root_user_can_be_set_in_the_audit_config():
    iam = LocalCloud(caller_user_id="u-alice", audit_config={"iam_root_user_id": "root-0001"}).iam
    assert (iam.root_user_id, iam.root_user_source) == ("root-0001", "config")
    assert statuses(run_check("iam_root_access_key_disabled", iam)) == {f"{ACCOUNT_ID}-root-user": "FAIL"}


def test_requests_respect_the_limits_of_the_real_api():
    client = LocalCloud(page_cap=None).client
    calls = client.calls
    assert {c["method"] for c in calls} >= {
        "show_domain_password_policy", "show_domain_role_assignments", "list_agencies",
        "keystone_list_permissions", "list_custom_policies", "keystone_show_permission",
    }
    scopes = {(c["scope"], c["is_inherited"]) for c in calls if c["method"] == "show_domain_role_assignments"}
    assert scopes == {("domain", False), ("domain", True), ("project", None), ("enterprise_project", None)}
    # only roles that no list returned are looked up one by one (system policies)
    looked_up = {c["role_id"] for c in calls if c["method"] == "keystone_show_permission"}
    assert looked_up == {"p-ecs-common", "p-readonlyaccess", "p-obs-admin"}


def test_the_local_api_rejects_what_the_real_api_rejects():
    client = LocalCloud().client
    with pytest.raises(LocalApiError):
        client.show_domain_password_policy(sdk.ShowDomainPasswordPolicyRequest())  # no domain_id
    with pytest.raises(LocalApiError):
        client.show_domain_role_assignments(
            sdk.ShowDomainRoleAssignmentsRequest(domain_id="d", scope="domain", page=1, per_page=100))  # max is 50
    with pytest.raises(LocalApiError):
        client.list_agencies(sdk.ListAgenciesRequest(domain_id="d", page=1))  # page needs per_page


def test_api_pagination_really_uses_several_pages(cloud_paged):
    calls = cloud_paged.client.calls
    assert sum(c["method"] == "show_domain_role_assignments" and c["scope"] == "domain" and c["is_inherited"] is False
               for c in calls) == 2  # 4 records, 2 per page
    assert sum(c["method"] == "list_agencies" for c in calls) == 3  # 3 agencies: 2 + 1 + the empty last page check


def test_a_throttled_call_is_retried():
    cloud = LocalCloud(throttle_once={"keystone_list_users", "show_domain_login_policy"})
    assert len(cloud.iam.users) == 7 and cloud.iam.login_policy is not None
    assert cloud.iam.unavailable == {"group_members"}


def test_access_keys_are_masked_in_findings(cloud):
    finding = next(f for f in run_check("iam_user_access_key_rotated", cloud.iam) if f.resource_id == "u-alice")
    assert "ALICEAK00000000OLD2" not in json.dumps(finding.resource)
    assert "ALIC****OLD2" in finding.status_extended
    assert all(k["access"] == "REDACTED" for k in finding.resource["access_keys"])


def test_local_data_rejects_fields_the_sdk_does_not_have():
    with pytest.raises(ValueError, match="not_a_real_field"):
        build_model(sdk.KeystoneListUsersResult, {"id": "x", "not_a_real_field": 1})
    with pytest.raises(ValueError, match="bogus"):
        build_model(sdk.RoleAssignmentBody, {"user": {"id": "u", "bogus": 1}})


# ------------------------------------------------------------------ data that cannot be read -> MANUAL, never a wrong verdict
def test_unreadable_authorization_records_give_manual_not_pass():
    cloud_args = {"fail": {"show_domain_role_assignments": DENIED}}
    iam = LocalCloud(**cloud_args).iam
    assert "role_assignments" in iam.unavailable
    for check_id in ("iam_user_no_administrator_permissions", "iam_user_permissions_via_groups",
                     "iam_group_necessary_permissions", "iam_agency_specified_policies_bound",
                     "iam_policy_attached_to_intended_principals", "iam_role_attached_to_intended_principals"):
        result = statuses(run_check(check_id, iam))
        assert set(result.values()) == {"MANUAL"}, check_id


def test_unreadable_password_policy_gives_manual_and_no_false_fail():
    iam = LocalCloud(fail={"show_domain_password_policy": DENIED}).iam
    assert iam.password_policy is None
    assert set(statuses(run_check("iam_password_policy_minimum_length", iam)).values()) == {"MANUAL"}
    assert set(statuses(run_check("iam_password_policy_strength", iam)).values()) == {"MANUAL"}
    # the older password checks used to report FAIL on an unread policy (all values 0); now they stay silent
    assert run_check("iam_account_password_policy", iam) == []


def test_unreadable_enterprise_project_grants_are_not_fatal():
    iam = LocalCloud(fail={"show_domain_role_assignments:enterprise_project": DENIED}).iam
    assert "role_assignments" not in iam.unavailable and iam.enterprise_project_assignments_complete is False
    assert statuses(run_check("iam_user_permissions_via_groups", iam))["u-gina"] == "PASS"  # only grant was in that scope


def test_other_settings_unreadable_give_manual():
    iam = LocalCloud(fail={"show_domain_login_policy": DENIED, "show_domain_api_acl_policy": DENIED,
                           "show_domain_protect_policy": DENIED, "list_user_login_protects": DENIED,
                           "list_custom_policies": DENIED}).iam
    assert statuses(run_check("iam_login_policy_configured", iam)) == {f"{ACCOUNT_ID}-login-policy": "MANUAL"}
    assert statuses(run_check("iam_acl_policy_configured", iam)) == {f"{ACCOUNT_ID}-console-acl": "PASS", f"{ACCOUNT_ID}-api-acl": "MANUAL"}
    assert statuses(run_check("iam_operation_protection_enabled", iam)) == {f"{ACCOUNT_ID}-operation-protection": "MANUAL"}
    assert statuses(run_check("iam_access_key_management_enabled", iam)) == {f"{ACCOUNT_ID}-access-key-management": "MANUAL"}
    assert statuses(run_check("iam_user_login_protection_enabled", iam)) == {f"{ACCOUNT_ID}-login-protection": "MANUAL"}
    assert statuses(run_check("iam_policy_no_full_wildcard", iam)) == {f"{ACCOUNT_ID}-custom-policies": "MANUAL"}
    assert statuses(run_check("iam_policy_least_privilege", iam)) == {f"{ACCOUNT_ID}-custom-policies": "MANUAL"}


def test_root_cannot_be_identified_gives_manual():
    for check_id in ("iam_root_access_key_disabled", "iam_root_mfa_enabled"):
        assert statuses(run_check(check_id, LocalCloud(caller_user_id="u-alice").iam)) == {f"{ACCOUNT_ID}-root-user": "MANUAL"}


def test_one_user_with_unreadable_access_keys_does_not_hide_the_others(cloud):
    assert statuses(run_check("iam_user_single_active_access_key", cloud.iam))["u-erin"] == "MANUAL"
    assert statuses(run_check("iam_user_single_active_access_key", cloud.iam))["u-alice"] == "FAIL"


# ------------------------------------------------------------------ scenario variants: the other outcome of each check
def _set(path, value):
    def apply(data):
        node = data
        for part in path[:-1]:
            node = node[part]
        node[path[-1]] = value
    return apply


def _all(*changes):
    def apply(data):
        for change in changes:
            change(data)
    return apply


ROOT = f"{ACCOUNT_ID}-root-user"
PWD = f"{ACCOUNT_ID}-password-policy"
VARIANTS = [
    ("root hardened: key disabled and MFA device bound", "iam_root_access_key_disabled",
     {"mutate": _set(["access_keys", "root-0001", 0, "status"], "inactive")}, {ROOT: "PASS"}),
    ("root hardened: MFA device bound", "iam_root_mfa_enabled",
     {"mutate": _all(_set(["root_login_protect", "enabled"], False),
                     lambda d: d["mfa_devices"].append({"serial_number": "mfa-root", "user_id": "root-0001"}))}, {ROOT: "PASS"}),
    ("root weak: no key at all passes, no MFA fails", "iam_root_access_key_disabled",
     {"mutate": _set(["access_keys", "root-0001"], [])}, {ROOT: "PASS"}),
    ("root weak: login protection by SMS is not MFA", "iam_root_mfa_enabled",
     {"mutate": _set(["root_login_protect", "verification_method"], "mobile")}, {ROOT: "FAIL"}),
    ("root weak: login protection off", "iam_root_mfa_enabled",
     {"mutate": _set(["root_login_protect", "enabled"], False)}, {ROOT: "FAIL"}),
    ("strong password policy", "iam_password_policy_strength",
     {"mutate": _all(_set(["password_policy", "password_char_combination"], 4),
                     _set(["password_policy", "maximum_consecutive_identical_chars"], 2),
                     _set(["password_policy", "password_not_username_or_invert"], True))}, {PWD: "PASS"}),
    ("short password policy", "iam_password_policy_minimum_length",
     {"mutate": _set(["password_policy", "minimum_password_length"], 6)}, {PWD: "FAIL"}),
    ("minimum length is configurable", "iam_password_policy_minimum_length",
     {"audit_config": {"iam_password_min_length": 10}}, {PWD: "FAIL"}),
    ("operation protection off", "iam_operation_protection_enabled",
     {"mutate": _set(["protect_policy", "operation_protection"], False)}, {f"{ACCOUNT_ID}-operation-protection": "FAIL"}),
    ("access key management off", "iam_access_key_management_enabled",
     {"mutate": _set(["protect_policy", "allow_user", "manage_accesskey"], False)}, {f"{ACCOUNT_ID}-access-key-management": "FAIL"}),
    ("access key management expected off", "iam_access_key_management_enabled",
     {"mutate": _set(["protect_policy", "allow_user", "manage_accesskey"], False),
      "audit_config": {"iam_access_key_management_expected": False}}, {f"{ACCOUNT_ID}-access-key-management": "PASS"}),
    ("login policy with a short session", "iam_login_policy_configured",
     {"mutate": _set(["login_policy", "session_timeout"], 30)}, {f"{ACCOUNT_ID}-login-policy": "PASS"}),
    ("session timeout limit is configurable", "iam_login_policy_configured",
     {"audit_config": {"iam_login_policy_max_session_timeout_minutes": 180}}, {f"{ACCOUNT_ID}-login-policy": "PASS"}),
    ("lockout switched off", "iam_login_policy_configured",
     {"mutate": _all(_set(["login_policy", "session_timeout"], 30), _set(["login_policy", "login_failed_times"], 0))},
     {f"{ACCOUNT_ID}-login-policy": "FAIL"}),
    ("only the console ACL is evaluated", "iam_acl_policy_configured",
     {"audit_config": {"iam_acl_types": ["console"]}}, {f"{ACCOUNT_ID}-console-acl": "PASS"}),
    ("an IP range that covers every address is open", "iam_acl_policy_configured",
     {"mutate": _all(_set(["console_acl_policy", "allow_address_netmasks"], []),
                     _set(["console_acl_policy", "allow_ip_ranges"], [{"ip_range": "0.0.0.0-255.255.255.255"}])),
      "audit_config": {"iam_acl_types": ["console"]}}, {f"{ACCOUNT_ID}-console-acl": "FAIL"}),
    ("no ACL entries at all is not configured", "iam_acl_policy_configured",
     {"mutate": _all(_set(["console_acl_policy", "allow_address_netmasks"], [])),
      "audit_config": {"iam_acl_types": ["console"]}}, {f"{ACCOUNT_ID}-console-acl": "FAIL"}),
    ("a VPC endpoint is a restriction", "iam_acl_policy_configured",
     {"mutate": _set(["api_acl_policy", "allow_address_netmasks"], [{"address_netmask": "10.0.0.0/8"}]),
      "audit_config": {"iam_acl_types": ["api"]}}, {f"{ACCOUNT_ID}-api-acl": "PASS"}),
    ("all group member lists readable: users without admin pass", "iam_user_no_administrator_permissions",
     {"mutate": _set(["group_member_errors"], [])},
     {"u-alice": "FAIL", "u-bob": "PASS", "u-carol": "PASS", "u-dave": "PASS", "u-erin": "PASS", "u-frank": "PASS", "u-gina": "FAIL"}),
    ("a wildcard permission is admin even if not listed", "iam_user_no_administrator_permissions",
     {"mutate": _set(["group_member_errors"], []), "audit_config": {"iam_admin_permissions": ["nothing-matches"]}},
     {"u-alice": "FAIL", "u-bob": "PASS", "u-carol": "PASS", "u-dave": "PASS", "u-erin": "PASS", "u-frank": "PASS", "u-gina": "FAIL"}),
    ("a named permission is admin", "iam_user_no_administrator_permissions",
     {"mutate": _set(["group_member_errors"], []), "audit_config": {"iam_admin_permissions": ["OBS Administrator"]}},
     {"u-alice": "FAIL", "u-bob": "FAIL", "u-carol": "FAIL", "u-dave": "PASS", "u-erin": "PASS", "u-frank": "FAIL", "u-gina": "FAIL"}),
    ("password age limit is configurable", "iam_user_password_age",
     {"audit_config": {"iam_password_max_age_days": 400}}, {"u-alice": "PASS", "u-bob": "PASS", "u-erin": "PASS", "u-frank": "MANUAL", "u-gina": "PASS"}),
    ("a password without a change time falls back to the creation time", "iam_user_password_age",
     {"mutate": _set(["user_details", "u-frank", "create_time"], "2026-10-01T00:00:00Z")},
     {"u-alice": "PASS", "u-bob": "FAIL", "u-erin": "PASS", "u-frank": "PASS", "u-gina": "PASS"}),
    ("invalid inputs fall back to the default", "iam_user_password_age",
     {"audit_config": {"iam_password_max_age_days": "soon"}}, {"u-alice": "PASS", "u-bob": "FAIL", "u-erin": "PASS", "u-frank": "MANUAL", "u-gina": "PASS"}),
    ("key age limit is configurable (short)", "iam_user_access_key_rotated",
     {"audit_config": {"iam_access_key_max_age_days": 5}}, {"u-alice": "FAIL", "u-carol": "FAIL", "u-erin": "MANUAL"}),
    ("key age limit is configurable (long)", "iam_user_access_key_rotated",
     {"audit_config": {"iam_access_key_max_age_days": 365}}, {"u-alice": "PASS", "u-carol": "PASS", "u-erin": "MANUAL"}),
    ("allowed wildcard services", "iam_policy_least_privilege",
     {"audit_config": {"iam_least_privilege_allowed_wildcard_services": ["ecs"]}},
     {"cp-deny-all": "PASS", "cp-ecs-all": "PASS", "cp-ecs-scoped": "PASS", "cp-no-resource": "FAIL", "cp-obs-read": "PASS", "cp-wildcard": "FAIL"}),
    ("no custom policies: nothing to report", "iam_policy_no_full_wildcard",
     {"mutate": _set(["custom_policies"], [])}, {}),
    ("no rules: attachments are MANUAL", "iam_role_attached_to_intended_principals",
     {"use_local_audit_config": False}, {f"{ACCOUNT_ID}-role-attachments": "MANUAL"}),
    ("no rules: policy attachments are MANUAL", "iam_policy_attached_to_intended_principals",
     {"use_local_audit_config": False}, {f"{ACCOUNT_ID}-policy-attachments": "MANUAL"}),
    ("no rules: agency permissions are MANUAL", "iam_agency_specified_policies_bound",
     {"use_local_audit_config": False}, {f"{ACCOUNT_ID}-agency-permissions": "MANUAL"}),
    ("no rules: groups only need one permission", "iam_group_necessary_permissions",
     {"use_local_audit_config": False},
     {"g-admins": "PASS", "g-developers": "PASS", "g-readonly": "PASS", "g-empty": "FAIL", "g-members-error": "FAIL"}),
    ("a role rule that matches by glob and is satisfied", "iam_role_attached_to_intended_principals",
     {"use_local_audit_config": False,
      "audit_config": {"iam_role_intended_attachments": [{"permission": "Tenant *", "groups": ["admins", "readonly-*"], "users": ["gina"]}]}},
     {"Tenant *": "PASS"}),
    ("a rule for a permission nobody has and nobody should have passes", "iam_policy_attached_to_intended_principals",
     {"use_local_audit_config": False,
      "audit_config": {"iam_policy_intended_attachments": [{"permission": "No Such Policy"}]}}, {"No Such Policy": "PASS"}),
    ("a rule naming principals for a permission nobody has fails", "iam_policy_attached_to_intended_principals",
     {"use_local_audit_config": False,
      "audit_config": {"iam_policy_intended_attachments": [{"permission": "No Such Policy", "groups": ["developers"]}]}}, {"No Such Policy": "FAIL"}),
    ("a policy rule never matches a system role", "iam_policy_attached_to_intended_principals",
     {"use_local_audit_config": False,
      "audit_config": {"iam_policy_intended_attachments": [{"permission": "Tenant Administrator", "groups": ["admins"]}]}},
     {"Tenant Administrator": "FAIL"}),
    ("a permission is matched by id", "iam_group_necessary_permissions",
     {"audit_config": {"iam_group_required_permissions": [{"group": "readonly-users", "permissions": ["r-readonly", "p-readonlyaccess"]}]}},
     {"g-admins": "PASS", "g-developers": "PASS", "g-readonly": "FAIL", "g-empty": "FAIL", "g-members-error": "FAIL"}),
    ("an agency rule matched by glob and satisfied", "iam_agency_specified_policies_bound",
     {"use_local_audit_config": False,
      "audit_config": {"iam_agency_required_permissions": [{"agency": "*audit*", "permissions": ["readonly_access"]}]}},
     {"ag-audit": "PASS"}),
    ("every group has users and permissions", "iam_group_has_users",
     {"mutate": _all(lambda d: d["groups"].__delitem__(slice(3, 5)), _set(["group_member_errors"], []))},
     {"g-admins": "PASS", "g-developers": "PASS", "g-readonly": "PASS"}),
    ("a key that is not active does not count for rotation", "iam_user_access_key_rotated",
     {"mutate": _set(["access_keys", "u-alice"], [{"user_id": "", "access": "ALICEAK00000000NEW1", "status": "inactive", "create_time": "2020-01-01T00:00:00Z"}])},
     {"u-carol": "PASS", "u-erin": "MANUAL"}),
    # the IAM checks that existed before (CIS), covered with the opposite outcome
    ("CIS: 14 characters", "iam_account_password_policy",
     {"mutate": _set(["password_policy", "minimum_password_length"], 14)}, {PWD: "PASS"}),
    ("CIS: 3 character types", "iam_password_policy_char_combination",
     {"mutate": _set(["password_policy", "password_char_combination"], 3)}, {PWD: "PASS"}),
    ("CIS: passwords never expire", "iam_password_policy_expires_passwords",
     {"mutate": _set(["password_policy", "password_validity_period"], 0)}, {PWD: "FAIL"}),
    ("CIS: minimum password age set", "iam_password_policy_minimum_age",
     {"mutate": _set(["password_policy", "minimum_password_age"], 1)}, {PWD: "PASS"}),
    ("CIS: only 1 password remembered", "iam_password_policy_reuse_prevention",
     {"mutate": _set(["password_policy", "number_of_recent_passwords_disallowed"], 1)}, {PWD: "FAIL"}),
    ("CIS: operation protection off", "iam_root_hardware_mfa_enabled",
     {"mutate": _set(["protect_policy", "operation_protection"], False)}, {f"{ACCOUNT_ID}-operation-protection": "FAIL"}),
    # boundaries: the clock is 2026-11-08, so 2026-08-10 is exactly 90 days and 2026-05-12 exactly 180 days ago
    ("a key exactly at the limit passes", "iam_user_access_key_rotated",
     {"mutate": _set(["access_keys", "u-alice"], [{"user_id": "", "access": "ALICEAK00000000NEW1", "status": "active", "create_time": "2026-08-10T00:00:00Z"}])},
     {"u-alice": "PASS", "u-carol": "PASS", "u-erin": "MANUAL"}),
    ("a key one day over the limit fails", "iam_user_access_key_rotated",
     {"mutate": _set(["access_keys", "u-alice"], [{"user_id": "", "access": "ALICEAK00000000NEW1", "status": "active", "create_time": "2026-08-09T00:00:00Z"}])},
     {"u-alice": "FAIL", "u-carol": "PASS", "u-erin": "MANUAL"}),
    ("a password exactly at the limit passes", "iam_user_password_age",
     {"mutate": _set(["user_details", "u-bob", "pwd_create_time"], "2026-05-12T00:00:00Z")},
     {"u-alice": "PASS", "u-bob": "PASS", "u-erin": "PASS", "u-frank": "MANUAL", "u-gina": "PASS"}),
    ("a password one day over the limit fails", "iam_user_password_age",
     {"mutate": _set(["user_details", "u-bob", "pwd_create_time"], "2026-05-11T00:00:00Z")},
     {"u-alice": "PASS", "u-bob": "FAIL", "u-erin": "PASS", "u-frank": "MANUAL", "u-gina": "PASS"}),
    ("one active and one inactive key is a single active key", "iam_user_single_active_access_key",
     {"mutate": lambda d: d["access_keys"]["u-carol"].append({"user_id": "", "access": "CAROLAK0000000000002", "status": "inactive", "create_time": "2025-01-01T00:00:00Z"})},
     {"u-alice": "FAIL", "u-bob": "PASS", "u-carol": "PASS", "u-dave": "PASS", "u-erin": "MANUAL", "u-frank": "PASS", "u-gina": "PASS"}),
]


@pytest.mark.parametrize("name,check_id,cloud_args,expected", VARIANTS, ids=[v[0] for v in VARIANTS])
def test_scenario_variants(name, check_id, cloud_args, expected):
    assert result_of(check_id, **cloud_args) == expected


def test_every_check_is_proven_to_pass_and_to_fail():
    """Across the base scenario and the variants each check shows both a PASS and a FAIL."""
    seen = {c: set(EXPECTED[c].values()) for c in CHECK_IDS}
    for _, check_id, _, expected in VARIANTS:
        seen[check_id] |= set(expected.values())
    manual_only = {c for c in CHECK_IDS if not ({"PASS", "FAIL"} <= seen[c])}
    assert not manual_only, f"no PASS and FAIL scenario for: {sorted(manual_only)}"


# ------------------------------------------------------------------ audit config file (config/audit_config/iam.yaml)
def test_the_iam_audit_config_file_is_loaded_by_default():
    assert (service_audit_config_directory / "iam.yaml").is_file()
    config = LocalCloud(use_local_audit_config=False).iam.audit_config
    assert config["iam_password_min_length"] == 8 and config["iam_access_key_max_age_days"] == 90
    assert config["iam_acl_types"] == ["console", "api"]


def test_the_file_and_the_built_in_defaults_say_the_same():
    on_disk = load_service_audit_config("huaweicloud", "iam")
    assert set(on_disk) == set(IAM_CONFIG_DEFAULTS)
    assert on_disk == IAM_CONFIG_DEFAULTS


def test_every_input_in_the_file_is_documented():
    text = (service_audit_config_directory / "iam.yaml").read_text(encoding="utf-8")
    for name in IAM_CONFIG_DEFAULTS:
        assert f"\n  {name}:" in text, name
    yaml.safe_load(text)


def test_values_in_the_users_config_beat_the_iam_file():
    loader = "huaweicloud_compliance.providers.huaweicloud.services.iam.iam_service.load_service_audit_config"
    with mock.patch(loader, return_value={"iam_password_min_length": 12}):
        iam = LocalCloud(use_local_audit_config=False).iam
    assert statuses(run_check("iam_password_policy_minimum_length", iam))[PWD] == "FAIL"   # 8 < 12 from the file
    with mock.patch(loader, return_value={"iam_password_min_length": 12}):
        iam = LocalCloud(use_local_audit_config=False, audit_config={"iam_password_min_length": 8}).iam
    assert statuses(run_check("iam_password_policy_minimum_length", iam))[PWD] == "PASS"   # user config wins


def test_checks_still_work_when_there_is_no_iam_file():
    loader = "huaweicloud_compliance.providers.huaweicloud.services.iam.iam_service.load_service_audit_config"
    with mock.patch(loader, return_value={}):
        iam = LocalCloud(use_local_audit_config=False).iam
    assert statuses(run_check("iam_password_policy_minimum_length", iam))[PWD] == "PASS"
    assert statuses(run_check("iam_user_password_age", iam))["u-bob"] == "FAIL"
