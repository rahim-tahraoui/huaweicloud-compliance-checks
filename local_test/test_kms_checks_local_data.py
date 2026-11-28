"""
Run the KMS checks against the local cloud (no network, no credentials).

    pytest local_test/test_kms_checks_local_data.py -v

The check classes and kms_service.py are the real, unchanged ones. Only the Huawei
Cloud client is replaced by local_test/kms_local_cloud.py. It covers the two new
checks (algorithm, grants) and the two that existed for HC.DEW.002 and HC.DEW.008.
"""
import json
from unittest import mock

import huaweicloudsdkkms.v2.model as sdk
import pytest

from huaweicloud_compliance.config.config import (
    load_service_audit_config,
    service_audit_config_directory,
)
from huaweicloud_compliance.providers.huaweicloud.services.kms.kms_service import (
    KMS_CONFIG_DEFAULTS,
    rotation_applicable,
)
from local_test.kms_local_cloud import (
    ACCOUNT_ID,
    CHECK_IDS,
    HERE,
    NEW_CHECK_IDS,
    LocalApiError,
    LocalCloud,
    LocalKMSClient,
    build_model,
    run_check,
)

EXPECTED = {
    k: v
    for k, v in json.loads((HERE / "expected_kms_results.json").read_text(encoding="utf-8")).items()
    if not k.startswith("_")
}
A, B = "ap-southeast-1", "la-south-2"
DENIED = LocalApiError("access denied", 403, "KMS.0003")
ALGO, SHARED, ROTATION, PENDING = CHECK_IDS


@pytest.fixture(scope="module")
def cloud():
    return LocalCloud()


def statuses(findings):
    result = {f.resource_id: f.status for f in findings}
    assert len(result) == len(findings), "a check returned two findings for the same resource"
    return result


def result_of(check_id, **cloud_args):
    return statuses(run_check(check_id, LocalCloud(**cloud_args).kms))


# ------------------------------------------------------------------ base scenario
@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_check_results_match_expected(check_id, cloud):
    assert statuses(run_check(check_id, cloud.kms)) == EXPECTED[check_id]


@pytest.mark.parametrize("page_cap", [1, 2])
@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_results_do_not_change_when_api_is_paginated(check_id, page_cap):
    assert statuses(run_check(check_id, LocalCloud(page_cap=page_cap).kms)) == EXPECTED[check_id]


@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_findings_have_region_arn_and_text(check_id, cloud):
    findings = run_check(check_id, cloud.kms)
    assert findings
    for f in findings:
        assert f.region in (A, B)
        assert f.resource_arn.startswith(f"huaweicloud:kms:{f.region}:{ACCOUNT_ID}:key/")
        assert f.status in ("PASS", "FAIL", "MANUAL")
        assert f.status_extended


def test_new_checks_carry_their_baseline_rule():
    for check_id, rule in {"kms_key_algorithm_secure": "HC.DEW.006", "kms_key_not_shared_with_other_accounts": "HC.DEW.007",
                           "kms_key_rotation_enabled": "HC.DEW.002", "kms_key_not_pending_deletion": "HC.DEW.008"}.items():
        path = HERE.parent / "huaweicloud_compliance/providers/huaweicloud/services/kms" / check_id / f"{check_id}.metadata.json"
        assert f"Huawei baseline rule {rule}." in json.loads(path.read_text())["Notes"]
    assert set(NEW_CHECK_IDS) == {ALGO, SHARED}


# ------------------------------------------------------------------ service (local API -> service models)
def test_every_key_kind_is_listed_because_key_spec_all_is_sent(cloud):
    client = cloud.clients[A]
    assert set(client.key_specs_requested) == {"ALL"}
    assert {k.key_spec for k in cloud.kms.keys} == {"AES_256", "SM4", "RSA_2048", "RSA_4096", "EC_P256", "SM2"}
    assert len(cloud.kms.keys) == 13


def test_without_key_spec_the_real_api_only_returns_aes_256_keys(cloud):
    # what the service used to see before key_spec=ALL was sent
    from huaweicloudsdkkms.v2 import ListKeysRequest, ListKeysRequestBody
    response = cloud.clients[A].list_keys(ListKeysRequest(body=ListKeysRequestBody(limit="200")))
    assert {k.key_spec for k in response.key_details} == {"AES_256"} and len(response.key_details) == 7


def test_rotation_is_only_requested_for_keys_that_can_be_rotated(cloud):
    called = set(cloud.clients[A].rotation_calls)
    assert called == {"k-sym-rot", "k-sym-norot", "k-sm4", "k-grants-err", "k-rot-err"}
    assert {"k-rsa2048", "k-rsa4096", "k-ec256", "k-ext", "k-default", "k-pending"}.isdisjoint(called)


def test_grants_are_not_requested_for_default_or_pending_keys(cloud):
    called = set(cloud.clients[A].grant_calls)
    assert {"k-default", "k-pending"}.isdisjoint(called)
    assert {"k-sym-norot", "k-rsa2048", "k-rsa4096"} <= called


def test_grants_are_parsed(cloud):
    key = next(k for k in cloud.kms.keys if k.id == "k-sym-norot")
    assert [(g.grantee_principal, g.grantee_principal_type) for g in key.grants] == [("user-1", "user"), ("domain-1", "domain")]
    assert next(k for k in cloud.kms.keys if k.id == "k-grants-err").grants is None


def test_the_local_api_rejects_what_the_real_api_rejects():
    client = LocalCloud().clients[A]
    from huaweicloudsdkkms.v2 import (ListGrantsRequest, ListGrantsRequestBody, ListKeysRequest, ListKeysRequestBody,
                                      OperateKeyRequestBody, ShowKeyRotationStatusRequest)
    with pytest.raises(LocalApiError):
        client.list_keys(ListKeysRequest(body=ListKeysRequestBody(limit="5000", key_spec="ALL")))
    with pytest.raises(LocalApiError):
        client.list_keys(ListKeysRequest(body=ListKeysRequestBody(limit="10", marker="no-such-key", key_spec="ALL")))
    with pytest.raises(LocalApiError):
        client.show_key_rotation_status(ShowKeyRotationStatusRequest(body=OperateKeyRequestBody(key_id="k-rsa2048")))
    with pytest.raises(LocalApiError):
        client.list_grants(ListGrantsRequest(body=ListGrantsRequestBody(key_id="k-default", limit="100")))
    with pytest.raises(LocalApiError):
        client.list_grants(ListGrantsRequest(body=ListGrantsRequestBody(key_id="k-sym-rot", limit="500")))


def test_local_data_rejects_fields_the_sdk_does_not_have():
    with pytest.raises(ValueError, match="not_a_field"):
        build_model(sdk.KeyDetails, {"key_id": "x", "not_a_field": 1})
    with pytest.raises(ValueError, match="Unknown section"):
        LocalKMSClient("r", {"key": []})


def test_every_page_of_keys_and_grants_is_read():
    def many_grants(data):
        data["regions"][A]["grants"]["k-sym-rot"] = [
            {"key_id": "k-sym-rot", "grant_id": f"g-{i}", "grantee_principal": "domain-1" if i < 3 else "domain-late",
             "grantee_principal_type": "domain"} for i in range(4)]
    cloud = LocalCloud(page_cap=1, mutate=many_grants)
    assert cloud.clients[A].calls.count("list_keys") == 11  # 11 keys of region A, one per page
    assert len(next(k for k in cloud.kms.keys if k.id == "k-sym-rot").grants) == 4
    assert statuses(run_check(SHARED, cloud.kms))["k-sym-rot"] == "FAIL"  # the foreign grant is on the last page


# ------------------------------------------------------------------ data that cannot be read -> MANUAL, other regions unaffected
@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_unreadable_key_list_gives_manual_in_that_region_only(check_id):
    result = result_of(check_id, fail={f"{A}:list_keys": DENIED})
    assert result[f"{ACCOUNT_ID}-{A}-keys"] == "MANUAL"
    assert {k: v for k, v in result.items() if k != f"{ACCOUNT_ID}-{A}-keys"} == {k: v for k, v in EXPECTED[check_id].items() if k.startswith("k-b-")}


def test_unreadable_grants_give_manual_for_each_key_of_that_region():
    result = result_of(SHARED, fail={f"{A}:list_grants": DENIED})
    assert {v for k, v in result.items() if not k.startswith("k-b-")} == {"MANUAL"}
    assert result["k-b-aes"] == "PASS"


def test_unreadable_rotation_gives_manual_for_each_rotatable_key():
    result = result_of(ROTATION, fail={"show_key_rotation_status": DENIED})
    assert set(result.values()) == {"MANUAL"} and set(result) == {"k-sym-rot", "k-sym-norot", "k-sm4", "k-grants-err", "k-rot-err", "k-b-aes"}


def test_one_unreadable_key_does_not_hide_the_others(cloud):
    assert statuses(run_check(ROTATION, cloud.kms))["k-rot-err"] == "MANUAL"
    assert statuses(run_check(ROTATION, cloud.kms))["k-sym-norot"] == "FAIL"


# ------------------------------------------------------------------ scenario variants
def _key(key_id, **fields):
    def apply(data):
        for region in data["regions"].values():
            for key in region["keys"]:
                if key["key_id"] == key_id:
                    key.update(fields)
    return apply


def _drop(key_id, field):
    def apply(data):
        for region in data["regions"].values():
            for key in region["keys"]:
                if key["key_id"] == key_id:
                    key.pop(field, None)
    return apply


def _grants(key_id, *grants):
    def apply(data):
        for region in data["regions"].values():
            if any(k["key_id"] == key_id for k in region["keys"]):
                region["grants"][key_id] = [{"key_id": key_id, "grant_id": f"{key_id}-{i}", "grantee_principal": p, "grantee_principal_type": t}
                                            for i, (p, t) in enumerate(grants)]
    return apply


def _all(*changes):
    def apply(data):
        for change in changes:
            change(data)
    return apply


ALGO_BASE, SHARED_BASE, ROT_BASE, PEND_BASE = EXPECTED[ALGO], EXPECTED[SHARED], EXPECTED[ROTATION], EXPECTED[PENDING]
VARIANTS = [
    # ---- HC.DEW.006 algorithm
    ("SM4 and RSA_2048 accepted", ALGO, {"audit_config": {"kms_allowed_key_specs": ["AES_256", "RSA_3072", "RSA_4096", "EC_P384", "SM4", "RSA_2048"]}},
     {**ALGO_BASE, "k-sm4": "PASS", "k-rsa2048": "PASS"}),
    ("only AES_256 accepted", ALGO, {"audit_config": {"kms_allowed_key_specs": ["AES_256"]}},
     {**ALGO_BASE, "k-rsa4096": "FAIL"}),
    ("key specs are compared without case", ALGO, {"audit_config": {"kms_allowed_key_specs": ["aes_256", "rsa_4096"]}},
     {**ALGO_BASE, "k-rsa4096": "PASS"}),
    ("a key spec returned in lower case is still recognised", ALGO, {"mutate": _key("k-sym-norot", key_spec="aes_256")}, ALGO_BASE),
    ("an empty list falls back to the default", ALGO, {"audit_config": {"kms_allowed_key_specs": []}}, ALGO_BASE),
    ("an algorithm that was not returned is MANUAL", ALGO, {"mutate": _drop("k-sym-norot", "key_spec")}, {**ALGO_BASE, "k-sym-norot": "MANUAL"}),
    ("a key waiting for deletion is not evaluated", ALGO, {"mutate": _key("k-pending", key_state="2")}, {**ALGO_BASE, "k-pending": "PASS"}),
    ("a disabled key is still evaluated", ALGO, {"mutate": _key("k-sm4", key_state="3")}, ALGO_BASE),
    ("EC_P384 passes", ALGO, {"mutate": _key("k-ec256", key_spec="EC_P384")}, {**ALGO_BASE, "k-ec256": "PASS"}),
    # ---- HC.DEW.007 grants
    ("no trusted accounts: a partner grant fails", SHARED, {"use_local_audit_config": False}, {**SHARED_BASE, "k-rsa4096": "FAIL"}),
    ("the foreign account is trusted", SHARED, {"audit_config": {"kms_trusted_account_ids": ["domain-partner", "domain-ext"]}}, {**SHARED_BASE, "k-rsa2048": "PASS"}),
    ("a grant to a user is not a grant to another account", SHARED, {"mutate": _grants("k-sym-rot", ("domain-ext", "user"))}, SHARED_BASE),
    ("a grant to the key's own account passes", SHARED, {"mutate": _grants("k-sym-rot", ("domain-1", "domain"))}, SHARED_BASE),
    ("a grant to another account fails", SHARED, {"mutate": _grants("k-sym-rot", ("domain-other", "domain"))}, {**SHARED_BASE, "k-sym-rot": "FAIL"}),
    ("the grant type is compared without case", SHARED, {"mutate": _grants("k-sym-rot", ("domain-other", "DOMAIN"))}, {**SHARED_BASE, "k-sym-rot": "FAIL"}),
    ("several grants to the same account count once", SHARED,
     {"mutate": _grants("k-sym-rot", ("domain-x", "domain"), ("domain-x", "domain"), ("domain-y", "domain"))}, {**SHARED_BASE, "k-sym-rot": "FAIL"}),
    ("a key waiting for deletion is not evaluated", SHARED, {"mutate": _key("k-pending", key_state="2")}, {**SHARED_BASE, "k-pending": "PASS"}),
    ("a default master key is not evaluated", SHARED, {"mutate": _key("k-default", default_key_flag="0")}, {**SHARED_BASE, "k-default": "PASS"}),
    # ---- HC.DEW.002 rotation
    ("SM4 with rotation passes", ROTATION, {"mutate": lambda d: d["regions"][A]["rotation"].__setitem__("k-sm4", {"key_rotation_enabled": True, "rotation_interval": 30})},
     {**ROT_BASE, "k-sm4": "PASS"}),
    ("a disabled symmetric key is evaluated", ROTATION, {"mutate": _key("k-sym-norot", key_state="3")}, ROT_BASE),
    ("a key that is not yet activated is skipped", ROTATION, {"mutate": _key("k-sym-norot", key_state="1")},
     {k: v for k, v in ROT_BASE.items() if k != "k-sym-norot"}),
    ("an imported key is skipped", ROTATION, {"mutate": _key("k-sym-norot", origin="external")}, {k: v for k, v in ROT_BASE.items() if k != "k-sym-norot"}),
    ("a default master key is skipped", ROTATION, {"mutate": _key("k-sym-norot", default_key_flag="1")}, {k: v for k, v in ROT_BASE.items() if k != "k-sym-norot"}),
    ("a signing key is skipped", ROTATION, {"mutate": _key("k-sym-norot", key_usage="SIGN_VERIFY")}, {k: v for k, v in ROT_BASE.items() if k != "k-sym-norot"}),
    ("an asymmetric key is skipped", ROTATION, {"mutate": _key("k-sym-norot", key_spec="RSA_3072")}, {k: v for k, v in ROT_BASE.items() if k != "k-sym-norot"}),
    # ---- HC.DEW.008 pending deletion
    ("a pending key that is activated again passes", PENDING, {"mutate": _key("k-pending", key_state="2")}, {k: "PASS" for k in PEND_BASE}),
    ("a second key pending deletion fails", PENDING, {"mutate": _key("k-sm4", key_state="4")}, {**PEND_BASE, "k-sm4": "FAIL"}),
]


@pytest.mark.parametrize("name,check_id,cloud_args,expected", VARIANTS, ids=[f"{v[1]}: {v[0]}" for v in VARIANTS])
def test_scenario_variants(name, check_id, cloud_args, expected):
    assert result_of(check_id, **cloud_args) == expected


def test_every_check_is_proven_to_pass_and_to_fail():
    seen = {c: set(EXPECTED[c].values()) for c in CHECK_IDS}
    for _, check_id, _, expected in VARIANTS:
        seen[check_id] |= set(expected.values())
    assert all({"PASS", "FAIL"} <= seen[c] for c in CHECK_IDS), {c: s for c, s in seen.items() if not {"PASS", "FAIL"} <= s}


# ------------------------------------------------------------------ messages and helper logic
def test_algorithm_message_names_the_weak_algorithm_and_the_accepted_ones(cloud):
    text = {f.resource_id: f.status_extended for f in run_check(ALGO, cloud.kms)}["k-rsa2048"]
    assert "RSA_2048" in text and "AES_256" in text and "RSA_3072" in text


def test_grant_message_names_the_foreign_account(cloud):
    assert "domain-ext" in {f.resource_id: f.status_extended for f in run_check(SHARED, cloud.kms)}["k-rsa2048"]


@pytest.mark.parametrize("spec,usage,origin,default,state,expected", [
    ("AES_256", "ENCRYPT_DECRYPT", "kms", False, "2", True), ("SM4", "ENCRYPT_DECRYPT", "kms", False, "3", True),
    ("RSA_2048", "ENCRYPT_DECRYPT", "kms", False, "2", False), ("EC_P256", "SIGN_VERIFY", "kms", False, "2", False),
    ("SM2", "SIGN_VERIFY", "kms", False, "2", False), ("AES_256", "SIGN_VERIFY", "kms", False, "2", False),
    ("AES_256", "ENCRYPT_DECRYPT", "external", False, "2", False), ("AES_256", "ENCRYPT_DECRYPT", "kms", True, "2", False),
    ("AES_256", "ENCRYPT_DECRYPT", "kms", False, "4", False), ("AES_256", "ENCRYPT_DECRYPT", "kms", False, "1", False),
    ("AES_256", "ENCRYPT_DECRYPT", "kms", False, "5", False), ("", "", "", False, "2", True)])
def test_rotation_applicable(spec, usage, origin, default, state, expected):
    assert rotation_applicable(spec, usage, origin, default, state) is expected


# ------------------------------------------------------------------ audit config file (config/audit_config/kms.yaml)
def test_the_kms_audit_config_file_is_loaded_by_default():
    assert (service_audit_config_directory / "kms.yaml").is_file()
    config = LocalCloud(use_local_audit_config=False).kms.audit_config
    assert config["kms_allowed_key_specs"] == ["AES_256", "RSA_3072", "RSA_4096", "EC_P384"] and config["kms_trusted_account_ids"] == []


def test_the_file_and_the_built_in_defaults_say_the_same():
    assert load_service_audit_config("huaweicloud", "kms") == KMS_CONFIG_DEFAULTS


def test_values_in_the_users_config_beat_the_kms_file():
    loader = "huaweicloud_compliance.providers.huaweicloud.services.kms.kms_service.load_service_audit_config"
    with mock.patch(loader, return_value={"kms_allowed_key_specs": ["AES_256"]}):
        assert statuses(run_check(ALGO, LocalCloud(use_local_audit_config=False).kms))["k-rsa4096"] == "FAIL"
    with mock.patch(loader, return_value={"kms_allowed_key_specs": ["AES_256"]}):
        kms = LocalCloud(use_local_audit_config=False, audit_config={"kms_allowed_key_specs": ["AES_256", "RSA_4096"]}).kms
    assert statuses(run_check(ALGO, kms))["k-rsa4096"] == "PASS"


def test_checks_still_work_when_there_is_no_kms_file():
    loader = "huaweicloud_compliance.providers.huaweicloud.services.kms.kms_service.load_service_audit_config"
    with mock.patch(loader, return_value={}):
        kms = LocalCloud(use_local_audit_config=False).kms
    assert statuses(run_check(ALGO, kms)) == ALGO_BASE
