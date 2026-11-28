"""
Run every CBH check against the local cloud (no network, no credentials).

    pytest local_test/test_cbh_checks_local_data.py -v

The check classes and cbh_service.py are the real, unchanged ones. Only the Huawei Cloud
clients are replaced by local_test/cbh_local_cloud.py.
"""
import json

import huaweicloudsdkces.v2.model as ces_sdk
import pytest
import yaml

from huaweicloud_compliance.config.config import service_audit_config_directory
from huaweicloud_compliance.providers.huaweicloud.services.cbh import cbh_service
from huaweicloud_compliance.providers.huaweicloud.services.cbh.cbh_service import CBH_CONFIG_DEFAULTS
from local_test.cbh_local_cloud import (
    ACCOUNT_ID,
    HERE,
    LocalApiError,
    LocalCloud,
    discover_cbh_check_ids,
    run_check,
)

EXPECTED = {
    k: v for k, v in json.loads((HERE / "expected_cbh_results.json").read_text(encoding="utf-8")).items() if not k.startswith("_")
}
CHECK_IDS = discover_cbh_check_ids()
DENIED = LocalApiError("access denied", 403, "APIGW.0301")
GAP = f"{ACCOUNT_ID}-cbh-instances"
APSE1 = "ap-southeast-1"


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr(cbh_service, "THROTTLE_BACKOFF_SECONDS", 0)


@pytest.fixture(scope="module")
def cloud():
    return LocalCloud()


def statuses(findings):
    result = {f.resource_id: f.status for f in findings}
    assert len(result) == len(findings), "a check returned two findings for the same resource"
    return result


# ------------------------------------------------------------------ base scenario
@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_check_results_match_expected(check_id, cloud):
    assert check_id in EXPECTED, f"Add expected results for {check_id} to expected_cbh_results.json"
    assert statuses(run_check(check_id, cloud)) == EXPECTED[check_id]


@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_findings_have_region_arn_and_text(check_id, cloud):
    for f in run_check(check_id, cloud):
        assert f.status in ("PASS", "FAIL", "MANUAL")
        assert f.status_extended and f.region and f.resource_name
        if f.resource_id == GAP:
            assert f.resource_arn == f"HUAWEICLOUD::CBH::{ACCOUNT_ID}:instances"
        else:
            assert f.region == cloud.region_of[f.resource_id]
            assert f.resource_arn == f"huaweicloud:cbh:{f.region}:{ACCOUNT_ID}:instance/{f.resource_id}"


def test_check_folders_and_expectations_agree():
    assert set(EXPECTED) == set(CHECK_IDS)


def test_the_local_data_uses_real_sdk_fields():
    from local_test.shared_local_helpers import build_model

    with pytest.raises(ValueError, match="do not exist on SDK model"):
        build_model(ces_sdk.ListAlarmRulesResponse, {"not_a_field": 1})


# ------------------------------------------------------------------ service behaviour
def test_instances_are_read_from_every_page():
    cloud = LocalCloud(page_cap=1, mutate=lambda d: d["regions"][APSE1]["instances"].append(
        {"instance_id": "cbh-extra", "name": "cbh-extra", "server_id": "srv-extra"}))
    ids = {i.id for i in cloud.cbh.instances if i.region == APSE1}
    assert ids == {"cbh-direct", "cbh-group", "cbh-uncovered", "cbh-extra"}


def test_list_instances_sends_limit_and_offset_as_strings():
    cloud = LocalCloud()
    assert all(isinstance(c["offset"], str) for c in cloud.calls if c["method"] == "list_instances")


def test_a_throttled_call_is_retried():
    cloud = LocalCloud(throttle_once={"list_instances"})
    assert {i.id for i in cloud.cbh.instances} >= {"cbh-direct"}
    assert not any(k.startswith("instances:") and "ap-southeast-1" in k for k in cloud.cbh.unavailable)


def test_unreadable_regions_are_remembered():
    cloud = LocalCloud()
    assert cloud.cbh.unavailable == {"instances:cn-north-4", "alarms:ap-southeast-3"}
    assert cloud.cbh.unreadable_instance_regions() == ["cn-north-4"]


def test_only_the_cbh_namespace_is_asked_from_cloud_eye():
    cloud = LocalCloud()
    assert {c["namespace"] for c in cloud.calls if c["method"] == "list_alarm_rules"} == {"SYS.CBH"}


def test_alarm_rules_are_only_read_for_regions_with_instances():
    cloud = LocalCloud()
    assert "cn-north-4" not in {c["region"] for c in cloud.calls if c["method"] == "list_alarm_rules"}


# ------------------------------------------------------------------ cbh_cloud_eye_enabled variants
def test_a_failing_resource_group_lookup_makes_the_instance_unknown():
    cloud = LocalCloud(fail={"list_alarm_rule_resources": DENIED})
    assert statuses(run_check("cbh_cloud_eye_enabled", cloud))["cbh-group"] == "MANUAL"
    assert statuses(run_check("cbh_cloud_eye_enabled", cloud))["cbh-direct"] == "PASS"


def test_a_disabled_rule_does_not_count():
    def mutate(data):
        for rule in data["regions"]["eu-west-101"]["alarms"]:
            rule["enabled"] = False
    assert statuses(run_check("cbh_cloud_eye_enabled", LocalCloud(mutate=mutate)))["cbh-product"] == "FAIL"


def test_a_rule_with_unknown_state_is_unknown_not_fail():
    def mutate(data):
        for rule in data["regions"]["eu-west-101"]["alarms"]:
            rule.pop("enabled")
    assert statuses(run_check("cbh_cloud_eye_enabled", LocalCloud(mutate=mutate)))["cbh-product"] == "MANUAL"


def test_a_region_without_alarm_rules_fails_its_instances():
    def mutate(data):
        data["regions"]["eu-west-101"]["alarms"] = []
    assert statuses(run_check("cbh_cloud_eye_enabled", LocalCloud(mutate=mutate)))["cbh-product"] == "FAIL"


# ------------------------------------------------------------------ cbh_admin_2fa_enabled variants
@pytest.mark.parametrize("confirmed", ["cbh-direct", "srv-direct", "CBH-DIRECT"])
def test_a_confirmed_instance_passes_by_id_server_id_or_name(confirmed):
    result = statuses(run_check("cbh_admin_2fa_enabled", LocalCloud(audit_config={"cbh_admin_2fa_confirmed_instances": [confirmed]})))
    assert result["cbh-direct"] == "PASS"
    assert result["cbh-group"] == "MANUAL"


def test_the_2fa_check_never_fails(cloud):
    assert "FAIL" not in statuses(run_check("cbh_admin_2fa_enabled", cloud)).values()


# ------------------------------------------------------------------ config file and defaults
def test_the_shipped_config_file_matches_the_defaults():
    data = yaml.safe_load((service_audit_config_directory / "cbh.yaml").read_text(encoding="utf-8"))["huaweicloud"]
    assert data == CBH_CONFIG_DEFAULTS


@pytest.mark.parametrize("bad", [5, None, {"a": 1}])
def test_a_wrong_typed_input_falls_back_to_the_default(bad):
    cloud = LocalCloud(audit_config={"cbh_admin_2fa_confirmed_instances": bad})
    assert cloud.cbh.config_list("cbh_admin_2fa_confirmed_instances") == []
