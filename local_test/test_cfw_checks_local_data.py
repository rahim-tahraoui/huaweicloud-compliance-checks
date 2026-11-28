"""
Run every CFW check against the local cloud (no network, no credentials).

    pytest local_test/test_cfw_checks_local_data.py -v

The check classes and cfw_service.py are the real, unchanged ones. Only the Huawei Cloud
client is replaced by local_test/cfw_local_cloud.py.
"""
import json

import pytest
import yaml

from huaweicloud_compliance.config.config import service_audit_config_directory
from huaweicloud_compliance.providers.huaweicloud.services.cfw import cfw_service
from huaweicloud_compliance.providers.huaweicloud.services.cfw.cfw_service import CFW_CONFIG_DEFAULTS
from local_test.cfw_local_cloud import (
    ACCOUNT_ID,
    HERE,
    LocalApiError,
    LocalCloud,
    discover_cfw_check_ids,
    run_check,
)

EXPECTED = {
    k: v for k, v in json.loads((HERE / "expected_cfw_results.json").read_text(encoding="utf-8")).items() if not k.startswith("_")
}
CHECK_IDS = discover_cfw_check_ids()
DENIED = LocalApiError("access denied", 403, "APIGW.0301")
GAP = f"{ACCOUNT_ID}-cfw-firewalls"
APSE1 = "ap-southeast-1"


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr(cfw_service, "THROTTLE_BACKOFF_SECONDS", 0)


@pytest.fixture(scope="module")
def cloud():
    return LocalCloud()


def statuses(findings):
    result = {f.resource_id: f.status for f in findings}
    assert len(result) == len(findings), "a check returned two findings for the same resource"
    return result


def result_of(check_id, **cloud_args):
    return statuses(run_check(check_id, LocalCloud(**cloud_args)))


def edit_firewall(fw_id, **changes):
    def mutate(data):
        for rd in data["regions"].values():
            for key, value in changes.items():
                if fw_id in rd.get(key, {}):
                    rd[key][fw_id] = value
    return mutate


# ------------------------------------------------------------------ base scenario
@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_check_results_match_expected(check_id, cloud):
    assert check_id in EXPECTED, f"Add expected results for {check_id} to expected_cfw_results.json"
    assert statuses(run_check(check_id, cloud)) == EXPECTED[check_id]


@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_findings_have_region_arn_and_text(check_id, cloud):
    for f in run_check(check_id, cloud):
        assert f.status in ("PASS", "FAIL", "MANUAL")
        assert f.status_extended and f.region and f.resource_name
        if f.resource_id == GAP:
            assert f.resource_arn == f"HUAWEICLOUD::CFW::{ACCOUNT_ID}:firewalls"
        else:
            assert f.region == cloud.region_of[f.resource_id]
            assert f.resource_arn == f"huaweicloud:cfw:{f.region}:{ACCOUNT_ID}:firewall/{f.resource_id}"


def test_check_folders_and_expectations_agree():
    assert set(EXPECTED) == set(CHECK_IDS)


# ------------------------------------------------------------------ service behaviour
def test_deleted_firewalls_are_ignored(cloud):
    assert "fw-deleted" not in {f.id for f in cloud.cfw.firewalls}
    assert not any(c.get("fw_instance_id") == "fw-deleted" for c in cloud.calls)


def test_firewalls_are_read_from_every_page():
    assert {f.id for f in LocalCloud(page_cap=2).cfw.firewalls if f.region == APSE1} == {
        "fw-good", "fw-weak", "fw-partial", "fw-creating", "fw-denied"}


def test_a_throttled_call_is_retried():
    cloud = LocalCloud(throttle_once={"list_firewall_detail", "list_log_config", "list_acl_rules"})
    assert cloud.cfw.unavailable == {
        "firewalls:ap-southeast-3", "logs:fw-denied", "alarms:fw-denied", "tags:fw-denied", "protection:fw-denied", "acl:o-denied-ns"}


def test_unreadable_datasets_are_remembered(cloud):
    assert cloud.cfw.unreadable_regions() == ["ap-southeast-3"]
    assert "logs:fw-denied" in cloud.cfw.unavailable


def test_the_enterprise_project_of_a_firewall_is_used_for_its_detail_calls(cloud):
    eps = {c["fw_instance_id"]: c["enterprise_project_id"] for c in cloud.calls if c["method"] == "list_log_config"}
    assert eps["fw-partial"] == "eps-1" and eps["fw-good"] is None


def test_acl_rules_are_paged_until_an_enabled_rule_is_found():
    def mutate(data):
        data["regions"][APSE1]["acl_rules"]["o-weak-ns"] = [{"rule_id": f"r{i}", "name": f"r{i}", "status": 0} for i in range(5)] + [
            {"rule_id": "r-on", "name": "r-on", "status": 1}]
    cloud = LocalCloud(mutate=mutate, page_cap=2)
    obj = next(o for f in cloud.cfw.firewalls if f.id == "fw-weak" for o in f.protect_objects)
    assert obj.enabled_rules == 1 and obj.rules == 6
    assert statuses(run_check("cfw_protection_policies_configured", cloud))["fw-weak"] == "PASS"


# ------------------------------------------------------------------ per check variants
@pytest.mark.parametrize("dataset, check", [
    ("logs", "cfw_log_management_enabled"), ("alarms", "cfw_alarm_notification_enabled"), ("tags", "cfw_tags_configured"),
    ("protection", "cfw_protection_enabled"), ("acl", "cfw_protection_policies_configured")])
def test_an_unreadable_dataset_makes_only_that_check_unknown(dataset, check):
    def mutate(data):
        data["regions"][APSE1]["denied"] = {"fw-good": [dataset]}
    result = result_of(check, mutate=mutate)
    assert result["fw-good"] == "MANUAL"
    other = next(c for c in CHECK_IDS if c != check)
    assert result_of(other, mutate=mutate)["fw-good"] == EXPECTED[other]["fw-good"]


def test_the_protection_check_fails_for_the_account_when_there_is_no_firewall():
    def mutate(data):
        data["regions"] = {APSE1: {"firewalls": []}}
    result = result_of("cfw_protection_enabled", mutate=mutate)
    assert result == {GAP: "FAIL"}
    assert result_of("cfw_log_management_enabled", mutate=mutate) == {}


def test_no_firewall_in_a_region_that_could_not_be_read_is_unknown_not_fail():
    def mutate(data):
        data["regions"] = {"ap-southeast-3": {"firewalls_denied": True}}
    assert result_of("cfw_protection_enabled", mutate=mutate) == {GAP: "MANUAL"}


def test_a_firewall_that_protects_only_vpcs_is_protecting():
    def mutate(data):
        data["regions"][APSE1]["eip_counts"]["o-weak-ns"]["eip_protected"] = 0
        data["regions"][APSE1]["firewalls"][1]["protect_objects"].append({"object_id": "o-weak-ew", "object_name": "VPC", "type": 1})
        data["regions"][APSE1]["vpcs"]["o-weak-ew"] = {"total": 1}
        data["regions"][APSE1]["acl_rules"]["o-weak-ew"] = []
    assert result_of("cfw_protection_enabled", mutate=mutate)["fw-weak"] == "PASS"


def test_a_firewall_without_protected_objects_fails_the_policy_check():
    def mutate(data):
        data["regions"][APSE1]["firewalls"][0]["protect_objects"] = []
    assert result_of("cfw_protection_policies_configured", mutate=mutate)["fw-good"] == "FAIL"


def test_an_object_whose_rules_cannot_be_read_makes_the_policy_check_unknown():
    def mutate(data):
        data["regions"][APSE1]["denied"] = {"fw-good": ["acl"]}
        rd = data["regions"][APSE1]
        rd["firewalls"][0]["protect_objects"] = [rd["firewalls"][0]["protect_objects"][0]]
    assert result_of("cfw_protection_policies_configured", mutate=mutate)["fw-good"] == "MANUAL"


@pytest.mark.parametrize("required, expected", [(["env"], "PASS"), (["env", "cost-center"], "FAIL")])
def test_required_tag_keys_are_an_input(required, expected):
    assert result_of("cfw_tags_configured", audit_config={"cfw_required_tag_keys": required})["fw-good"] == expected


def test_the_shipped_config_file_matches_the_defaults():
    data = yaml.safe_load((service_audit_config_directory / "cfw.yaml").read_text(encoding="utf-8"))["huaweicloud"]
    assert data == CFW_CONFIG_DEFAULTS


@pytest.mark.parametrize("bad", [5, None, {"a": 1}])
def test_a_wrong_typed_input_falls_back_to_the_default(bad):
    assert LocalCloud(audit_config={"cfw_required_tag_keys": bad}).cfw.config_list("cfw_required_tag_keys") == []
