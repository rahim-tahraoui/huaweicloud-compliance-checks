"""
Run every CBR check against the local cloud (no network, no credentials).

    pytest local_test/test_cbr_checks_local_data.py -v

The check classes and cbr_service.py are the real, unchanged ones. Only the Huawei Cloud
clients are replaced by local_test/cbr_local_cloud.py.
"""
import json
import math

import pytest
import yaml

from huaweicloud_compliance.config.config import service_audit_config_directory
from huaweicloud_compliance.providers.huaweicloud.services.cbr import cbr_service
from huaweicloud_compliance.providers.huaweicloud.services.cbr.cbr_service import (
    CBR_CONFIG_DEFAULTS,
    BackupPolicy,
)
from huaweicloud_compliance.providers.huaweicloud.services.cbr.lib.cbr_helpers import (
    max_gap_hours,
    retention_days,
)
from local_test.cbr_local_cloud import (
    ACCOUNT_ID,
    HERE,
    LocalApiError,
    LocalCloud,
    discover_cbr_check_ids,
    run_check,
)

EXPECTED = {
    k: v for k, v in json.loads((HERE / "expected_cbr_results.json").read_text(encoding="utf-8")).items() if not k.startswith("_")
}
CHECK_IDS = discover_cbr_check_ids()
DENIED = LocalApiError("access denied", 403, "APIGW.0301")
SPECIAL = {
    f"{ACCOUNT_ID}-cbr-vaults": f"HUAWEICLOUD::CBR::{ACCOUNT_ID}:vaults",
    f"{ACCOUNT_ID}-cbr-policies": f"HUAWEICLOUD::CBR::{ACCOUNT_ID}:policies",
    f"{ACCOUNT_ID}-critical-operation-protection": f"HUAWEICLOUD::IAM::{ACCOUNT_ID}:critical-operation-protection",
}
APSE1 = "ap-southeast-1"


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr(cbr_service, "THROTTLE_BACKOFF_SECONDS", 0)


@pytest.fixture(scope="module")
def cloud():
    return LocalCloud()


def statuses(findings):
    result = {f.resource_id: f.status for f in findings}
    assert len(result) == len(findings), "a check returned two findings for the same resource"
    return result


def result_of(check_id, **cloud_args):
    return statuses(run_check(check_id, LocalCloud(**cloud_args)))


# ------------------------------------------------------------------ base scenario
@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_check_results_match_expected(check_id, cloud):
    assert check_id in EXPECTED, f"Add expected results for {check_id} to expected_cbr_results.json"
    assert statuses(run_check(check_id, cloud)) == EXPECTED[check_id]


@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_findings_have_region_arn_and_text(check_id, cloud):
    for f in run_check(check_id, cloud):
        assert f.status in ("PASS", "FAIL", "MANUAL")
        assert f.status_extended and f.region and f.resource_name
        if f.resource_id in SPECIAL:
            assert f.resource_arn == SPECIAL[f.resource_id]
        else:
            assert f.region == cloud.region_of[f.resource_id]
            kind = "vault" if f.resource_id.startswith("v-") else "policy"
            assert f.resource_arn == f"huaweicloud:cbr:{f.region}:{ACCOUNT_ID}:{kind}/{f.resource_id}"


def test_check_folders_and_expectations_agree():
    assert set(EXPECTED) == set(CHECK_IDS)


# ------------------------------------------------------------------ service behaviour
def test_vaults_are_read_from_every_page():
    cloud = LocalCloud(page_cap=2)
    assert {v.id for v in cloud.cbr.vaults if v.region == APSE1} == {"v-good", "v-weak", "v-unknown", "v-replica", "v-nopolicy"}


def test_a_throttled_call_is_retried():
    cloud = LocalCloud(throttle_once={"list_vault", "list_policies", "show_volume"})
    assert cloud.cbr.unavailable == {"vaults:ap-southeast-3", "policies:cn-north-4", "disk:vol-denied"}


def test_unreadable_datasets_are_remembered():
    cloud = LocalCloud()
    assert cloud.cbr.unavailable == {"vaults:ap-southeast-3", "policies:cn-north-4", "disk:vol-denied"}
    assert cloud.cbr.unreadable_regions() == ["ap-southeast-3"]


def test_policies_are_linked_to_their_vaults(cloud):
    vault = next(v for v in cloud.cbr.vaults if v.id == "v-good")
    assert vault.backup_policy_ids == ["p-daily"] and vault.replication_policy_ids == ["p-repl"]


def test_only_evs_disks_are_looked_up_in_evs(cloud):
    asked = {c["volume_id"] for c in cloud.calls if c["method"] == "show_volume"}
    assert asked == {"vol-enc1", "vol-enc2", "vol-plain", "vol-denied", "vol-eu"}


def test_the_system_encrypted_metadata_counts_as_encrypted(cloud):
    disks = {d.id: d.encrypted for v in cloud.cbr.vaults for d in v.disks}
    assert disks["vol-enc2"] is True and disks["vol-plain"] is False and disks["vol-denied"] is None


# ------------------------------------------------------------------ cbr_vault_disks_encrypted
def test_one_unreadable_disk_does_not_hide_a_proven_unencrypted_one():
    def mutate(data):
        data["regions"][APSE1]["volumes_denied"].append("vol-plain")
    assert result_of("cbr_vault_disks_encrypted", mutate=mutate)["v-weak"] == "MANUAL"


def test_a_missing_disk_is_unknown_not_encrypted():
    def mutate(data):
        del data["regions"]["eu-west-101"]["volumes"]["vol-eu"]
    assert result_of("cbr_vault_disks_encrypted", mutate=mutate)["v-eu"] == "MANUAL"


# ------------------------------------------------------------------ account level double confirmation
@pytest.mark.parametrize("state, expected", [(True, "PASS"), (False, "FAIL"), ("denied", "MANUAL")])
def test_critical_operation_protection(state, expected):
    cloud = LocalCloud(mutate=lambda d: d.update(operation_protection=state))
    assert list(statuses(run_check("cbr_backup_deletion_double_confirmation_enabled", cloud)).values()) == [expected]


# ------------------------------------------------------------------ replication / policy variants
def test_a_vault_with_an_enabled_replication_policy_passes():
    def mutate(data):
        for p in data["regions"][APSE1]["policies"]:
            if p["id"] == "p-repl-off":
                p["enabled"] = True
    assert result_of("cbr_cross_region_replication_enabled", mutate=mutate)["v-unknown"] == "PASS"


def test_a_policy_without_a_known_state_is_unknown():
    def mutate(data):
        for p in data["regions"][APSE1]["policies"]:
            if p["id"] == "p-off":
                p.pop("enabled")
    assert result_of("cbr_vault_backup_policy_enabled", mutate=mutate)["v-weak"] == "MANUAL"


def test_replication_target_vaults_are_not_asked_for_policies(cloud):
    for check_id in ("cbr_cross_region_replication_enabled", "cbr_vault_backup_policy_enabled"):
        assert "v-replica" not in statuses(run_check(check_id, cloud))


# ------------------------------------------------------------------ frequency and retention inputs
@pytest.mark.parametrize("hours, weekly", [(167, "FAIL"), (168, "PASS")])
def test_the_frequency_limit_is_an_input(hours, weekly):
    assert result_of("cbr_backup_policy_frequency_sufficient", audit_config={"cbr_backup_max_interval_hours": hours})["p-weekly"] == weekly


@pytest.mark.parametrize("days, daily", [(60, "PASS"), (61, "FAIL")])
def test_the_retention_limit_is_an_input(days, daily):
    assert result_of("cbr_backup_retention_sufficient", audit_config={"cbr_min_retention_days": days})["p-daily"] == daily


@pytest.mark.parametrize("bad", [0, -3, "x", None, True])
def test_a_wrong_input_falls_back_to_the_default(bad):
    cloud = LocalCloud(audit_config={"cbr_min_retention_days": bad, "cbr_backup_max_interval_hours": bad})
    assert cloud.cbr.config_int("cbr_min_retention_days") == 35
    assert cloud.cbr.config_int("cbr_backup_max_interval_hours") == 24


def test_a_disabled_policy_is_not_evaluated_for_frequency_or_retention(cloud):
    for check_id in ("cbr_backup_policy_frequency_sufficient", "cbr_backup_retention_sufficient"):
        assert "p-off" not in statuses(run_check(check_id, cloud))


def test_the_shipped_config_file_matches_the_defaults():
    data = yaml.safe_load((service_audit_config_directory / "cbr.yaml").read_text(encoding="utf-8"))["huaweicloud"]
    assert data == CBR_CONFIG_DEFAULTS


# ------------------------------------------------------------------ schedule and retention maths
@pytest.mark.parametrize(
    "patterns, hours",
    [
        (["FREQ=DAILY;INTERVAL=1;BYHOUR=6;BYMINUTE=00"], 24),
        (["FREQ=DAILY;INTERVAL=2;BYHOUR=1"], 48),
        (["FREQ=DAILY;INTERVAL=1;BYHOUR=0,12"], 12),
        (["FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR,SA,SU;BYHOUR=14;BYMINUTE=00"], 24),
        (["FREQ=WEEKLY;BYDAY=MO,TH;BYHOUR=14"], 96),
        (["FREQ=WEEKLY;BYDAY=MO;BYHOUR=2"], 168),
        (["FREQ=WEEKLY;BYDAY=MO;BYHOUR=1", "FREQ=WEEKLY;BYDAY=TH;BYHOUR=1"], 96),
        (["FREQ=DAILY;INTERVAL=1;BYHOUR=1", "FREQ=WEEKLY;BYDAY=MO;BYHOUR=1"], 24),
        (["FREQ=DAILY;INTERVAL=2;BYHOUR=1", "FREQ=DAILY;INTERVAL=3;BYHOUR=1"], 48),
    ],
)
def test_max_gap_hours(patterns, hours):
    assert max_gap_hours(patterns) == hours


@pytest.mark.parametrize("patterns", [[], ["FREQ=MONTHLY"], ["FREQ=WEEKLY;BYDAY=XX"], ["FREQ=DAILY;INTERVAL=0"], ["FREQ=DAILY;BYHOUR=25"], ["junk"], ["FREQ=DAILY", "FREQ=YEARLY"]])
def test_an_unreadable_schedule_has_no_gap(patterns):
    assert max_gap_hours(patterns) is None


DAILY = ["FREQ=DAILY;INTERVAL=1;BYHOUR=6"]


@pytest.mark.parametrize(
    "fields, patterns, days",
    [
        ({"retention_days": 40}, DAILY, 40),
        ({"retention_days": -1, "max_backups": -1}, DAILY, math.inf),
        ({}, DAILY, math.inf),
        ({"max_backups": 10}, DAILY, 10),
        ({"retention_days": 40, "max_backups": 10}, DAILY, 10),
        ({"retention_days": 5, "max_backups": 10}, DAILY, 5),
        ({"max_backups": 4}, ["FREQ=WEEKLY;BYDAY=MO;BYHOUR=1"], 28),
        ({"week_backups": 4}, DAILY, 28),
        ({"month_backups": 2, "day_backups": 7}, DAILY, 60),
        ({"max_backups": 10}, ["FREQ=MONTHLY"], None),
    ],
)
def test_retention_days(fields, patterns, days):
    policy = BackupPolicy(id="p", patterns=patterns, **fields)
    assert retention_days(policy) == days
