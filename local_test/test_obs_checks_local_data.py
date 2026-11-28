"""
Run every OBS check against the local cloud (no network, no credentials).

    pytest local_test/test_obs_checks_local_data.py -v

The check classes, obs_service.py and the ObsConfigClient adapter are the real, unchanged ones.
Only the two Huawei Cloud SDK clients (management SDK and official OBS SDK) are replaced by
local_test/obs_local_cloud.py.
"""
import json

import pytest

from huaweicloud_compliance.providers.huaweicloud.services.obs import obs_service
from huaweicloud_compliance.providers.huaweicloud.services.obs.obs_config_client import ObsApiError
from local_test.obs_local_cloud import (
    ACCOUNT_ID,
    DATASETS,
    HERE,
    OBS_DIR,
    LocalApiError,
    LocalCloud,
    discover_obs_check_ids,
    run_check,
    sdk_shape_problems,
)

EXPECTED = {
    k: v
    for k, v in json.loads((HERE / "expected_obs_results.json").read_text(encoding="utf-8")).items()
    if not k.startswith("_")
}
CHECK_IDS = discover_obs_check_ids()
NEW_CHECKS = [c for c in CHECK_IDS if c != "obs_bucket_public_access"]
DENIED = LocalApiError("access denied", 403, "AccessDenied")
AP, EU = "ap-southeast-1", "eu-west-101"
NO_BUCKET_LIST = f"{ACCOUNT_ID}-obs-buckets"
BUCKETS = ["obs-good", "obs-weak", "obs-unreadable", "obs-logs", "obs-public-write", "obs-ip-restricted", "obs-other-grant"]


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr(obs_service, "THROTTLE_BACKOFF_SECONDS", 0)


@pytest.fixture(scope="module")
def cloud():
    return LocalCloud()


def statuses(findings):
    result = {f.resource_id: f.status for f in findings}
    assert len(result) == len(findings), "a check returned two findings for the same resource"
    return result


def result_of(check_id, **cloud_args):
    return statuses(run_check(check_id, LocalCloud(**cloud_args)))


# ------------------------------------------------------------------ the SDK can hold what the service reads
def test_the_sdk_can_represent_every_obs_answer():
    """If this fails, the installed esdk-obs-python no longer has a method or a model field that
    obs_config_client.py reads. Adapt ObsConfigClient (and ESDK_FIELDS_READ in
    local_test/obs_local_cloud.py) to the new SDK. Until then the dataset would report MANUAL."""
    assert sdk_shape_problems() == []


# ------------------------------------------------------------------ base scenario
@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_check_results_match_expected(check_id, cloud):
    assert check_id in EXPECTED, f"Add expected results for {check_id} to expected_obs_results.json"
    assert statuses(run_check(check_id, cloud)) == EXPECTED[check_id]


@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_findings_have_region_arn_and_text(check_id, cloud):
    for f in run_check(check_id, cloud):
        assert f.status in ("PASS", "FAIL", "MANUAL") and f.status_extended and f.resource_name
        assert f.region == cloud.region_of[f.resource_id]
        assert f.resource_arn == f"huaweicloud:obs:{f.region}:{ACCOUNT_ID}:bucket/{f.resource_id}"


def test_check_folders_and_expectations_agree():
    assert set(EXPECTED) == set(CHECK_IDS), "expected_obs_results.json and the check folders differ"


BASELINE = {f"HC.OBS.{n:03d}" for n in (1, 2, 3, 8, 9, 13, 14, 18)}


def test_every_implemented_baseline_rule_has_a_check():
    covered = set()
    for check_id in CHECK_IDS:
        notes = json.loads((OBS_DIR / check_id / f"{check_id}.metadata.json").read_text())["Notes"]
        covered |= {rule for rule in BASELINE if f"Huawei baseline rule {rule}." in notes}
    assert covered == BASELINE, f"missing: {sorted(BASELINE - covered)}"


# ------------------------------------------------------------------ service (local API -> service models)
def test_service_collects_every_dataset(cloud):
    obs = cloud.obs
    assert obs.buckets_listed and {b.name for b in obs.buckets} == set(BUCKETS)
    assert obs.unavailable == {f"{d}:obs-unreadable" for d in DATASETS}
    by_name = {b.name: b for b in obs.buckets}
    good = by_name["obs-good"]
    assert (good.logging_enabled, good.logging_target_bucket, good.encryption_algorithm) == (True, "obs-logs", "kms")
    assert all(good.public_access_block.values()) and good.acl_public_permissions == [] and good.acl_other_grants == 0
    assert good.policy.exists and good.policy.has_referer_condition and not good.policy.public_read
    weak = by_name["obs-weak"]
    assert weak.logging_enabled is False and weak.encryption_algorithm == ""  # configured as "off", not unknown
    assert not any(weak.public_access_block.values())
    assert weak.acl_public_permissions == ["READ"] and weak.policy.public_read and not weak.policy.public_write
    assert by_name["obs-public-write"].acl_public_permissions == ["WRITE"]
    assert by_name["obs-public-write"].policy.exists is False  # no policy is known, not unknown
    assert by_name["obs-ip-restricted"].policy.public_read is False  # restricted by source IP
    assert by_name["obs-other-grant"].acl_other_grants == 1 and by_name["obs-other-grant"].acl_public_permissions == []
    unreadable = by_name["obs-unreadable"]
    assert unreadable.logging_enabled is None and unreadable.policy is None and unreadable.acl_other_grants is None


def test_requests_respect_the_limits_of_the_real_api(cloud):
    scoped = [c for c in cloud.calls if c.get("bucket")]
    location = cloud.region_of
    assert all(c["region"] == location[c["bucket"]] for c in scoped)  # always the bucket's own region
    for method in ("get_bucket_logging", "get_bucket_encryption", "get_bucket_public_access_block", "get_bucket_acl", "get_bucket_policy"):
        assert sorted(c["bucket"] for c in scoped if c["method"] == method) == sorted(BUCKETS)


def test_the_local_api_rejects_what_the_real_api_rejects(cloud):
    client = cloud.config_clients[AP]
    with pytest.raises(ObsApiError) as redirect:  # a bucket of eu-west-101 asked through the ap-southeast-1 endpoint
        client.get_bucket_acl("obs-public-write")
    assert redirect.value.status_code == 301
    with pytest.raises(ObsApiError) as missing:
        client.get_bucket_acl("no-such-bucket")
    assert (missing.value.status_code, missing.value.error_code) == (404, "NoSuchBucket")


def test_a_throttled_call_is_retried():
    cloud = LocalCloud(throttle_once={"get_bucket_acl", "get_bucket_policy", "get_bucket_logging"})
    assert cloud.obs.unavailable == {f"{d}:obs-unreadable" for d in DATASETS}


# ------------------------------------------------------------------ data that cannot be read -> MANUAL, never a wrong verdict
@pytest.mark.parametrize("check_id", NEW_CHECKS)
def test_an_unreadable_bucket_list_gives_one_manual_not_an_empty_pass(check_id):
    assert result_of(check_id, fail={"list_buckets": DENIED}) == {NO_BUCKET_LIST: "MANUAL"}


def test_one_unreadable_dataset_only_affects_the_checks_that_need_it():
    fail = {"get_bucket_logging:obs-good": DENIED}
    assert result_of("obs_bucket_logging_enabled", fail=fail) == {**EXPECTED["obs_bucket_logging_enabled"], "obs-good": "MANUAL"}
    assert result_of("obs_bucket_server_side_encryption_enabled", fail=fail) == EXPECTED["obs_bucket_server_side_encryption_enabled"]


def test_public_read_stays_fail_when_the_acl_is_unreadable_but_the_policy_is_public():
    fail = {"get_bucket_acl:obs-weak": DENIED}
    assert result_of("obs_bucket_public_read_blocked", fail=fail)["obs-weak"] == "FAIL"  # the policy proves it
    assert result_of("obs_bucket_public_write_blocked", fail=fail)["obs-weak"] == "MANUAL"  # nothing proves or excludes it


def test_a_policy_that_is_not_json_is_manual():
    def mutate(data):
        data["config"]["obs-good"]["policy"] = "this is not a policy"
    assert result_of("obs_bucket_url_validation_enabled", mutate=mutate)["obs-good"] == "MANUAL"
    assert result_of("obs_bucket_logging_enabled", mutate=mutate)["obs-good"] == "PASS"


# ------------------------------------------------------------------ scenario variants: the other outcome of each check
def _config(bucket, dataset, value):
    def apply(data):
        data["config"].setdefault(bucket, {})[dataset] = value
    return apply


def _policy(bucket, *statements):
    return _config(bucket, "policy", {"Statement": list(statements)})


PUBLIC = {"Effect": "Allow", "Principal": "*"}
PUBLIC_READ, PUBLIC_WRITE = "obs_bucket_public_read_blocked", "obs_bucket_public_write_blocked"
GOOD = "obs-good"

VARIANTS = [
    ("a public policy with only a Referer condition still counts as public read", PUBLIC_READ,
     {"mutate": _policy(GOOD, {**PUBLIC, "Action": ["GetObject"], "Condition": {"StringLike": {"Referer": ["*.example.com"]}}})},
     {**EXPECTED[PUBLIC_READ], GOOD: "FAIL"}),
    ("a deny statement is not public access", PUBLIC_READ,
     {"mutate": _policy(GOOD, {"Effect": "Deny", "Principal": "*", "Action": ["*"]})}, EXPECTED[PUBLIC_READ]),
    ("a wildcard action allows read and write", PUBLIC_WRITE,
     {"mutate": _policy(GOOD, {**PUBLIC, "Action": ["*"]})}, {**EXPECTED[PUBLIC_WRITE], GOOD: "FAIL"}),
    ("a Put* wildcard allows write", PUBLIC_WRITE,
     {"mutate": _policy(GOOD, {**PUBLIC, "Action": ["Put*"]})}, {**EXPECTED[PUBLIC_WRITE], GOOD: "FAIL"}),
    ("an action with a service prefix is understood", PUBLIC_WRITE,
     {"mutate": _policy(GOOD, {**PUBLIC, "Action": ["obs:object:PutObject"]})}, {**EXPECTED[PUBLIC_WRITE], GOOD: "FAIL"}),
    ("a public read policy does not count as public write", PUBLIC_WRITE,
     {"mutate": _policy(GOOD, {**PUBLIC, "Action": ["GetObject"]})}, EXPECTED[PUBLIC_WRITE]),
    ("full control for everyone is read and write", PUBLIC_READ,
     {"mutate": _config(GOOD, "acl", [{"grantee": "owner", "permission": "FULL_CONTROL"}, {"grantee": "everyone", "permission": "FULL_CONTROL"}])},
     {**EXPECTED[PUBLIC_READ], GOOD: "FAIL"}),
    ("full control for everyone is also write", PUBLIC_WRITE,
     {"mutate": _config(GOOD, "acl", [{"grantee": "owner", "permission": "FULL_CONTROL"}, {"grantee": "everyone", "permission": "FULL_CONTROL"}])},
     {**EXPECTED[PUBLIC_WRITE], GOOD: "FAIL"}),
    ("read ACL permission for everyone is not data read access", PUBLIC_READ,
     {"mutate": _config(GOOD, "acl", [{"grantee": "owner", "permission": "FULL_CONTROL"}, {"grantee": "everyone", "permission": "READ_ACP"}])},
     EXPECTED[PUBLIC_READ]),
    ("every bucket logs", "obs_bucket_logging_enabled",
     {"mutate": lambda d: [_config(b, "logging", {"target_bucket": "obs-logs"})(d) for b in ("obs-weak", "obs-logs", "obs-ip-restricted")]},
     {**EXPECTED["obs_bucket_logging_enabled"], "obs-weak": "PASS", "obs-logs": "PASS", "obs-ip-restricted": "PASS"}),
    ("every bucket encrypts", "obs_bucket_server_side_encryption_enabled",
     {"mutate": lambda d: [_config(b, "encryption", {"sse_algorithm": "kms"})(d) for b in ("obs-weak", "obs-ip-restricted")]},
     {**EXPECTED["obs_bucket_server_side_encryption_enabled"], "obs-weak": "PASS", "obs-ip-restricted": "PASS"}),
    ("a bucket with block public access fully on", "obs_bucket_public_access_block_enabled",
     {"mutate": _config("obs-weak", "public_access_block", {f: True for f in ("block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets")})},
     {**EXPECTED["obs_bucket_public_access_block_enabled"], "obs-weak": "PASS"}),
    ("one missing block public access setting fails", "obs_bucket_public_access_block_enabled",
     {"mutate": _config(GOOD, "public_access_block", {"block_public_acls": True, "ignore_public_acls": True, "block_public_policy": True})},
     {**EXPECTED["obs_bucket_public_access_block_enabled"], GOOD: "FAIL"}),
    ("only the ACL settings are needed for public objects", "obs_bucket_public_objects_blocked",
     {"mutate": _config("obs-public-write", "public_access_block", {"block_public_acls": True, "ignore_public_acls": True})},
     {**EXPECTED["obs_bucket_public_objects_blocked"], "obs-public-write": "PASS"}),
    ("a referer condition on a bucket policy is URL validation", "obs_bucket_url_validation_enabled",
     {"mutate": _policy("obs-logs", {"Effect": "Allow", "Principal": {"ID": ["x"]}, "Action": ["GetObject"], "Condition": {"StringLike": {"Referer": ["*.a.com"]}}})},
     {**EXPECTED["obs_bucket_url_validation_enabled"], "obs-logs": "PASS"}),
    ("an owner only ACL does not use ACLs", "obs_bucket_acl_disabled",
     {"mutate": _config("obs-weak", "acl", [{"grantee": "owner", "permission": "FULL_CONTROL"}])},
     {**EXPECTED["obs_bucket_acl_disabled"], "obs-weak": "PASS"}),
    ("no bucket at all gives no finding", "obs_bucket_logging_enabled",
     {"mutate": lambda d: (d["buckets"]["bucket"].clear(), d["config"].clear())}, {}),
]


@pytest.mark.parametrize("name,check_id,cloud_args,expected", VARIANTS, ids=[v[0] for v in VARIANTS])
def test_scenario_variants(name, check_id, cloud_args, expected):
    assert result_of(check_id, **cloud_args) == expected


def test_every_new_check_is_proven_to_pass_and_to_fail():
    seen = {c: set(EXPECTED[c].values()) for c in NEW_CHECKS}
    for _, check_id, _, expected in VARIANTS:
        if check_id in seen:
            seen[check_id] |= set(expected.values())
    missing = {c for c in NEW_CHECKS if not ({"PASS", "FAIL"} <= seen[c])}
    assert not missing, f"no PASS and FAIL scenario for: {sorted(missing)}"
