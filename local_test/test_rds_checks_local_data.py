"""
Run every RDS check against the local cloud (no network, no credentials).

    pytest local_test/test_rds_checks_local_data.py -v

The check classes and rds_service.py are the real, unchanged ones. Only the Huawei Cloud
client is replaced by local_test/rds_local_cloud.py.
"""
import json
from unittest import mock

import huaweicloudsdkrds.v3.model as rds_sdk
import pytest
import yaml

from huaweicloud_compliance.config.config import (
    load_service_audit_config,
    service_audit_config_directory,
)
from huaweicloud_compliance.providers.huaweicloud.services.rds import rds_service
from huaweicloud_compliance.providers.huaweicloud.services.rds.rds_service import (
    RDS_CONFIG_DEFAULTS,
    SSL_FIELDS,
)
from local_test.rds_local_cloud import (
    ACCOUNT_ID,
    HERE,
    RDS_DIR,
    LocalApiError,
    LocalCloud,
    build_items,
    discover_rds_check_ids,
    run_check,
    ssl_field,
)

EXPECTED = {
    k: v
    for k, v in json.loads((HERE / "expected_rds_results.json").read_text(encoding="utf-8")).items()
    if not k.startswith("_")
}
CHECK_IDS = discover_rds_check_ids()
DENIED = LocalApiError("access denied", 403, "APIGW.0301")
LOADER = "huaweicloud_compliance.providers.huaweicloud.services.rds.rds_service.load_service_audit_config"
APSE1, EUW101 = "ap-southeast-1", "eu-west-101"
UNREADABLE = f"{ACCOUNT_ID}-rds-instances"
NEW_CHECKS = [c for c in CHECK_IDS if c not in ("rds_backup_enabled", "rds_instance_disk_encryption", "rds_public_access")]
MYSQL_IDS = ("rds-mysql-good", "rds-mysql-weak", "rds-mysql-unreadable")
PG_IDS = ("rds-pg-good", "rds-pg-weak", "rds-pg-noparams", "rds-pg-missing-params")


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr(rds_service, "THROTTLE_BACKOFF_SECONDS", 0)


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
    assert check_id in EXPECTED, f"Add expected results for {check_id} to expected_rds_results.json"
    assert statuses(run_check(check_id, cloud)) == EXPECTED[check_id]


@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_findings_have_region_arn_and_text(check_id, cloud):
    findings = run_check(check_id, cloud)
    assert findings
    for f in findings:
        assert f.status in ("PASS", "FAIL", "MANUAL")
        assert f.status_extended and f.region and f.resource_name
        assert f.resource_arn.startswith(("huaweicloud:rds:", "HUAWEICLOUD::RDS::"))
        assert f.resource_id in cloud.region_of  # no aggregated finding in the base scenario
        assert f.region == cloud.region_of[f.resource_id]
        assert f.resource_arn == f"huaweicloud:rds:{f.region}:{ACCOUNT_ID}:instance/{f.resource_id}"


def test_check_folders_and_expectations_agree():
    assert set(EXPECTED) == set(CHECK_IDS), "expected_rds_results.json and the check folders differ"


# ------------------------------------------------------------------ the Huawei baseline list
BASELINE = {
    "HC.RDS.001", "HC.RDSforMySQL.001", "HC.RDSforMySQL.007", "HC.RDSforPostgreSQL.003",
    "HC.RDSforPostgreSQL.004", "HC.RDSforPostgreSQL.005", "HC.RDSforPostgreSQL.014", "HC.RDSforSQLServer.028",
}


def test_every_implemented_baseline_rule_has_a_check():
    covered = set()
    for check_id in CHECK_IDS:
        notes = json.loads((RDS_DIR / check_id / f"{check_id}.metadata.json").read_text())["Notes"]
        covered |= {rule for rule in BASELINE if f"Huawei baseline rule {rule}." in notes}
    assert covered == BASELINE, f"missing: {sorted(BASELINE - covered)}"


# ------------------------------------------------------------------ service (local API -> service models)
def test_service_collects_every_dataset(cloud):
    rds = cloud.rds
    assert {i.id for i in rds.instances} == set(cloud.region_of) and len(rds.instances) == 11
    assert rds.unavailable == {"auditlog:rds-mysql-unreadable", "parameters:rds-pg-noparams"}
    by_id = {i.id: i for i in rds.instances}
    good = by_id["rds-mysql-good"]
    assert (good.engine, good.engine_key, good.port, good.ssl_enabled) == ("MySQL", "mysql", 3306, True)
    assert good.tags == {"env": "prod"} and good.audit_policy.keep_days == 30
    assert by_id["rds-mysql-weak"].is_public and by_id["rds-mysql-weak"].audit_policy.keep_days == 0
    assert by_id["rds-pg-good"].parameters["pgaudit.log"] == "ddl,write"
    assert by_id["rds-pg-missing-params"].parameters == {}  # readable, parameters not there
    assert by_id["rds-pg-noparams"].parameters is None  # not readable
    assert by_id["rds-pg-noparams"].port is None  # not returned
    assert by_id["rds-sqlserver-untagged"].tags == {}  # returned, no tags
    assert by_id["rds-sqlserver-unknown-tags"].tags is None  # not returned
    assert by_id["rds-mariadb"].engine_key == "mariadb" and by_id["rds-mariadb"].audit_policy is None


def test_the_sdk_instance_model_has_an_ssl_field():
    """If this fails the installed SDK has no SSL field on the instance, so rds_mysql_ssl_enabled
    cannot read the SSL switch from ListInstances. Look for the right field and add it to SSL_FIELDS."""
    assert ssl_field() in SSL_FIELDS, f"none of {SSL_FIELDS} exists on the SDK instance model"


# ------------------------------------------------------------------ requests respect the real API
def test_all_pages_of_the_instance_list_are_read():
    cloud = LocalCloud(page_cap=2)  # the API returns at most 2 instances per page
    assert len(cloud.rds.instances) == 11
    ap_calls = [c for c in cloud.calls if c["method"] == "list_instances" and c["region"] == APSE1]
    assert [c["offset"] for c in ap_calls] == [0, 2, 4]  # 5 instances in 3 pages
    assert statuses(run_check("rds_mysql_ssl_enabled", cloud)) == EXPECTED["rds_mysql_ssl_enabled"]


def test_requests_respect_the_limits_of_the_real_api(cloud):
    calls = cloud.calls
    assert all(1 <= c["limit"] <= 100 and c["offset"] >= 0 for c in calls if c["method"] == "list_instances")
    # the per-instance data is only read for the engines whose checks need it
    assert {c["instance_id"] for c in calls if c["method"] == "show_auditlog_policy"} == set(MYSQL_IDS)
    assert {c["instance_id"] for c in calls if c["method"] == "show_instance_configuration"} == set(PG_IDS)
    # and always through the client of the instance's own region
    assert all(c["region"] == cloud.region_of[c["instance_id"]] for c in calls if c.get("instance_id"))


def test_the_local_api_rejects_what_the_real_api_rejects(cloud):
    client = cloud.clients[APSE1]
    with pytest.raises(LocalApiError):
        client.list_instances(rds_sdk.ListInstancesRequest(limit=101))
    with pytest.raises(LocalApiError):
        client.list_instances(rds_sdk.ListInstancesRequest(offset=-1))
    with pytest.raises(LocalApiError):  # the audit log policy is a MySQL feature
        client.show_auditlog_policy(rds_sdk.ShowAuditlogPolicyRequest(instance_id="rds-pg-good"))
    with pytest.raises(LocalApiError):  # parameters of an instance that does not exist
        client.show_instance_configuration(rds_sdk.ShowInstanceConfigurationRequest(instance_id="nope"))


def test_a_throttled_call_is_retried():
    cloud = LocalCloud(throttle_once={"list_instances", "show_auditlog_policy", "show_instance_configuration"})
    assert len(cloud.rds.instances) == 11
    assert cloud.rds.unavailable == {"auditlog:rds-mysql-unreadable", "parameters:rds-pg-noparams"}


def test_local_data_rejects_fields_the_sdk_does_not_have():
    with pytest.raises(ValueError, match="not_a_real_field"):
        build_items(rds_sdk.ListInstancesResponse, "instances", [{"id": "x", "not_a_real_field": 1}])


# ------------------------------------------------------------------ data that cannot be read -> MANUAL, never a wrong verdict
def _without_region(check_id, prefixes):
    return {k: v for k, v in EXPECTED[check_id].items() if not k.startswith(prefixes)}


@pytest.mark.parametrize("check_id", NEW_CHECKS)
def test_instances_unreadable_in_one_region_give_one_manual_and_keep_the_rest(check_id):
    cloud = LocalCloud(fail={f"list_instances:{EUW101}": DENIED})
    assert cloud.rds.unreadable_instance_regions() == [EUW101]
    eu = ("rds-pg-noparams", "rds-pg-missing-params", "rds-sqlserver", "rds-mariadb")
    assert statuses(run_check(check_id, cloud)) == {**_without_region(check_id, eu), UNREADABLE: "MANUAL"}


@pytest.mark.parametrize("check_id", NEW_CHECKS)
def test_instances_unreadable_everywhere_give_manual_not_an_empty_pass(check_id):
    assert result_of(check_id, fail={"list_instances": DENIED}) == {UNREADABLE: "MANUAL"}


def test_a_failing_later_page_keeps_the_earlier_instances_and_adds_a_manual():
    cloud = LocalCloud(page_cap=2, fail={f"list_instances:offset2:{APSE1}": DENIED})
    assert {i.id for i in cloud.rds.instances if i.region == APSE1} == {"rds-mysql-good", "rds-mysql-weak"}
    result = statuses(run_check("rds_mysql_ssl_enabled", cloud))
    assert result == {"rds-mysql-good": "PASS", "rds-mysql-weak": "FAIL", UNREADABLE: "MANUAL"}


def test_an_unreadable_audit_policy_is_manual_not_fail():
    cloud = LocalCloud(fail={"show_auditlog_policy:rds-mysql-good": DENIED})
    assert result_of("rds_mysql_audit_log_enabled", fail={"show_auditlog_policy:rds-mysql-good": DENIED}) == {
        **EXPECTED["rds_mysql_audit_log_enabled"], "rds-mysql-good": "MANUAL",
    }
    assert "auditlog:rds-mysql-good" in cloud.rds.unavailable


def test_unreadable_parameters_are_manual_for_every_parameter_check():
    fail = {"show_instance_configuration": DENIED}
    for check_id in ("rds_postgresql_audit_log_enabled", "rds_postgresql_authentication_timeout_configured",
                     "rds_postgresql_password_encryption_secure"):
        assert set(result_of(check_id, fail=fail).values()) == {"MANUAL"}


# ------------------------------------------------------------------ scenario variants: the other outcome of each check
def _set(path, value):
    def apply(data):
        node = data
        for part in path[:-1]:
            node = node[part]
        node[path[-1]] = value
    return apply


def _pg_param(instance_id, name, value):
    def apply(data):
        params = data["regions"][APSE1]["configurations"][instance_id]
        for p in params:
            if p["name"] == name:
                p["value"] = value
                return
        params.append({"name": name, "value": value})
    return apply


def _with(check_id, **changes):
    return {**EXPECTED[check_id], **changes}


TIMEOUT = "rds_postgresql_authentication_timeout_configured"
PASSWORD = "rds_postgresql_password_encryption_secure"
TAGS = "rds_sqlserver_instance_tags_configured"
AUDIT_PG = "rds_postgresql_audit_log_enabled"

VARIANTS = [
    # authentication_timeout
    ("timeout exactly at the maximum passes", TIMEOUT,
     {"mutate": _pg_param("rds-pg-weak", "authentication_timeout", "60")}, _with(TIMEOUT, **{"rds-pg-weak": "PASS"})),
    ("timeout one second above the maximum fails", TIMEOUT,
     {"mutate": _pg_param("rds-pg-good", "authentication_timeout", "61")}, _with(TIMEOUT, **{"rds-pg-good": "FAIL"})),
    ("timeout 0 fails", TIMEOUT,
     {"mutate": _pg_param("rds-pg-good", "authentication_timeout", "0")}, _with(TIMEOUT, **{"rds-pg-good": "FAIL"})),
    ("a timeout that is not a number is manual", TIMEOUT,
     {"mutate": _pg_param("rds-pg-good", "authentication_timeout", "1min")}, _with(TIMEOUT, **{"rds-pg-good": "MANUAL"})),
    ("the maximum is configurable", TIMEOUT,
     {"audit_config": {"rds_postgresql_authentication_timeout_max_seconds": 20}}, _with(TIMEOUT, **{"rds-pg-good": "FAIL"})),
    ("a bad maximum falls back to 60", TIMEOUT,
     {"audit_config": {"rds_postgresql_authentication_timeout_max_seconds": "soon"}}, EXPECTED[TIMEOUT]),
    # password_encryption
    ("md5 counts when it is configured as secure", PASSWORD,
     {"audit_config": {"rds_postgresql_secure_password_encryption": ["scram-sha-256", "md5"]}},
     _with(PASSWORD, **{"rds-pg-weak": "PASS"})),
    ("the secure algorithm can be given as a single text", PASSWORD,
     {"audit_config": {"rds_postgresql_secure_password_encryption": "MD5"}},
     _with(PASSWORD, **{"rds-pg-weak": "PASS", "rds-pg-good": "FAIL"})),
    # pgaudit.log
    ("pgaudit.log all passes", AUDIT_PG,
     {"mutate": _pg_param("rds-pg-weak", "pgaudit.log", "all")}, _with(AUDIT_PG, **{"rds-pg-weak": "PASS"})),
    ("pgaudit.log with only excluded classes fails", AUDIT_PG,
     {"mutate": _pg_param("rds-pg-good", "pgaudit.log", "-read")}, _with(AUDIT_PG, **{"rds-pg-good": "FAIL"})),
    ("an empty pgaudit.log fails", AUDIT_PG,
     {"mutate": _pg_param("rds-pg-good", "pgaudit.log", "")}, _with(AUDIT_PG, **{"rds-pg-good": "FAIL"})),
    # port
    ("the port can come back as a text", "rds_postgresql_default_port_not_used",
     {"mutate": _set(["regions", APSE1, "instances", 3, "port"], "5432")},
     _with("rds_postgresql_default_port_not_used", **{"rds-pg-good": "FAIL"})),
    # tags
    ("one tag is enough without required keys", TAGS,
     {"mutate": _set(["regions", EUW101, "instances", 3, "tags"], [{"key": "x", "value": ""}])},
     _with(TAGS, **{"rds-sqlserver-untagged": "PASS"})),
    ("a required tag key that is present passes", TAGS,
     {"audit_config": {"rds_required_tag_keys": ["owner"]}}, _with(TAGS, **{"rds-sqlserver-untagged": "FAIL"})),
    ("a missing required tag key fails", TAGS,
     {"audit_config": {"rds_required_tag_keys": ["owner", "env"]}},
     _with(TAGS, **{"rds-sqlserver-tagged": "FAIL", "rds-sqlserver-untagged": "FAIL"})),
    # SSL / MySQL audit
    ("every MySQL instance has SSL", "rds_mysql_ssl_enabled",
     {"mutate": _set(["regions", APSE1, "instances", 1, "ssl_enabled"], True)},
     _with("rds_mysql_ssl_enabled", **{"rds-mysql-weak": "PASS"})),
    ("a MySQL audit policy with retention passes", "rds_mysql_audit_log_enabled",
     {"mutate": _set(["regions", APSE1, "auditlog_policies", "rds-mysql-weak", "keep_days"], 7)},
     _with("rds_mysql_audit_log_enabled", **{"rds-mysql-weak": "PASS"})),
    ("no instance at all gives no finding", "rds_mysql_ssl_enabled",
     {"mutate": lambda d: [r.update(instances=[]) for r in d["regions"].values()]}, {}),
]


@pytest.mark.parametrize("name,check_id,cloud_args,expected", VARIANTS, ids=[v[0] for v in VARIANTS])
def test_scenario_variants(name, check_id, cloud_args, expected):
    assert result_of(check_id, **cloud_args) == expected


def test_every_new_check_is_proven_to_pass_and_to_fail():
    """Across the base scenario and the variants each new check shows both a PASS and a FAIL."""
    seen = {c: set(EXPECTED[c].values()) for c in NEW_CHECKS}
    for _, check_id, _, expected in VARIANTS:
        if check_id in seen:
            seen[check_id] |= set(expected.values())
    missing = {c for c in NEW_CHECKS if not ({"PASS", "FAIL"} <= seen[c])}
    assert not missing, f"no PASS and FAIL scenario for: {sorted(missing)}"


def test_the_mariadb_instance_is_only_seen_by_the_engine_independent_checks():
    for check_id in NEW_CHECKS:
        assert "rds-mariadb" not in EXPECTED[check_id]
    for check_id in ("rds_backup_enabled", "rds_instance_disk_encryption", "rds_public_access"):
        assert "rds-mariadb" in EXPECTED[check_id]


# ------------------------------------------------------------------ audit config file (config/audit_config/rds.yaml)
def test_the_rds_audit_config_file_is_loaded_by_default():
    assert (service_audit_config_directory / "rds.yaml").is_file()
    assert LocalCloud().rds.audit_config["rds_postgresql_authentication_timeout_max_seconds"] == 60


def test_the_file_and_the_built_in_defaults_say_the_same():
    assert load_service_audit_config("huaweicloud", "rds") == RDS_CONFIG_DEFAULTS


def test_every_input_in_the_file_is_documented():
    text = (service_audit_config_directory / "rds.yaml").read_text(encoding="utf-8")
    for name in RDS_CONFIG_DEFAULTS:
        assert f"\n  {name}:" in text, name
    yaml.safe_load(text)


def test_values_in_the_users_config_beat_the_rds_file():
    file_says = {"rds_postgresql_authentication_timeout_max_seconds": 20}
    with mock.patch(LOADER, return_value=file_says):
        cloud = LocalCloud()
    assert statuses(run_check(TIMEOUT, cloud))["rds-pg-good"] == "FAIL"
    with mock.patch(LOADER, return_value=file_says):
        cloud = LocalCloud(audit_config={"rds_postgresql_authentication_timeout_max_seconds": 60})
    assert statuses(run_check(TIMEOUT, cloud)) == EXPECTED[TIMEOUT]


def test_checks_still_work_when_there_is_no_rds_file():
    with mock.patch(LOADER, return_value={}):
        cloud = LocalCloud()
    assert statuses(run_check(TIMEOUT, cloud)) == EXPECTED[TIMEOUT]
    assert statuses(run_check(TAGS, cloud)) == EXPECTED[TAGS]
