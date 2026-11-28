"""
Run the new WAF checks against the local cloud (no network, no credentials).

    pytest local_test/test_waf_checks_local_data.py -v

The check classes and waf_service.py are the real, unchanged ones. Only the Huawei
Cloud client is replaced by local_test/waf_local_cloud.py. The existing waf_enabled
check is not repeated here.
"""
import json
from unittest import mock

import huaweicloudsdkwaf.v1.model as sdk
import pytest

from huaweicloud_compliance.config.config import (
    load_service_audit_config,
    service_audit_config_directory,
)
from huaweicloud_compliance.providers.huaweicloud.services.waf.waf_service import (
    WAF_CONFIG_DEFAULTS,
    ip_in_networks,
    parse_tls_version,
)
from local_test.waf_local_cloud import (
    ACCOUNT_ID,
    HERE,
    LocalApiError,
    LocalCloud,
    LocalWAFClient,
    build_model,
    discover_waf_check_ids,
    run_check,
)

EXPECTED = {
    k: v
    for k, v in json.loads((HERE / "expected_waf_results.json").read_text(encoding="utf-8")).items()
    if not k.startswith("_")
}
CHECK_IDS = discover_waf_check_ids()
A, B = "ap-southeast-1", "la-south-2"
DENIED = LocalApiError("access denied", 403, "WAF.0003")


@pytest.fixture(scope="module")
def cloud():
    return LocalCloud()


def statuses(findings):
    result = {f.resource_id: f.status for f in findings}
    assert len(result) == len(findings), "a check returned two findings for the same resource"
    return result


def result_of(check_id, **cloud_args):
    return statuses(run_check(check_id, LocalCloud(**cloud_args)))


def findings_of(check_id, **cloud_args):
    return {f.resource_id: f for f in run_check(check_id, LocalCloud(**cloud_args))}


# ------------------------------------------------------------------ base scenario
@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_check_results_match_expected(check_id, cloud):
    assert statuses(run_check(check_id, cloud)) == EXPECTED[check_id]


@pytest.mark.parametrize("page_cap", [1, 2])
@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_results_do_not_change_when_api_is_paginated(check_id, page_cap):
    assert statuses(run_check(check_id, LocalCloud(page_cap=page_cap))) == EXPECTED[check_id]


@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_findings_have_region_arn_and_text(check_id, cloud):
    findings = run_check(check_id, cloud)
    assert findings
    for f in findings:
        assert f.region in (A, B)
        assert f.resource_arn.startswith(f"huaweicloud:waf:{f.region}:{ACCOUNT_ID}:")
        assert f.status in ("PASS", "FAIL", "MANUAL")
        assert f.status_extended


def test_new_checks_are_the_rules_without_an_existing_check():
    assert set(CHECK_IDS) == set(EXPECTED)
    rules = {
        "waf_lts_logging_enabled": "HC.WAF.001", "waf_domain_protection_enabled": "HC.WAF.002",
        "waf_geolocation_policy_configured": "HC.WAF.003", "waf_origin_ecs_allows_only_waf_ips": "HC.WAF.004",
        "waf_policy_block_mode_enabled": "HC.WAF.006", "waf_event_alarm_notification_enabled": "HC.WAF.007",
        "waf_domain_has_protection_policy": "HC.WAF.008", "waf_policy_protection_rules_configured": "HC.WAF.009",
        "waf_certificate_managed_in_ccm": "HC.WAF.012", "waf_domain_tls_version_secure": "HC.WAF.013",
        "waf_policy_cc_protection_enabled": "HC.WAF.014", "waf_policy_information_leakage_prevention_configured": "HC.WAF.015",
    }
    assert set(rules) == set(CHECK_IDS)
    for check_id, rule in rules.items():
        path = HERE.parent / "huaweicloud_compliance/providers/huaweicloud/services/waf" / check_id / f"{check_id}.metadata.json"
        assert f"Huawei baseline rule {rule}." in json.loads(path.read_text())["Notes"]


# ------------------------------------------------------------------ service (local API -> service models)
def test_service_collects_every_dataset_of_every_region(cloud):
    waf = cloud.waf
    assert waf.unavailable == set()
    assert len(waf.instances) == 1 and len(waf.hosts) == 7 and len(waf.policies) == 4
    assert {h.id for h in waf.hosts.values() if h.mode == "premium"} == {"p-portal"}
    assert sorted(waf.lts_configs) == [f"{A}:0", f"{A}:ep-2", f"{B}:0"]
    assert waf.source_ips[A] == ["198.51.100.10", "198.51.100.11"]
    assert len(waf.notice_configs) == 2


def test_tls_protocol_and_certificate_come_from_the_domain_details_not_the_list(cloud):
    listed = cloud.clients[A].list_host(sdk.ListHostRequest(page=1, pagesize=100))
    assert all(getattr(h, "protocol", None) is None for h in listed.items)  # the list has no such fields
    host = cloud.waf.hosts["h-shop"]
    assert (host.protocol, host.tls, host.certificate_id, host.details_loaded) == ("HTTPS", "TLS v1.2", "cert-ccm-1", True)
    assert cloud.waf.hosts["p-portal"].tls == "TLS v1.1"  # dedicated mode uses show_premium_host


def test_ccm_certificates_are_the_ones_only_returned_when_query_scm_is_true(cloud):
    assert {i: c.managed_in_ccm for i, c in cloud.waf.certificates.items()} == {
        "cert-waf-1": False, "cert-spare": False, "cert-ccm-1": True, "cert-ccm-2": True, "cert-ccm-3": True}


def test_a_certificate_in_use_by_a_domain_is_still_found():
    # the local API returns certificates in use only for host=true; both values are read
    def bind(data):
        data["regions"][A]["certificates"]["scm"][0]["bind_host"] = [{"id": "h-shop", "hostname": "shop.example.com"}]
        data["regions"][A]["certificates"]["waf"][0]["bind_host"] = [{"id": "h-api", "hostname": "api.example.com"}]
    assert result_of("waf_certificate_managed_in_ccm", mutate=bind) == EXPECTED["waf_certificate_managed_in_ccm"]


def test_requests_follow_the_limits_of_the_real_api():
    client = LocalCloud().clients[A]
    assert client.calls.count("list_certificates") == 4 and client.calls.count("show_host") == 5
    assert client.calls.count("show_premium_host") == 1 and client.calls.count("show_lts_info_config") == 2
    for method in ("list_cc_rules", "list_custom_rules", "list_whiteblackip_rule", "list_geoip_rule", "list_antileakage_rules", "list_privacy_rule"):
        assert client.calls.count(method) == 3  # once per policy of region A


def test_the_local_api_rejects_what_the_real_api_rejects():
    client = LocalCloud().clients[A]
    with pytest.raises(LocalApiError):
        client.list_host(sdk.ListHostRequest(page=1, pagesize=500))
    with pytest.raises(LocalApiError):
        client.list_premium_host(sdk.ListPremiumHostRequest(page=1, pagesize=10))  # strings are required here
    with pytest.raises(LocalApiError):
        client.list_cc_rules(sdk.ListCcRulesRequest(page=1, pagesize=10))  # policy_id is required
    with pytest.raises(LocalApiError):
        client.show_lts_info_config(sdk.ShowLtsInfoConfigRequest(enterprise_project_id="nope"))
    with pytest.raises(LocalApiError):
        client.show_host(sdk.ShowHostRequest(instance_id="missing"))


def test_local_data_rejects_fields_the_sdk_does_not_have():
    with pytest.raises(ValueError, match="not_a_field"):
        build_model(sdk.PolicyResponse, {"id": "x", "not_a_field": 1})
    with pytest.raises(ValueError, match="Unknown section"):
        LocalWAFClient("r", {"host": []})


def test_paging_really_uses_several_pages():
    client = LocalCloud(page_cap=1).clients[A]
    assert client.calls.count("list_host") == 5 and client.calls.count("list_policy") == 3


# ------------------------------------------------------------------ data that cannot be read -> MANUAL, other regions unaffected
@pytest.mark.parametrize("method,check_id,manual_id,other_region", [
    ("show_lts_info_config", "waf_lts_logging_enabled", f"{ACCOUNT_ID}-{A}-lts", {f"{B}-0-lts": "FAIL"}),
    ("list_host", "waf_domain_protection_enabled", f"{ACCOUNT_ID}-{A}-hosts", {"h-sa": "PASS"}),
    ("list_policy", "waf_domain_has_protection_policy", f"{ACCOUNT_ID}-{A}-policies", {"h-sa": "PASS"}),
    ("list_policy", "waf_geolocation_policy_configured", f"{ACCOUNT_ID}-{A}-policies", {"pol-sa": "PASS"}),
    ("list_geoip_rule", "waf_geolocation_policy_configured", f"{ACCOUNT_ID}-{A}-rules", {"pol-sa": "PASS"}),
    ("list_cc_rules", "waf_policy_cc_protection_enabled", f"{ACCOUNT_ID}-{A}-rules", {"pol-sa": "PASS"}),
    ("list_antileakage_rules", "waf_policy_information_leakage_prevention_configured", f"{ACCOUNT_ID}-{A}-rules", {"pol-sa": "PASS"}),
    ("list_privacy_rule", "waf_policy_protection_rules_configured", f"{ACCOUNT_ID}-{A}-rules", {"pol-sa": "PASS"}),
    ("list_notice_configs", "waf_event_alarm_notification_enabled", f"{ACCOUNT_ID}-{A}-notice-configs", {f"{B}-alarm-notification": "FAIL"}),
    ("list_certificates", "waf_certificate_managed_in_ccm", f"{ACCOUNT_ID}-{A}-certificates", {"h-sa": "PASS"}),
    ("show_source_ip", "waf_origin_ecs_allows_only_waf_ips", f"{ACCOUNT_ID}-{A}-source-ips", {"h-sa:203.0.113.60:443": "PASS"}),
    ("list_host", "waf_origin_ecs_allows_only_waf_ips", f"{ACCOUNT_ID}-{A}-hosts", {"h-sa:203.0.113.60:443": "PASS"}),
    ("list_host", "waf_domain_tls_version_secure", f"{ACCOUNT_ID}-{A}-hosts", {"h-sa": "PASS"}),
])
def test_unreadable_data_gives_manual_in_that_region_only(method, check_id, manual_id, other_region):
    result = result_of(check_id, fail={f"{A}:{method}": DENIED})
    assert result[manual_id] == "MANUAL"
    for resource_id, status in other_region.items():
        assert result[resource_id] == status
    a_resources = {r for r, s in result.items() if r != manual_id and r in EXPECTED[check_id] and s != "MANUAL"}
    in_b = {r for r in other_region}
    assert a_resources <= in_b, "region A resources must not get a verdict from data that could not be read"


def test_one_domain_with_unreadable_details_does_not_hide_the_others():
    result = result_of("waf_domain_tls_version_secure", fail={"show_host": DENIED})
    assert {k: v for k, v in result.items() if k == "p-portal"} == {"p-portal": "FAIL"}  # dedicated mode has its own call
    assert {v for k, v in result.items() if k != "p-portal"} == {"MANUAL"}


def test_a_failure_in_all_regions_gives_one_manual_per_region():
    result = result_of("waf_lts_logging_enabled", fail={"show_lts_info_config": DENIED})
    assert set(result.values()) == {"MANUAL"} and len(result) == 2


# ------------------------------------------------------------------ scenario variants
def _set(path, value):
    def apply(data):
        node = data
        for part in path[:-1]:
            node = node[part]
        node[path[-1]] = value
    return apply


def _find(items, item_id):
    return next(i for i in items if i["id"] == item_id)


def _edit(region, section, item_id, **fields):
    def apply(data):
        _find(data["regions"][region][section], item_id).update(fields)
    return apply


def _option(region, policy_id, **options):
    def apply(data):
        _find(data["regions"][region]["policies"], policy_id)["options"].update(options)
    return apply


def _all(*changes):
    def apply(data):
        for change in changes:
            change(data)
    return apply


LTS = "waf_lts_logging_enabled"
PROT = "waf_domain_protection_enabled"
GEO = "waf_geolocation_policy_configured"
ORIGIN = "waf_origin_ecs_allows_only_waf_ips"
BLOCK = "waf_policy_block_mode_enabled"
ALARM = "waf_event_alarm_notification_enabled"
HASPOL = "waf_domain_has_protection_policy"
RULES = "waf_policy_protection_rules_configured"
CERT = "waf_certificate_managed_in_ccm"
TLS = "waf_domain_tls_version_secure"
CC = "waf_policy_cc_protection_enabled"
LEAK = "waf_policy_information_leakage_prevention_configured"
LTS_BASE, PROT_BASE, ORIGIN_BASE = EXPECTED[LTS], EXPECTED[PROT], EXPECTED[ORIGIN]
GEO_BASE, BLOCK_BASE, RULES_BASE = EXPECTED[GEO], EXPECTED[BLOCK], EXPECTED[RULES]
CERT_BASE, TLS_BASE, CC_BASE, LEAK_BASE = EXPECTED[CERT], EXPECTED[TLS], EXPECTED[CC], EXPECTED[LEAK]
ALARM_A, ALARM_B = f"{A}-alarm-notification", f"{B}-alarm-notification"
SECOND_ORIGIN = "h-old:203.0.113.10:8443"

VARIANTS = [
    # ---- HC.WAF.001 LTS
    ("only the access stream is required", LTS, {"audit_config": {"waf_lts_required_streams": ["access"]}}, {**LTS_BASE, f"{B}-0-lts": "PASS"}),
    ("invalid streams fall back to both", LTS, {"audit_config": {"waf_lts_required_streams": ["nothing"]}}, LTS_BASE),
    ("a missing log group fails", LTS, {"mutate": _set(["regions", A, "lts", "0", "lts_id_info", "lts_group_id"], "")}, {**LTS_BASE, f"{A}-0-lts": "FAIL"}),
    ("a missing project configuration makes the region MANUAL", LTS, {"mutate": _set(["regions", A, "lts"], {"0": {"id": "x", "enabled": True}})},
     {f"{ACCOUNT_ID}-{A}-lts": "MANUAL", f"{B}-0-lts": "FAIL"}),
    ("a region without WAF resources is not evaluated", LTS,
     {"mutate": _all(_set(["regions", B, "hosts"], []), _set(["regions", B, "lts"], {}))}, {f"{A}-0-lts": "PASS", f"{A}-ep-2-lts": "FAIL"}),
    # ---- HC.WAF.002 protection
    ("domain access is not required", PROT, {"audit_config": {"waf_require_domain_access": False}}, {**PROT_BASE, "h-api": "PASS"}),
    ("a paused domain that is resumed passes", PROT, {"mutate": _edit(A, "hosts", "h-blog", protect_status=1)}, {**PROT_BASE, "h-blog": "PASS"}),
    ("an unknown protection status fails", PROT, {"mutate": _edit(A, "hosts", "h-shop", protect_status=7)}, {**PROT_BASE, "h-shop": "FAIL"}),
    # ---- HC.WAF.003 geolocation
    ("unused policies can be evaluated", GEO, {"audit_config": {"waf_evaluate_unbound_policies": True}}, {**GEO_BASE, "pol-unbound": "PASS"}),
    ("a policy that a domain names is in use even if the policy lists no domain", GEO,
     {"mutate": _edit(A, "hosts", "h-legacy", policyid="pol-unbound")}, {**GEO_BASE, "pol-unbound": "PASS"}),
    ("a disabled geolocation rule does not count", GEO,
     {"mutate": _set(["regions", A, "rules", "geoip", "pol-strict", 0, "status"], 0)}, {**GEO_BASE, "pol-strict": "FAIL"}),
    ("geolocation switched off", GEO, {"mutate": _option(B, "pol-sa", geoip=False)}, {**GEO_BASE, "pol-sa": "FAIL"}),
    # ---- HC.WAF.004 origins
    ("WAF IPs need not be allowed", ORIGIN, {"audit_config": {"waf_origin_require_waf_ips_allowed": False}}, {**ORIGIN_BASE, "h-api:203.0.113.30:443": "PASS"}),
    ("unknown WAF IPs give MANUAL unless the origin is open", ORIGIN, {"mutate": _set(["regions", A, "source_ips"], [])},
     {**ORIGIN_BASE, "h-shop:203.0.113.10:443": "MANUAL", "h-api:203.0.113.30:443": "MANUAL"}),
    ("a security group that cannot be found gives MANUAL", ORIGIN,
     {"mutate": lambda d: d["security_groups"].__delitem__(2)}, {**ORIGIN_BASE, "h-api:203.0.113.30:443": "MANUAL"}),
    ("a port range that includes the origin port counts", ORIGIN,
     {"mutate": lambda d: d["security_groups"][1]["rules"].__setitem__(0, {**d["security_groups"][1]["rules"][0], "port_range_min": 1, "port_range_max": 1000})}, ORIGIN_BASE),
    ("a port range that excludes the origin port does not", ORIGIN,
     {"mutate": lambda d: d["security_groups"][1]["rules"].__setitem__(0, {**d["security_groups"][1]["rules"][0], "port_range_min": 1000, "port_range_max": 2000})},
     {**ORIGIN_BASE, "h-blog:203.0.113.20:80": "FAIL"}),
    ("a rule that allows every port counts", ORIGIN,
     {"mutate": lambda d: d["security_groups"][1]["rules"].__setitem__(0, {**d["security_groups"][1]["rules"][0], "port_range_min": None, "port_range_max": None})}, ORIGIN_BASE),
    ("an ICMP rule does not open the port", ORIGIN,
     {"mutate": lambda d: d["security_groups"][1]["rules"].__setitem__(0, {**d["security_groups"][1]["rules"][0], "protocol": "icmp"}),
      "audit_config": {"waf_origin_require_waf_ips_allowed": False}}, {**ORIGIN_BASE, "h-blog:203.0.113.20:80": "PASS", "h-api:203.0.113.30:443": "PASS"}),
    ("an outbound or deny rule does not open the port", ORIGIN,
     {"mutate": lambda d: d["security_groups"][1]["rules"].__setitem__(0, {**d["security_groups"][1]["rules"][0], "direction": "egress"}),
      "audit_config": {"waf_origin_require_waf_ips_allowed": False}}, {**ORIGIN_BASE, "h-blog:203.0.113.20:80": "PASS", "h-api:203.0.113.30:443": "PASS"}),
    ("a deny rule does not open the port", ORIGIN,
     {"mutate": lambda d: d["security_groups"][1]["rules"].__setitem__(0, {**d["security_groups"][1]["rules"][0], "action": "deny"}),
      "audit_config": {"waf_origin_require_waf_ips_allowed": False}}, {**ORIGIN_BASE, "h-blog:203.0.113.20:80": "PASS", "h-api:203.0.113.30:443": "PASS"}),
    ("an IPv6 rule is ignored", ORIGIN,
     {"mutate": lambda d: d["security_groups"][1]["rules"].__setitem__(0, {**d["security_groups"][1]["rules"][0], "ethertype": "IPv6", "remote_ip_prefix": "::/0"}),
      "audit_config": {"waf_origin_require_waf_ips_allowed": False}}, {**ORIGIN_BASE, "h-blog:203.0.113.20:80": "PASS", "h-api:203.0.113.30:443": "PASS"}),
    ("another origin on a known ECS is evaluated", ORIGIN,
     {"mutate": _edit(A, "hosts", "h-old", server=[{"front_protocol": "HTTPS", "back_protocol": "HTTPS", "address": "203.0.113.10", "port": 8443, "type": "ipv4"}])},
     {**ORIGIN_BASE, SECOND_ORIGIN: "FAIL"}),
    ("an origin that is no ECS is skipped", ORIGIN, {"mutate": lambda d: d["ecs_instances"].clear()}, {}),
    ("dedicated mode domains are not evaluated", ORIGIN, {"mutate": _set(["regions", A, "hosts"], [])}, {"h-sa:203.0.113.60:443": "PASS"}),
    # ---- HC.WAF.006 block mode
    ("block mode set", BLOCK, {"mutate": _edit(A, "policies", "pol-basic", action={"category": "block"})}, {**BLOCK_BASE, "pol-basic": "PASS"}),
    ("basic protection switched off", BLOCK, {"mutate": _option(A, "pol-strict", webattack=False)}, {**BLOCK_BASE, "pol-strict": "FAIL"}),
    ("unused policies can be evaluated", BLOCK, {"audit_config": {"waf_evaluate_unbound_policies": True}}, {**BLOCK_BASE, "pol-unbound": "PASS"}),
    # ---- HC.WAF.007 alarm
    ("only alert notices count", ALARM, {"audit_config": {"waf_alarm_notice_classes": ["alert_notice"]}}, {ALARM_A: "PASS", ALARM_B: "FAIL"}),
    ("only certificate notices count", ALARM, {"audit_config": {"waf_alarm_notice_classes": ["cert_notice"]}}, {ALARM_A: "FAIL", ALARM_B: "FAIL"}),
    ("notice classes are compared without case", ALARM, {"audit_config": {"waf_alarm_notice_classes": ["ALERT_NOTICE"]}}, {ALARM_A: "PASS", ALARM_B: "FAIL"}),
    ("a notification without a topic does not count", ALARM, {"mutate": _edit(A, "notice_configs", "n1", topic_urn="")}, {ALARM_A: "FAIL", ALARM_B: "FAIL"}),
    ("a switched-off notification does not count", ALARM, {"mutate": _edit(A, "notice_configs", "n1", enabled=False)}, {ALARM_A: "FAIL", ALARM_B: "FAIL"}),
    ("a region without WAF resources is not evaluated", ALARM,
     {"mutate": _all(_set(["regions", B, "hosts"], []), _set(["regions", B, "policies"], []), _set(["regions", B, "lts"], {}))}, {ALARM_A: "PASS"}),
    # ---- HC.WAF.008 policy bound
    ("a domain bound to an existing policy passes", HASPOL, {"mutate": _edit(A, "hosts", "h-old", policyid="pol-basic")}, {**EXPECTED[HASPOL], "h-old": "PASS"}),
    # ---- HC.WAF.009 rules
    ("five rule types required", RULES, {"audit_config": {"waf_min_rule_types_configured": 5}}, {**RULES_BASE, "pol-strict": "FAIL"}),
    ("an invalid minimum falls back to one", RULES, {"audit_config": {"waf_min_rule_types_configured": 10}}, RULES_BASE),
    ("only IP rules count and they are disabled", RULES, {"audit_config": {"waf_required_rule_types": ["whiteblackip"]}}, {**RULES_BASE, "pol-strict": "FAIL"}),
    ("two types of geo and cc", RULES, {"audit_config": {"waf_required_rule_types": ["geoip", "cc"], "waf_min_rule_types_configured": 2}}, RULES_BASE),
    ("a switch that is off hides its rules", RULES, {"mutate": _option(A, "pol-strict", cc=False, custom=False, geoip=False, antileakage=False)}, {**RULES_BASE, "pol-strict": "FAIL"}),
    ("unknown rule types fall back to all", RULES, {"audit_config": {"waf_required_rule_types": ["magic"]}}, RULES_BASE),
    # ---- HC.WAF.012 certificates
    ("CCM list empty: certificates are not found", CERT, {"mutate": _set(["regions", A, "certificates", "scm"], [])},
     {"h-api": "FAIL", "h-legacy": "MANUAL", "h-old": "MANUAL", "p-portal": "MANUAL", "h-shop": "MANUAL", "h-sa": "PASS"}),
    ("an HTTPS domain without a certificate is MANUAL", CERT, {"mutate": _set(["regions", A, "host_details", "h-shop", "certificateid"], None)}, {**CERT_BASE, "h-shop": "MANUAL"}),
    ("a domain that is switched to a CCM certificate passes", CERT, {"mutate": _set(["regions", A, "host_details", "h-api", "certificateid"], "cert-ccm-2")}, {**CERT_BASE, "h-api": "PASS"}),
    # ---- HC.WAF.013 TLS
    ("TLS 1.0 is accepted", TLS, {"audit_config": {"waf_min_tls_version": "1.0"}}, {**TLS_BASE, "h-old": "PASS", "p-portal": "PASS"}),
    ("TLS 1.3 is required", TLS, {"audit_config": {"waf_min_tls_version": "TLS v1.3"}},
     {"h-api": "FAIL", "h-blog": "FAIL", "h-legacy": "FAIL", "h-old": "FAIL", "p-portal": "FAIL", "h-shop": "FAIL", "h-sa": "FAIL"}),
    ("the limit can be a number", TLS, {"audit_config": {"waf_min_tls_version": 1.1}}, {**TLS_BASE, "p-portal": "PASS"}),
    ("an invalid limit falls back to TLS 1.2", TLS, {"audit_config": {"waf_min_tls_version": "9.9"}}, TLS_BASE),
    ("a missing TLS setting is MANUAL", TLS, {"mutate": _set(["regions", A, "host_details", "h-shop", "tls"], None)}, {**TLS_BASE, "h-shop": "MANUAL"}),
    ("a domain that serves HTTP only fails", TLS, {"mutate": _set(["regions", A, "host_details", "h-shop", "protocol"], "HTTP")},
     {**TLS_BASE, "h-shop": "PASS"}),
    # ---- HC.WAF.014 CC
    ("a log-only CC rule does not count", CC, {"mutate": _set(["regions", A, "rules", "cc", "pol-strict", 0, "action"], {"category": "log"})}, {**CC_BASE, "pol-strict": "FAIL"}),
    ("a log-only CC rule counts when accepted", CC,
     {"mutate": _set(["regions", A, "rules", "cc", "pol-strict", 0, "action"], {"category": "log"}), "audit_config": {"waf_cc_accept_log_only": True}}, CC_BASE),
    ("CC protection on without rules fails", CC, {"mutate": _set(["regions", A, "rules", "cc"], {})}, {**CC_BASE, "pol-strict": "FAIL"}),
    ("unused policies can be evaluated", CC, {"audit_config": {"waf_evaluate_unbound_policies": True}}, {**CC_BASE, "pol-unbound": "FAIL"}),
    # ---- HC.WAF.015 information leakage
    ("a disabled leakage rule does not count", LEAK, {"mutate": _set(["regions", A, "rules", "antileakage", "pol-strict", 0, "status"], 0)}, {**LEAK_BASE, "pol-strict": "FAIL"}),
    ("leakage prevention switched off", LEAK, {"mutate": _option(B, "pol-sa", antileakage=False)}, {**LEAK_BASE, "pol-sa": "FAIL"}),
]


@pytest.mark.parametrize("name,check_id,cloud_args,expected", VARIANTS, ids=[f"{v[1]}: {v[0]}" for v in VARIANTS])
def test_scenario_variants(name, check_id, cloud_args, expected):
    assert result_of(check_id, **cloud_args) == expected


def test_every_check_is_proven_to_pass_and_to_fail():
    seen = {c: set(EXPECTED[c].values()) for c in CHECK_IDS}
    for _, check_id, _, expected in VARIANTS:
        seen[check_id] |= set(expected.values())
    missing = [c for c in CHECK_IDS if not {"PASS", "FAIL"} <= seen[c]]
    assert not missing, f"no PASS and FAIL scenario for: {missing}"


# ------------------------------------------------------------------ messages carry the details people need
def test_origin_message_names_the_missing_waf_ip():
    assert "198.51.100.11" in findings_of(ORIGIN)["h-api:203.0.113.30:443"].status_extended


def test_tls_message_for_a_domain_that_also_serves_http_mentions_the_redirect(cloud):
    texts = {f.resource_id: f.status_extended for f in run_check(TLS, cloud)}
    assert "redirect" in texts["h-legacy"] and "redirect" not in texts["h-shop"]


def test_lts_message_names_the_missing_stream():
    assert "attack log stream" in findings_of(LTS)[f"{B}-0-lts"].status_extended


def test_rule_message_names_the_configured_types(cloud):
    text = {f.resource_id: f.status_extended for f in run_check(RULES, cloud)}["pol-strict"]
    assert "cc, custom, geoip, antileakage" in text and "whiteblackip" not in text


# ------------------------------------------------------------------ helper logic
@pytest.mark.parametrize("value,expected", [("TLS v1.2", 1.2), ("TLSv1.1", 1.1), (1.0, 1.0), ("1.3", 1.3), ("", None), (None, None), ("old", None)])
def test_parse_tls_version(value, expected):
    assert parse_tls_version(value) == expected


@pytest.mark.parametrize("address,networks,expected", [
    ("198.51.100.10", ["198.51.100.0/24"], True), ("198.51.100.10", ["198.51.100.10/32"], True), ("198.51.100.10", ["198.51.101.0/24"], False),
    ("198.51.100.10", ["junk", "198.51.100.0/24"], True), ("junk", ["198.51.100.0/24"], False), ("2001:db8::1", ["198.51.100.0/24"], False),
    ("198.51.100.0/25", ["198.51.100.0/24"], True)])
def test_ip_in_networks(address, networks, expected):
    assert ip_in_networks(address, networks) is expected


# ------------------------------------------------------------------ audit config file (config/audit_config/waf.yaml)
def test_the_waf_audit_config_file_is_loaded_by_default():
    assert (service_audit_config_directory / "waf.yaml").is_file()
    config = LocalCloud(use_local_audit_config=False).waf.audit_config
    assert config["waf_min_tls_version"] == "1.2" and config["waf_lts_required_streams"] == ["access", "attack"]


def test_the_file_and_the_built_in_defaults_say_the_same():
    assert load_service_audit_config("huaweicloud", "waf") == WAF_CONFIG_DEFAULTS


def test_the_local_audit_config_matches_the_defaults():
    from local_test.waf_local_cloud import load_local_audit_config
    assert load_local_audit_config() == WAF_CONFIG_DEFAULTS


def test_values_in_the_users_config_beat_the_waf_file():
    loader = "huaweicloud_compliance.providers.huaweicloud.services.waf.waf_service.load_service_audit_config"
    with mock.patch(loader, return_value={"waf_min_tls_version": "1.0"}):
        assert statuses(run_check(TLS, LocalCloud(use_local_audit_config=False)))["h-old"] == "PASS"
    with mock.patch(loader, return_value={"waf_min_tls_version": "1.0"}):
        cloud = LocalCloud(use_local_audit_config=False, audit_config={"waf_min_tls_version": "1.2"})
    assert statuses(run_check(TLS, cloud))["h-old"] == "FAIL"


def test_checks_still_work_when_there_is_no_waf_file():
    loader = "huaweicloud_compliance.providers.huaweicloud.services.waf.waf_service.load_service_audit_config"
    with mock.patch(loader, return_value={}):
        cloud = LocalCloud(use_local_audit_config=False)
    assert statuses(run_check(TLS, cloud)) == TLS_BASE
