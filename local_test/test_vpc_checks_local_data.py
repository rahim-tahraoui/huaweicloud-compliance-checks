"""
Run the new VPC checks against the local cloud (no network, no credentials).

    pytest local_test/test_vpc_checks_local_data.py -v

The check classes and vpc_service.py are the real, unchanged ones. Only the Huawei
Cloud client is replaced by local_test/vpc_local_cloud.py. The checks that already
existed for VPC (security group checks) are not repeated here.
"""
import json
from unittest import mock

import huaweicloudsdkvpc.v2.model as sdk
import pytest

from huaweicloud_compliance.config.config import (
    load_service_audit_config,
    service_audit_config_directory,
)
from huaweicloud_compliance.providers.huaweicloud.services.vpc.vpc_service import (
    VPC_CONFIG_DEFAULTS,
    FlowLog,
    NetworkAclRule,
    expand_ports,
    parse_port_ranges,
    route_is_broad,
)
from local_test.vpc_local_cloud import (
    ACCOUNT_ID,
    HERE,
    LocalApiError,
    LocalCloud,
    LocalVPCClient,
    build_model,
    discover_vpc_check_ids,
    load_local_data,
    run_check,
)

EXPECTED = {
    k: v
    for k, v in json.loads((HERE / "expected_vpc_results.json").read_text(encoding="utf-8")).items()
    if not k.startswith("_")
}
CHECK_IDS = discover_vpc_check_ids()
A, B = "ap-southeast-1", "la-south-2"
DENIED = LocalApiError("access denied", 403, "VPC.0003")


@pytest.fixture(scope="module")
def cloud():
    return LocalCloud()


def statuses(findings):
    result = {f.resource_id: f.status for f in findings}
    assert len(result) == len(findings), "a check returned two findings for the same resource"
    return result


def result_of(check_id, **cloud_args):
    return statuses(run_check(check_id, LocalCloud(**cloud_args).vpc))


def findings_of(check_id, **cloud_args):
    return {f.resource_id: f for f in run_check(check_id, LocalCloud(**cloud_args).vpc)}


# ------------------------------------------------------------------ base scenario
@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_check_results_match_expected(check_id, cloud):
    assert statuses(run_check(check_id, cloud.vpc)) == EXPECTED[check_id]


@pytest.mark.parametrize("page_cap", [1, 2])
@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_results_do_not_change_when_api_is_paginated(check_id, page_cap):
    assert statuses(run_check(check_id, LocalCloud(page_cap=page_cap).vpc)) == EXPECTED[check_id]


@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_findings_have_region_arn_and_text(check_id, cloud):
    findings = run_check(check_id, cloud.vpc)
    assert findings
    for f in findings:
        assert f.region in (A, B)
        assert f.resource_arn.startswith(f"huaweicloud:vpc:{f.region}:{ACCOUNT_ID}:")
        assert f.status in ("PASS", "FAIL", "MANUAL")
        assert f.status_extended


@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_every_finding_is_attributed_to_the_region_of_its_resource(check_id, cloud):
    region_of = {}
    for region, region_data in load_local_data()["regions"].items():
        for key, items in region_data.items():
            for item in items if isinstance(items, list) else []:
                if isinstance(item, dict) and "id" in item:
                    region_of[item["id"]] = region
                if isinstance(item, dict) and "resource_id" in item:
                    region_of[item["resource_id"]] = region
    for f in run_check(check_id, cloud.vpc):
        assert region_of[f.resource_id] == f.region


def test_new_checks_are_the_four_rules_without_an_existing_check():
    assert set(CHECK_IDS) == set(EXPECTED) == {
        "vpc_flow_log_enabled", "vpc_network_acl_restricts_risky_ports",
        "vpc_peering_least_privilege", "vpc_security_group_required_tags",
    }
    rules = {}
    for check_id in CHECK_IDS:
        path = HERE.parent / "huaweicloud_compliance/providers/huaweicloud/services/vpc" / check_id / f"{check_id}.metadata.json"
        rules[check_id] = json.loads(path.read_text())["Notes"]
    for check_id, rule in {"vpc_flow_log_enabled": "HC.VPC.001", "vpc_network_acl_restricts_risky_ports": "HC.VPC.004",
                           "vpc_peering_least_privilege": "HC.VPC.006", "vpc_security_group_required_tags": "HC.VPC.007"}.items():
        assert f"Huawei baseline rule {rule}." in rules[check_id]


# ------------------------------------------------------------------ service (local API -> service models)
def test_service_collects_every_dataset_of_every_region(cloud):
    vpc = cloud.vpc
    assert vpc.unavailable == set()
    assert len(vpc.vpcs) == 5 and len(vpc.subnets) == 8 and len(vpc.flow_logs) == 7
    assert len(vpc.acl_groups) == 7 and len(vpc.acl_policies) == 5 and len(vpc.acl_rules) == 9
    assert len(vpc.peerings) == 6 and len(vpc.security_groups) == 5
    assert vpc.security_group_tags["sg-sa"] == {"environment": "dev", "owner": "carol@example.com", "team": "sa"}


def test_routes_come_from_show_route_table_because_the_list_has_none(cloud):
    # the local list call returns no routes, exactly like the real one
    listed = cloud.clients[A].list_route_tables(sdk.ListRouteTablesRequest(limit=10))
    assert all(getattr(t, "routes", None) is None for t in listed.routetables)
    assert cloud.clients[A].calls.count("show_route_table") == 2  # one per table in region A
    assert {(r.destination, r.peering_id) for r in cloud.vpc.peering_routes if r.region == A} == {
        ("10.1.1.0/24", "pc-prod-dev"), ("10.0.0.0/8", "pc-prod-partner"),
        ("10.0.1.0/24", "pc-prod-dev"), ("0.0.0.0/0", "pc-dev-legacy"),
    }
    assert {r.source for r in cloud.vpc.peering_routes} >= {"route table prod-default", "VPC route"}


def test_local_routes_of_other_types_are_ignored(cloud):
    assert all(r.destination != "10.0.0.0/16" for r in cloud.vpc.peering_routes)  # the "local" route


def test_flow_log_states_are_normalised(cloud):
    logs = {f.id: f for f in cloud.vpc.flow_logs}
    assert logs["fl-prod"].is_enabled and logs["fl-prod"].resource_type == "vpc"
    assert not logs["fl-legacy"].is_enabled
    assert logs["fl-sa2"].traffic_type == "reject"


def test_every_list_call_is_paged_with_the_marker_until_nothing_new():
    cloud = LocalCloud(page_cap=1)
    calls = cloud.clients[A].calls
    assert calls.count("list_flow_logs") == 5  # 4 flow logs one at a time + the empty last page
    assert calls.count("list_security_groups_by_tags") == 2  # 2 tagged groups, one per page; total_count ends the paging
    assert len(cloud.vpc.flow_logs) == 7 and len(cloud.vpc.security_group_tags) == 3


def test_the_local_api_rejects_what_the_real_api_rejects():
    client = LocalCloud().clients[A]
    with pytest.raises(LocalApiError):
        client.list_flow_logs(sdk.ListFlowLogsRequest(limit="5000"))
    with pytest.raises(LocalApiError):
        client.list_subnets(sdk.ListSubnetsRequest(limit=10, marker="no-such-subnet"))
    with pytest.raises(LocalApiError):
        client.list_security_groups_by_tags(sdk.ListSecurityGroupsByTagsRequest(
            body=sdk.ListSecurityGroupsByTagsRequestBody(action="filter", limit=2000)))
    with pytest.raises(LocalApiError):
        client.show_route_table(sdk.ShowRouteTableRequest(routetable_id="rt-missing"))


def test_local_data_rejects_fields_the_sdk_does_not_have():
    with pytest.raises(ValueError, match="not_a_field"):
        build_model(sdk.FlowLogResp, {"id": "x", "not_a_field": 1})
    with pytest.raises(ValueError, match="Unknown section"):
        LocalVPCClient("r", {"flowlogs": []})


# ------------------------------------------------------------------ data that cannot be read -> MANUAL, other regions unaffected
@pytest.mark.parametrize("method,check_id,manual_id,still_evaluated", [
    ("list_flow_logs", "vpc_flow_log_enabled", f"{ACCOUNT_ID}-{A}-flow-logs", {"vpc-sa": "PASS", "vpc-sa2": "FAIL"}),
    ("list_subnets", "vpc_flow_log_enabled", f"{ACCOUNT_ID}-{A}-subnets", {"vpc-sa": "PASS", "vpc-sa2": "FAIL"}),
    ("neutron_list_firewall_rules", "vpc_network_acl_restricts_risky_ports", f"{ACCOUNT_ID}-{A}-network-acls", {"acl-sa": "PASS"}),
    ("neutron_list_firewall_groups", "vpc_network_acl_restricts_risky_ports", f"{ACCOUNT_ID}-{A}-network-acls", {"acl-sa": "PASS"}),
    ("list_vpc_peerings", "vpc_peering_least_privilege", f"{ACCOUNT_ID}-{A}-vpc-peerings", {"pc-sa": "PASS"}),
    ("show_route_table", "vpc_peering_least_privilege", f"{ACCOUNT_ID}-{A}-peering-routes", {"pc-sa": "PASS"}),
    ("list_vpc_routes", "vpc_peering_least_privilege", f"{ACCOUNT_ID}-{A}-peering-routes", {"pc-sa": "PASS"}),
])
def test_unreadable_data_gives_manual_in_that_region_only(method, check_id, manual_id, still_evaluated):
    result = result_of(check_id, fail={f"{A}:{method}": DENIED})
    assert result[manual_id] == "MANUAL"
    for resource_id, status in still_evaluated.items():
        assert result[resource_id] == status
    region_a = {r for r in result if r != manual_id and r in {i["id"] for i in load_local_data()["regions"][A].get("vpcs", []) + load_local_data()["regions"][A].get("firewall_groups", []) + load_local_data()["regions"][A].get("peerings", [])}}
    assert not region_a, "region A resources must not get a verdict from data that could not be read"


def test_unreadable_tags_give_manual_for_each_group_of_that_region():
    result = result_of("vpc_security_group_required_tags", fail={f"{A}:list_security_groups_by_tags": DENIED})
    assert {k: v for k, v in result.items() if k != "sg-sa"} == {"sg-web": "MANUAL", "sg-db": "MANUAL", "sg-untagged": "MANUAL", "sg-default": "MANUAL"}
    assert result["sg-sa"] == "PASS"


def test_a_failure_in_all_regions_gives_one_manual_per_region():
    result = result_of("vpc_flow_log_enabled", fail={"list_flow_logs": DENIED})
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


def _add(region, section, item):
    def apply(data):
        data["regions"][region][section].append(item)
    return apply


def _all(*changes):
    def apply(data):
        for change in changes:
            change(data)
    return apply


FLOW = "vpc_flow_log_enabled"
ACL = "vpc_network_acl_restricts_risky_ports"
PEER = "vpc_peering_least_privilege"
TAGS = "vpc_security_group_required_tags"
FLOW_BASE = {"vpc-prod": "PASS", "vpc-dev": "FAIL", "vpc-legacy": "FAIL", "vpc-sa": "PASS", "vpc-sa2": "FAIL"}
ACL_BASE = {"acl-db": "PASS", "acl-noingress": "PASS", "acl-shadow": "FAIL", "acl-web": "FAIL", "acl-sa": "PASS"}
PEER_BASE = {"pc-dev-legacy": "FAIL", "pc-quiet": "PASS", "pc-prod-dev": "PASS", "pc-prod-partner": "FAIL", "pc-sa": "PASS"}

VARIANTS = [
    # ---- HC.VPC.001 flow logs
    ("flow log traffic types are configurable", FLOW, {"audit_config": {"vpc_flow_log_traffic_types": ["all", "reject"]}},
     {**FLOW_BASE, "vpc-sa2": "PASS"}),
    ("only reject traffic accepted", FLOW, {"audit_config": {"vpc_flow_log_traffic_types": ["reject"]}},
     {"vpc-prod": "FAIL", "vpc-dev": "FAIL", "vpc-legacy": "FAIL", "vpc-sa": "FAIL", "vpc-sa2": "PASS"}),
    ("invalid traffic types fall back to all", FLOW, {"audit_config": {"vpc_flow_log_traffic_types": ["everything"]}}, FLOW_BASE),
    ("a flow log in ERROR is not enabled", FLOW, {"mutate": _edit(A, "flow_logs", "fl-prod", status="ERROR")}, {**FLOW_BASE, "vpc-prod": "FAIL"}),
    ("a flow log that is switched off is not enabled", FLOW, {"mutate": _edit(A, "flow_logs", "fl-prod", admin_state=False)}, {**FLOW_BASE, "vpc-prod": "FAIL"}),
    ("all subnets covered makes the VPC pass", FLOW,
     {"mutate": _add(A, "flow_logs", {"id": "fl-dev-b", "name": "fl-dev-b", "resource_type": "network", "resource_id": "subnet-dev-b",
                                       "traffic_type": "all", "admin_state": True, "status": "ACTIVE"})}, {**FLOW_BASE, "vpc-dev": "PASS"}),
    ("a port flow log never counts", FLOW,
     {"mutate": _edit(A, "flow_logs", "fl-port", resource_id="vpc-legacy", resource_type="port", admin_state=True, status="ACTIVE")}, FLOW_BASE),
    ("a port flow log on a subnet's id still does not cover the subnet", FLOW,
     {"mutate": _add(A, "flow_logs", {"id": "fl-port-dev-b", "name": "fl-port-dev-b", "resource_type": "port", "resource_id": "net-dev-b",
                                       "traffic_type": "all", "admin_state": True, "status": "ACTIVE"})}, FLOW_BASE),
    ("a VPC without subnets or flow logs fails", FLOW,
     {"mutate": _all(_set(["regions", A, "subnets"], []), _set(["regions", A, "flow_logs"], []))},
     {"vpc-prod": "FAIL", "vpc-dev": "FAIL", "vpc-legacy": "FAIL", "vpc-sa": "PASS", "vpc-sa2": "FAIL"}),
    # ---- HC.VPC.004 network ACLs
    ("only port 443 is restricted", ACL, {"audit_config": {"vpc_acl_restricted_ports": [443]}},
     {"acl-db": "PASS", "acl-noingress": "PASS", "acl-shadow": "FAIL", "acl-web": "FAIL", "acl-sa": "FAIL"}),
    ("ports can be written as a range", ACL, {"audit_config": {"vpc_acl_restricted_ports": ["3380-3400"]}},
     {"acl-db": "PASS", "acl-noingress": "PASS", "acl-shadow": "FAIL", "acl-web": "FAIL", "acl-sa": "PASS"}),
    ("a port nobody opens passes", ACL, {"audit_config": {"vpc_acl_restricted_ports": [9999]}},
     {**{k: "PASS" for k in ACL_BASE}, "acl-shadow": "FAIL"}),
    ("an earlier deny protects ports 21-23", ACL, {"audit_config": {"vpc_acl_restricted_ports": [21, 22, 23]}},
     {"acl-db": "PASS", "acl-noingress": "PASS", "acl-shadow": "PASS", "acl-web": "FAIL", "acl-sa": "PASS"}),
    ("an IPv6 rule open to every address counts", ACL, {"mutate": _edit(A, "firewall_rules", "r-ssh-any", source_ip_address="::/0", ip_version=6)}, ACL_BASE),
    ("a rule limited to a private range does not count", ACL, {"mutate": _all(
        _edit(A, "firewall_rules", "r-ssh-any", source_ip_address="10.0.0.0/8"),
        _edit(A, "firewall_rules", "r-rdp-range", source_ip_address="10.0.0.0/8"))}, {**ACL_BASE, "acl-web": "PASS"}),
    ("a rule without any source is open", ACL, {"mutate": _edit(A, "firewall_rules", "r-ssh-any", source_ip_address=None)}, ACL_BASE),
    ("an ACL that is switched on is evaluated", ACL, {"mutate": _edit(A, "firewall_groups", "acl-off", admin_state_up=True)}, {**ACL_BASE, "acl-off": "FAIL"}),
    ("an ACL bound to a subnet is evaluated", ACL, {"mutate": _edit(A, "firewall_groups", "acl-unbound", ports=["port-7"])}, {**ACL_BASE, "acl-unbound": "FAIL"}),
    ("an enabled allow rule for all protocols exposes every port", ACL,
     {"mutate": _all(_add(A, "firewall_rules", {"id": "r-any", "name": "r-any", "action": "allow", "ip_version": 4, "enabled": True}),
                     _edit(A, "firewall_policies", "pol-db", firewall_rules=["r-any"]))}, {**ACL_BASE, "acl-db": "FAIL"}),
    ("a disabled rule never decides", ACL, {"mutate": _edit(A, "firewall_rules", "r-ssh-any", enabled=False)}, {**ACL_BASE, "acl-web": "FAIL"}),
    ("rules are read in order: a deny first protects", ACL,
     {"mutate": _edit(A, "firewall_policies", "pol-web", firewall_rules=["r-deny-mgmt", "r-https", "r-ssh-any", "r-rdp-range"])}, {**ACL_BASE, "acl-web": "FAIL"}),
    # ---- HC.VPC.006 peering
    ("route prefix limit /24 also rejects a /16 route", PEER, {"audit_config": {"vpc_peering_min_route_prefix_length": 24}}, {**PEER_BASE, "pc-sa": "FAIL"}),
    ("route prefix limit /8 accepts a /8", PEER, {"audit_config": {"vpc_peering_min_route_prefix_length": 8}}, {**PEER_BASE, "pc-prod-partner": "PASS"}),
    ("an invalid prefix limit falls back to /16", PEER, {"audit_config": {"vpc_peering_min_route_prefix_length": 40}}, PEER_BASE),
    ("a default route is never accepted", PEER, {"audit_config": {"vpc_peering_min_route_prefix_length": 1}}, {**PEER_BASE, "pc-prod-partner": "PASS"}),
    ("unapproved peer projects fail", PEER, {"audit_config": {"vpc_peering_allowed_tenant_ids": ["t-other"]}},
     {**PEER_BASE, "pc-quiet": "FAIL"}),
    ("approved peer projects pass", PEER, {"audit_config": {"vpc_peering_allowed_tenant_ids": ["t-trusted", "t-partner"]}},
     {**PEER_BASE, "pc-quiet": "PASS"}),
    ("a peering that is not active is evaluated once it is active", PEER, {"mutate": _edit(A, "peerings", "pc-pending", status="ACTIVE")},
     {**PEER_BASE, "pc-pending": "PASS"}),
    ("a route table route of another peering is ignored", PEER, {"mutate": _set(["regions", A, "vpc_routes"], [])},
     {**PEER_BASE, "pc-dev-legacy": "PASS"}),
    ("a specific route is accepted", PEER, {"mutate": _all(_set(["regions", A, "vpc_routes"], []), _edit(A, "route_tables", "rt-prod", routes=[
        {"type": "peering", "destination": "10.200.0.0/24", "nexthop": "pc-prod-partner"}]))},
     {**PEER_BASE, "pc-dev-legacy": "PASS", "pc-prod-partner": "PASS", "pc-prod-dev": "PASS"}),
    ("an IPv6 default route is broad", PEER, {"mutate": _all(_set(["regions", A, "vpc_routes"], []), _edit(A, "route_tables", "rt-prod", routes=[
        {"type": "peering", "destination": "::/0", "nexthop": "pc-prod-dev"}]))},
     {**PEER_BASE, "pc-dev-legacy": "PASS", "pc-prod-partner": "PASS", "pc-prod-dev": "FAIL"}),
    # ---- HC.VPC.007 security group tags
    ("no rules: MANUAL once per region", TAGS, {"use_local_audit_config": False},
     {f"{ACCOUNT_ID}-{A}-security-group-tags": "MANUAL", f"{ACCOUNT_ID}-{B}-security-group-tags": "MANUAL"}),
    ("a rule without values accepts any value", TAGS, {"audit_config": {"vpc_required_security_group_tags": [{"key": "owner"}]}},
     {"sg-web": "PASS", "sg-db": "PASS", "sg-untagged": "FAIL", "sg-default": "FAIL", "sg-sa": "PASS"}),
    ("tag values are compared exactly", TAGS, {"audit_config": {"vpc_required_security_group_tags": [{"key": "environment", "values": ["Prod"]}]}},
     {"sg-web": "FAIL", "sg-db": "FAIL", "sg-untagged": "FAIL", "sg-default": "FAIL", "sg-sa": "FAIL"}),
    ("a required team tag", TAGS, {"audit_config": {"vpc_required_security_group_tags": [{"key": "team"}]}},
     {"sg-web": "FAIL", "sg-db": "FAIL", "sg-untagged": "FAIL", "sg-default": "FAIL", "sg-sa": "PASS"}),
    ("invalid rules are ignored, so the check is MANUAL", TAGS,
     {"audit_config": {"vpc_required_security_group_tags": ["owner", {"key": " "}, {"values": ["x"]}]}, "use_local_audit_config": False},
     {f"{ACCOUNT_ID}-{A}-security-group-tags": "MANUAL", f"{ACCOUNT_ID}-{B}-security-group-tags": "MANUAL"}),
    ("a group that gets the right tags passes", TAGS, {"mutate": _set(["regions", A, "security_group_tags"], [
        {"resource_id": "sg-default", "resource_name": "default", "tags": [{"key": "environment", "value": "test"}, {"key": "owner", "value": "ops"}]}])},
     {"sg-web": "FAIL", "sg-db": "FAIL", "sg-untagged": "FAIL", "sg-default": "PASS", "sg-sa": "PASS"}),
]


@pytest.mark.parametrize("name,check_id,cloud_args,expected", VARIANTS, ids=[v[0] for v in VARIANTS])
def test_scenario_variants(name, check_id, cloud_args, expected):
    assert result_of(check_id, **cloud_args) == expected


def test_every_check_is_proven_to_pass_and_to_fail():
    seen = {c: set(EXPECTED[c].values()) for c in CHECK_IDS}
    for _, check_id, _, expected in VARIANTS:
        seen[check_id] |= set(expected.values())
    assert all({"PASS", "FAIL"} <= seen[c] for c in CHECK_IDS)


# ------------------------------------------------------------------ messages carry the details people need
def test_flow_log_message_names_the_subnet_without_a_flow_log(cloud):
    assert "dev-b" in {f.resource_id: f for f in run_check(FLOW, cloud.vpc)}["vpc-dev"].status_extended


def test_acl_message_names_ports_and_rules(cloud):
    text = {f.resource_id: f for f in run_check(ACL, cloud.vpc)}["acl-web"].status_extended
    assert "22 (rule r-ssh-any)" in text and "3389 (rule r-rdp-range)" in text


def test_peering_message_names_the_unapproved_project():
    text = findings_of(PEER, audit_config={"vpc_peering_allowed_tenant_ids": ["t-other"]})["pc-prod-partner"].status_extended
    assert "t-partner" in text and "10.0.0.0/8" in text


def test_tag_message_names_missing_and_wrong_tags(cloud):
    texts = {f.resource_id: f.status_extended for f in run_check(TAGS, cloud.vpc)}
    assert "missing tag(s): environment, owner" in texts["sg-untagged"]
    assert "environment=staging" in texts["sg-db"]


# ------------------------------------------------------------------ helper logic
@pytest.mark.parametrize("spec,expected", [("", None), ("22", [(22, 22)]), ("20-25", [(20, 25)]), ("22,3389", [(22, 22), (3389, 3389)]),
                                             ("1:100", [(1, 100)]), ("abc", []), ("22,x,80", [(22, 22), (80, 80)])])
def test_parse_port_ranges(spec, expected):
    assert parse_port_ranges(spec) == expected


def test_expand_ports_caps_to_valid_port_numbers():
    assert expand_ports([22, "80-82", "0-2", "65534-70000"]) == [1, 2, 22, 80, 81, 82, 65534, 65535]


@pytest.mark.parametrize("destination,min_len,broad", [("0.0.0.0/0", 1, True), ("10.0.0.0/8", 16, True), ("10.0.0.0/16", 16, False),
                                                       ("10.0.1.0/24", 16, False), ("::/0", 16, True), ("2001:db8::/32", 16, False), ("junk", 16, False)])
def test_route_is_broad(destination, min_len, broad):
    assert route_is_broad(destination, min_len) is broad


@pytest.mark.parametrize("protocol,port,query,expected", [("tcp", "22", 22, True), ("tcp", "22", 23, False), ("", "", 22, True), ("udp", "22", 22, False),
                                                           ("6", "", 22, True), ("icmp", "", 22, False), ("tcp", "", 5000, True)])
def test_acl_rule_port_matching(protocol, port, query, expected):
    assert NetworkAclRule(id="r", name="r", protocol=protocol, destination_port=port).matches_tcp_port(query) is expected


def test_flow_log_is_enabled_needs_both_switch_and_status():
    base = dict(id="f", name="f", region="r")
    assert FlowLog(**base, admin_state=True, status="ACTIVE").is_enabled
    assert not FlowLog(**base, admin_state=True, status="DOWN").is_enabled
    assert not FlowLog(**base, admin_state=False, status="ACTIVE").is_enabled


# ------------------------------------------------------------------ audit config file (config/audit_config/vpc.yaml)
def test_the_vpc_audit_config_file_is_loaded_by_default():
    assert (service_audit_config_directory / "vpc.yaml").is_file()
    config = LocalCloud(use_local_audit_config=False).vpc.audit_config
    assert config["vpc_peering_min_route_prefix_length"] == 16 and config["vpc_flow_log_traffic_types"] == ["all"]


def test_the_file_and_the_built_in_defaults_say_the_same():
    assert load_service_audit_config("huaweicloud", "vpc") == VPC_CONFIG_DEFAULTS


def test_values_in_the_users_config_beat_the_vpc_file():
    loader = "huaweicloud_compliance.providers.huaweicloud.services.vpc.vpc_service.load_service_audit_config"
    with mock.patch(loader, return_value={"vpc_peering_min_route_prefix_length": 8}):
        assert statuses(run_check(PEER, LocalCloud(use_local_audit_config=False).vpc))["pc-prod-partner"] == "PASS"
    with mock.patch(loader, return_value={"vpc_peering_min_route_prefix_length": 8}):
        vpc = LocalCloud(use_local_audit_config=False, audit_config={"vpc_peering_min_route_prefix_length": 16}).vpc
    assert statuses(run_check(PEER, vpc))["pc-prod-partner"] == "FAIL"


def test_checks_still_work_when_there_is_no_vpc_file():
    loader = "huaweicloud_compliance.providers.huaweicloud.services.vpc.vpc_service.load_service_audit_config"
    with mock.patch(loader, return_value={}):
        vpc = LocalCloud(use_local_audit_config=False).vpc
    assert statuses(run_check(PEER, vpc)) == PEER_BASE
