from types import SimpleNamespace
from unittest import mock

from huaweicloud_compliance.providers.huaweicloud.services.vpc.vpc_service import (
    VPC,
    SecurityGroupRule,
    SecurityGroups,
    VPCs,
    rule_source_is_open,
)
from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

REGION = "la-south-2"


def _provider_with_client(regional_client):
    """Return a mocked provider whose regional client is the given mock."""
    provider = set_mocked_huaweicloud_provider(region=REGION)
    provider.generate_regional_clients = mock.MagicMock(
        return_value={REGION: regional_client}
    )
    return provider


class TestVPCService:
    def test_rule_with_remote_address_group_is_not_open(self):
        rule = SecurityGroupRule(
            id="rule-1",
            direction="ingress",
            protocol="tcp",
            ethertype="IPv4",
            remote_ip_prefix="",
            remote_address_group_id="address-group-1",
        )

        assert rule_source_is_open(rule) is False

    def test_list_vpcs_and_security_groups_parses(self):
        vpc = SimpleNamespace(
            id="vpc-1",
            name="default-vpc",
            cidr="10.0.0.0/16",
            status="ACTIVE",
            description="primary vpc",
            created_at="2024-01-01T00:00:00Z",
        )
        rule = SimpleNamespace(
            id="rule-1",
            direction="ingress",
            action="deny",
            protocol="tcp",
            ethertype="IPv4",
            port_range_min=22,
            port_range_max=22,
            remote_ip_prefix="0.0.0.0/0",
            remote_group_id="",
            remote_address_group_id="address-group-1",
            description="ssh open",
        )
        sg = SimpleNamespace(
            id="sg-1",
            name="web-sg",
            vpc_id="vpc-1",
            description="web security group",
            security_group_rules=[rule],
        )

        regional_client = mock.MagicMock(region=REGION)
        regional_client.list_vpcs.return_value = SimpleNamespace(vpcs=[vpc])
        regional_client.list_security_groups.return_value = SimpleNamespace(
            security_groups=[sg]
        )

        vpc_service = VPC(_provider_with_client(regional_client))

        # VPCs
        assert len(vpc_service.vpcs) == 1
        parsed_vpc = vpc_service.vpcs["vpc-1"]
        assert isinstance(parsed_vpc, VPCs)
        assert parsed_vpc.name == "default-vpc"
        assert parsed_vpc.region == REGION
        assert parsed_vpc.cidr == "10.0.0.0/16"
        assert parsed_vpc.status == "ACTIVE"

        # Security Groups
        assert len(vpc_service.security_groups) == 1
        parsed_sg = vpc_service.security_groups["sg-1"]
        assert isinstance(parsed_sg, SecurityGroups)
        assert parsed_sg.name == "web-sg"
        assert parsed_sg.region == REGION
        assert parsed_sg.vpc_id == "vpc-1"
        assert len(parsed_sg.rules) == 1

        # Security Group Rule (fields the checks depend on)
        parsed_rule = parsed_sg.rules[0]
        assert isinstance(parsed_rule, SecurityGroupRule)
        assert parsed_rule.direction == "ingress"
        assert parsed_rule.action == "deny"
        assert parsed_rule.protocol == "tcp"
        assert parsed_rule.remote_ip_prefix == "0.0.0.0/0"
        assert parsed_rule.remote_address_group_id == "address-group-1"
        assert parsed_rule.port_range_min == 22
        assert parsed_rule.port_range_max == 22

    def test_rule_fields_none_from_sdk_are_coerced(self):
        # The Huawei SDK returns optional rule fields explicitly set to None
        # (protocol/remote_ip_prefix/description), which must not raise a
        # pydantic ValidationError.
        rule = SimpleNamespace(
            id="rule-1",
            direction=None,
            action=None,
            protocol=None,
            ethertype=None,
            port_range_min=None,
            port_range_max=None,
            remote_ip_prefix=None,
            remote_group_id=None,
            remote_address_group_id=None,
            description=None,
        )
        sg = SimpleNamespace(
            id="sg-1",
            name=None,
            vpc_id=None,
            description=None,
            security_group_rules=[rule],
        )
        vpc = SimpleNamespace(
            id="vpc-1",
            name=None,
            cidr=None,
            status=None,
            description=None,
            created_at=None,
        )

        regional_client = mock.MagicMock(region=REGION)
        regional_client.list_vpcs.return_value = SimpleNamespace(vpcs=[vpc])
        regional_client.list_security_groups.return_value = SimpleNamespace(
            security_groups=[sg]
        )

        vpc_service = VPC(_provider_with_client(regional_client))

        parsed_vpc = vpc_service.vpcs["vpc-1"]
        assert parsed_vpc.name == "vpc-1"  # falls back to id
        assert parsed_vpc.cidr == ""

        parsed_sg = vpc_service.security_groups["sg-1"]
        assert parsed_sg.name == "sg-1"  # falls back to id
        assert parsed_sg.vpc_id == ""
        parsed_rule = parsed_sg.rules[0]
        assert parsed_rule.action == "allow"
        assert parsed_rule.protocol == ""
        assert parsed_rule.remote_ip_prefix == ""
        assert parsed_rule.remote_address_group_id == ""
        assert parsed_rule.description == ""
        assert parsed_rule.direction == ""

    def test_list_security_groups_empty(self):
        regional_client = mock.MagicMock(region=REGION)
        regional_client.list_vpcs.return_value = SimpleNamespace(vpcs=[])
        regional_client.list_security_groups.return_value = SimpleNamespace(
            security_groups=[]
        )

        vpc_service = VPC(_provider_with_client(regional_client))

        assert vpc_service.vpcs == {}
        assert vpc_service.security_groups == {}

    def test_list_security_groups_handles_sdk_error(self):
        regional_client = mock.MagicMock(region=REGION)
        regional_client.list_vpcs.side_effect = Exception("boom")
        regional_client.list_security_groups.side_effect = Exception("boom")

        vpc_service = VPC(_provider_with_client(regional_client))

        # Errors are logged and swallowed; no partial/garbage resources.
        assert vpc_service.vpcs == {}
        assert vpc_service.security_groups == {}


def _vpc_client(**overrides):
    """A regional client whose new list calls return nothing unless overridden."""
    client = mock.MagicMock()
    client.region = REGION
    client.list_vpcs.return_value = SimpleNamespace(vpcs=[])
    client.list_security_groups.return_value = SimpleNamespace(security_groups=[])
    client.list_subnets.return_value = SimpleNamespace(subnets=[])
    client.list_flow_logs.return_value = SimpleNamespace(flow_logs=[])
    client.neutron_list_firewall_groups.return_value = SimpleNamespace(firewall_groups=[])
    client.neutron_list_firewall_policies.return_value = SimpleNamespace(firewall_policies=[])
    client.neutron_list_firewall_rules.return_value = SimpleNamespace(firewall_rules=[])
    client.list_vpc_peerings.return_value = SimpleNamespace(peerings=[])
    client.list_route_tables.return_value = SimpleNamespace(routetables=[])
    client.list_vpc_routes.return_value = SimpleNamespace(routes=[])
    client.list_security_groups_by_tags.return_value = SimpleNamespace(resources=[], total_count=0)
    for name, value in overrides.items():
        getattr(client, name).return_value = value
    return client


class TestVPCServiceNewDatasets:
    def test_flow_logs_are_parsed_and_the_limit_is_a_string(self):
        client = _vpc_client(list_flow_logs=SimpleNamespace(flow_logs=[SimpleNamespace(
            id="fl-1", name="fl", resource_type="VPC", resource_id="vpc-1", traffic_type="ALL",
            status="active", admin_state=True, log_group_id="g", log_topic_id="t")]))
        # the second page adds nothing new, which ends the paging
        client.list_flow_logs.side_effect = [client.list_flow_logs.return_value, SimpleNamespace(flow_logs=[])]

        vpc = VPC(_provider_with_client(client))

        flow_log = vpc.flow_logs[0]
        assert (flow_log.resource_type, flow_log.traffic_type, flow_log.status) == ("vpc", "all", "ACTIVE")
        assert flow_log.is_enabled
        assert client.list_flow_logs.call_args_list[0][0][0].limit == "500"
        assert client.list_flow_logs.call_args_list[1][0][0].marker == "fl-1"

    def test_routes_are_read_with_show_route_table_because_the_list_has_none(self):
        listed = SimpleNamespace(id="rt-1", name="rt", vpc_id="vpc-1")  # the list item carries no routes
        client = _vpc_client(
            list_route_tables=SimpleNamespace(routetables=[listed]),
            show_route_table=SimpleNamespace(routetable=SimpleNamespace(id="rt-1", name="rt", vpc_id="vpc-1", routes=[
                SimpleNamespace(type="peering", destination="10.1.0.0/24", nexthop="pc-1"),
                SimpleNamespace(type="local", destination="10.0.0.0/16", nexthop="local")])))
        client.list_route_tables.side_effect = [client.list_route_tables.return_value, SimpleNamespace(routetables=[])]

        vpc = VPC(_provider_with_client(client))

        assert [(r.destination, r.peering_id) for r in vpc.peering_routes] == [("10.1.0.0/24", "pc-1")]
        assert client.show_route_table.call_args[0][0].routetable_id == "rt-1"

    def test_failed_dataset_is_recorded_per_region(self):
        client = _vpc_client()
        client.list_flow_logs.side_effect = Exception("denied")
        client.show_route_table.side_effect = Exception("denied")
        client.list_route_tables.return_value = SimpleNamespace(routetables=[SimpleNamespace(id="rt-1", name="rt", vpc_id="v")])

        vpc = VPC(_provider_with_client(client))

        assert vpc.is_unavailable(REGION, "flow_logs") and vpc.is_unavailable(REGION, "peering_routes")
        assert not vpc.is_unavailable(REGION, "subnets")

    def test_network_acl_rules_policies_and_groups_are_parsed(self):
        client = _vpc_client(
            neutron_list_firewall_groups=SimpleNamespace(firewall_groups=[SimpleNamespace(
                id="g1", name="acl", admin_state_up=True, status="ACTIVE", ingress_firewall_policy_id="p1",
                egress_firewall_policy_id="", ports=["port-1"])]),
            neutron_list_firewall_policies=SimpleNamespace(firewall_policies=[SimpleNamespace(
                id="p1", name="in", firewall_rules=["r1"])]),
            neutron_list_firewall_rules=SimpleNamespace(firewall_rules=[SimpleNamespace(
                id="r1", name="ssh", action="ALLOW", protocol="TCP", ip_version=4, enabled=True,
                source_ip_address=None, destination_port="22")]))
        for name, attr in (("neutron_list_firewall_groups", "firewall_groups"), ("neutron_list_firewall_policies", "firewall_policies"),
                           ("neutron_list_firewall_rules", "firewall_rules")):
            method = getattr(client, name)
            method.side_effect = [method.return_value, SimpleNamespace(**{attr: []})]

        vpc = VPC(_provider_with_client(client))

        assert vpc.acl_groups["g1"].is_in_use
        assert vpc.acl_rules["r1"].action == "allow" and vpc.acl_rules["r1"].source_is_open
        assert vpc.acl_rules["r1"].matches_tcp_port(22) and not vpc.acl_rules["r1"].matches_tcp_port(23)

    def test_security_group_tags_page_with_offset_and_stop_at_total_count(self):
        first = SimpleNamespace(resources=[SimpleNamespace(resource_id="sg-1", resource_name="a", tags=[SimpleNamespace(key="owner", value="x")])], total_count=2)
        second = SimpleNamespace(resources=[SimpleNamespace(resource_id="sg-2", resource_name="b", tags=[])], total_count=2)
        client = _vpc_client()
        client.list_security_groups_by_tags.side_effect = [first, second]

        vpc = VPC(_provider_with_client(client))

        assert vpc.security_group_tags == {"sg-1": {"owner": "x"}, "sg-2": {}}
        bodies = [c[0][0].body for c in client.list_security_groups_by_tags.call_args_list]
        assert [(b.action, b.offset, b.limit) for b in bodies] == [("filter", 0, 500), ("filter", 1, 500)]

    def test_the_vpc_audit_config_is_merged_under_the_users_config(self):
        provider = _provider_with_client(_vpc_client())
        provider.audit_config = {"vpc_peering_min_route_prefix_length": 24}

        vpc = VPC(provider)

        assert vpc.config_int("vpc_peering_min_route_prefix_length", 1, 32) == 24
        assert vpc.config_list("vpc_flow_log_traffic_types") == ["all"]  # from vpc.yaml

    def test_invalid_numbers_fall_back_to_the_default(self):
        provider = _provider_with_client(_vpc_client())
        provider.audit_config = {"vpc_peering_min_route_prefix_length": 99}
        assert VPC(provider).config_int("vpc_peering_min_route_prefix_length", 1, 32) == 16
