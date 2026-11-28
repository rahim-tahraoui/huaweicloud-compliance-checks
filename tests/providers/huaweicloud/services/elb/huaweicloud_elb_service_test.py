from types import SimpleNamespace
from unittest import mock

from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_service import ELB, LoadBalancer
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


class TestELBService:
    def test_list_load_balancers_public_via_publicips(self):
        lb_data = SimpleNamespace(
            id="lb-1",
            name="public-lb",
            vip_address="10.0.0.5",
            publicips=[SimpleNamespace(publicip_address="1.2.3.4")],
            eips=None,
        )
        regional_client = mock.MagicMock(region=REGION)
        regional_client.list_load_balancers.return_value = SimpleNamespace(
            loadbalancers=[lb_data]
        )

        elb = ELB(_provider_with_client(regional_client))

        assert len(elb.load_balancers) == 1
        lb = elb.load_balancers[0]
        assert isinstance(lb, LoadBalancer)
        assert lb.id == "lb-1"
        assert lb.name == "public-lb"
        assert lb.vip_address == "10.0.0.5"
        assert lb.public_ip == "1.2.3.4"
        assert lb.is_public is True
        assert lb.region == REGION

    def test_list_load_balancers_public_via_eips(self):
        lb_data = SimpleNamespace(
            id="lb-2",
            name="eip-lb",
            vip_address="10.0.0.6",
            publicips=None,
            eips=[SimpleNamespace(eip_address="5.6.7.8")],
        )
        regional_client = mock.MagicMock(region=REGION)
        regional_client.list_load_balancers.return_value = SimpleNamespace(
            loadbalancers=[lb_data]
        )

        elb = ELB(_provider_with_client(regional_client))

        lb = elb.load_balancers[0]
        assert lb.public_ip == "5.6.7.8"
        assert lb.is_public is True

    def test_list_load_balancers_private(self):
        lb_data = SimpleNamespace(
            id="lb-3",
            name="private-lb",
            vip_address="10.0.0.7",
            publicips=None,
            eips=None,
        )
        regional_client = mock.MagicMock(region=REGION)
        regional_client.list_load_balancers.return_value = SimpleNamespace(
            loadbalancers=[lb_data]
        )

        elb = ELB(_provider_with_client(regional_client))

        lb = elb.load_balancers[0]
        assert lb.public_ip == ""
        assert lb.is_public is False

    def test_list_load_balancers_empty(self):
        regional_client = mock.MagicMock(region=REGION)
        regional_client.list_load_balancers.return_value = SimpleNamespace(
            loadbalancers=[]
        )

        elb = ELB(_provider_with_client(regional_client))

        assert elb.load_balancers == []

    def test_list_load_balancers_handles_sdk_error(self):
        regional_client = mock.MagicMock(region=REGION)
        regional_client.list_load_balancers.side_effect = Exception("boom")

        elb = ELB(_provider_with_client(regional_client))

        # Errors are logged and swallowed; no partial/garbage resources.
        assert elb.load_balancers == []


def _ns(**kwargs):
    return SimpleNamespace(**kwargs)


def _page(attr, items, next_marker=None):
    return _ns(
        **{attr: items},
        page_info=_ns(next_marker=next_marker),
    )


class TestELBServiceExtended:
    def _client(self):
        client = mock.MagicMock(region=REGION)
        # Anything not explicitly configured returns an empty page.
        for method, attr in [
            ("list_load_balancers", "loadbalancers"),
            ("list_listeners", "listeners"),
            ("list_l7_policies", "l7policies"),
            ("list_security_policies", "security_policies"),
            ("list_certificates", "certificates"),
            ("list_health_monitors", "healthmonitors"),
            ("list_pools", "pools"),
            ("list_members", "members"),
        ]:
            getattr(client, method).return_value = _page(attr, [])
        return client

    def test_load_balancer_new_fields(self):
        client = self._client()
        client.list_load_balancers.return_value = _page(
            "loadbalancers",
            [
                _ns(
                    id="lb-1",
                    name="lb",
                    vip_address="10.0.0.1",
                    vpc_id="vpc-1",
                    deletion_protection_enable=True,
                    operating_status="ONLINE",
                    provisioning_status="ACTIVE",
                    publicips=None,
                    eips=None,
                )
            ],
        )

        lb = ELB(_provider_with_client(client)).load_balancers[0]

        assert lb.vpc_id == "vpc-1"
        assert lb.deletion_protection_enable is True
        assert lb.operating_status == "ONLINE"
        assert lb.provisioning_status == "ACTIVE"

    def test_pagination_follows_next_marker(self):
        client = self._client()
        client.list_pools.side_effect = [
            _page("pools", [_ns(id="p-1", name="a", members=[])], next_marker="m1"),
            _page("pools", [_ns(id="p-2", name="b", members=[])]),
        ]

        elb = ELB(_provider_with_client(client))

        assert [p.id for p in elb.pools] == ["p-1", "p-2"]
        assert client.list_pools.call_count == 2

    def test_listeners_and_https_redirect_detection(self):
        client = self._client()
        client.list_listeners.return_value = _page(
            "listeners",
            [
                _ns(
                    id="l-http",
                    name="http",
                    protocol="HTTP",
                    protocol_port=80,
                    loadbalancers=[_ns(id="lb-1")],
                ),
                _ns(
                    id="l-https",
                    name="https",
                    protocol="HTTPS",
                    protocol_port=443,
                    loadbalancers=[_ns(id="lb-1")],
                    tls_ciphers_policy="tls-1-2",
                    default_tls_container_ref="cert-1",
                    sni_container_refs=["cert-2"],
                ),
            ],
        )
        client.list_l7_policies.return_value = _page(
            "l7policies",
            [
                _ns(
                    action="REDIRECT_TO_LISTENER",
                    listener_id="l-http",
                    redirect_listener_id="l-https",
                    admin_state_up=True,
                )
            ],
        )

        elb = ELB(_provider_with_client(client))
        by_id = {l.id: l for l in elb.listeners}

        assert by_id["l-http"].redirects_to_https is True
        assert by_id["l-http"].loadbalancer_ids == ["lb-1"]
        assert by_id["l-https"].redirects_to_https is False
        assert by_id["l-https"].default_tls_container_ref == "cert-1"
        assert by_id["l-https"].sni_container_refs == ["cert-2"]
        assert by_id["l-https"].tls_ciphers_policy == "tls-1-2"

    def test_pools_members_monitors_certificates_policies(self):
        client = self._client()
        client.list_pools.return_value = _page(
            "pools",
            [
                _ns(
                    id="p-1",
                    name="pool",
                    healthmonitor_id="hm-1",
                    members=[_ns(id="m-1")],
                ),
                _ns(id="p-2", name="empty", healthmonitor_id=None, members=[]),
            ],
        )
        client.list_members.return_value = _page(
            "members",
            [
                _ns(
                    id="m-1",
                    name="srv",
                    address="10.0.0.9",
                    protocol_port=8080,
                    operating_status="OFFLINE",
                )
            ],
        )
        client.list_health_monitors.return_value = _page(
            "healthmonitors",
            [_ns(id="hm-1", name="hm", admin_state_up=False, pools=[_ns(id="p-1")])],
        )
        client.list_certificates.return_value = _page(
            "certificates",
            [_ns(id="c-1", name="cert", type="server", expire_time="2020-01-01T00:00:00Z")],
        )
        client.list_security_policies.return_value = _page(
            "security_policies",
            [_ns(id="sp-1", protocols=["TLSv1.2"])],
        )

        elb = ELB(_provider_with_client(client))

        assert elb.pools[0].member_ids == ["m-1"]
        assert elb.pools[1].healthmonitor_id == ""
        # Members are only fetched for pools that have members.
        assert client.list_members.call_count == 1
        assert elb.members[0].pool_id == "p-1"
        assert elb.members[0].operating_status == "OFFLINE"
        assert elb.health_monitors[0].admin_state_up is False
        assert elb.health_monitors[0].pool_ids == ["p-1"]
        assert elb.certificates[0].expire_time == "2020-01-01T00:00:00Z"
        assert elb.security_policies == {"sp-1": ["TLSv1.2"]}

    def test_one_failing_call_does_not_break_the_others(self):
        client = self._client()
        client.list_listeners.side_effect = Exception("boom")
        client.list_pools.return_value = _page(
            "pools", [_ns(id="p-1", name="pool", members=[])]
        )

        elb = ELB(_provider_with_client(client))

        assert elb.listeners == []
        assert [p.id for p in elb.pools] == ["p-1"]


class TestELBServiceNewFields:
    def _client(self):
        return TestELBServiceExtended()._client()

    def test_load_balancer_logging_and_listener_ids(self):
        client = self._client()
        client.list_load_balancers.return_value = _page(
            "loadbalancers",
            [
                _ns(
                    id="lb-1",
                    name="lb",
                    log_group_id="group-1",
                    log_topic_id="topic-1",
                    listeners=[_ns(id="l-1"), _ns(id="l-2")],
                ),
                _ns(id="lb-2", name="bare", log_group_id=None, listeners=None),
            ],
        )

        lbs = {lb.id: lb for lb in ELB(_provider_with_client(client)).load_balancers}

        assert lbs["lb-1"].log_group_id == "group-1"
        assert lbs["lb-1"].log_topic_id == "topic-1"
        assert lbs["lb-1"].listener_ids == ["l-1", "l-2"]
        assert lbs["lb-2"].log_group_id == ""
        assert lbs["lb-2"].log_topic_id == ""
        assert lbs["lb-2"].listener_ids == []

    def test_listener_default_pool_and_l7_policy_flag(self):
        client = self._client()
        client.list_listeners.return_value = _page(
            "listeners",
            [
                _ns(id="with-pool", name="a", protocol="HTTP", default_pool_id="p-1"),
                _ns(id="policy-pool", name="b", protocol="HTTP"),
                _ns(id="policy-listener", name="c", protocol="HTTP"),
                _ns(id="policy-disabled", name="d", protocol="HTTP"),
                _ns(id="nothing", name="e", protocol="HTTP"),
            ],
        )
        client.list_l7_policies.return_value = _page(
            "l7policies",
            [
                _ns(action="REDIRECT_TO_POOL", listener_id="policy-pool", admin_state_up=True),
                _ns(action="REDIRECT_TO_LISTENER", listener_id="policy-listener",
                    redirect_listener_id="x", admin_state_up=True),
                _ns(action="REDIRECT_TO_POOL", listener_id="policy-disabled", admin_state_up=False),
            ],
        )

        listeners = {l.id: l for l in ELB(_provider_with_client(client)).listeners}

        assert listeners["with-pool"].default_pool_id == "p-1"
        assert listeners["with-pool"].has_l7_policy is False
        assert listeners["policy-pool"].has_l7_policy is True
        assert listeners["policy-listener"].has_l7_policy is True
        assert listeners["policy-disabled"].has_l7_policy is False
        assert listeners["nothing"].default_pool_id == ""
        assert listeners["nothing"].has_l7_policy is False


class TestELBServiceSecondBatchFields:
    def _client(self):
        return TestELBServiceExtended()._client()

    def test_load_balancer_zones_and_waf_action(self):
        client = self._client()
        client.list_load_balancers.return_value = _page(
            "loadbalancers",
            [
                _ns(id="lb-1", name="a", availability_zone_list=["az-a", "az-b"], waf_failure_action="forward"),
                _ns(id="lb-2", name="b", availability_zone_list=None, waf_failure_action=None),
            ],
        )

        lbs = {lb.id: lb for lb in ELB(_provider_with_client(client)).load_balancers}

        assert lbs["lb-1"].availability_zones == ["az-a", "az-b"]
        assert lbs["lb-1"].waf_failure_action == "forward"
        assert lbs["lb-2"].availability_zones == []
        assert lbs["lb-2"].waf_failure_action == ""

    def test_listener_ip_group(self):
        client = self._client()
        client.list_listeners.return_value = _page(
            "listeners",
            [
                _ns(id="on", name="a", protocol="HTTP", ipgroup=_ns(ipgroup_id="g-1", enable_ipgroup=True, type="white")),
                _ns(id="off", name="b", protocol="HTTP", ipgroup=_ns(ipgroup_id="g-2", enable_ipgroup=False, type="black")),
                _ns(id="none", name="c", protocol="HTTP", ipgroup=None),
            ],
        )

        listeners = {l.id: l for l in ELB(_provider_with_client(client)).listeners}

        assert (listeners["on"].ipgroup_id, listeners["on"].ipgroup_enabled, listeners["on"].ipgroup_type) == ("g-1", True, "white")
        assert (listeners["off"].ipgroup_enabled, listeners["off"].ipgroup_type) == (False, "black")
        assert (listeners["none"].ipgroup_id, listeners["none"].ipgroup_enabled, listeners["none"].ipgroup_type) == ("", False, "")

    def test_certificate_source(self):
        client = self._client()
        client.list_certificates.return_value = _page(
            "certificates",
            [
                _ns(id="c-1", name="a", type="server", source="scm", scm_certificate_id="scm-1"),
                _ns(id="c-2", name="b", type="server", source=None, scm_certificate_id=None),
            ],
        )

        certs = {c.id: c for c in ELB(_provider_with_client(client)).certificates}

        assert (certs["c-1"].source, certs["c-1"].scm_certificate_id) == ("scm", "scm-1")
        assert (certs["c-2"].source, certs["c-2"].scm_certificate_id) == ("", "")

    def test_pool_az_affinity_and_connection_drain(self):
        client = self._client()
        client.list_pools.return_value = _page(
            "pools",
            [
                _ns(id="p-1", name="a", protocol="TCP", members=[],
                    az_affinity=_ns(enable=True, az_unhealthy_fallback_strategy="forward_to_all_member"),
                    connection_drain=_ns(enable=True, timeout=120)),
                _ns(id="p-2", name="b", protocol="HTTP", members=[], az_affinity=None, connection_drain=None),
                _ns(id="p-3", name="c", protocol="UDP", members=[], az_affinity=_ns(enable=False),
                    connection_drain=_ns(enable=False, timeout=None)),
            ],
        )

        pools = {p.id: p for p in ELB(_provider_with_client(client)).pools}

        assert (pools["p-1"].protocol, pools["p-1"].az_affinity_enabled, pools["p-1"].az_fallback_strategy) == ("TCP", True, "forward_to_all_member")
        assert (pools["p-1"].connection_drain_enabled, pools["p-1"].connection_drain_timeout) == (True, 120)
        assert (pools["p-2"].az_affinity_enabled, pools["p-2"].connection_drain_enabled, pools["p-2"].connection_drain_timeout) == (False, None, None)
        assert (pools["p-3"].az_affinity_enabled, pools["p-3"].connection_drain_enabled) == (False, False)


ELB_LOADER = "huaweicloud_compliance.providers.huaweicloud.services.elb.elb_service.load_service_audit_config"


class TestELBServiceAuditConfig:
    def _provider(self, audit_config):
        provider = _provider_with_client(TestELBServiceExtended()._client())
        provider.audit_config = audit_config
        return provider

    def test_values_from_the_elb_file_are_available_to_the_checks(self):
        with mock.patch(ELB_LOADER, return_value={"elb_certificate_expiry_days": 60}):
            elb = ELB(self._provider({}))

        assert elb.audit_config == {"elb_certificate_expiry_days": 60}

    def test_the_users_config_file_overrides_the_elb_file(self):
        with mock.patch(ELB_LOADER, return_value={"elb_certificate_expiry_days": 60, "keep": 1}):
            elb = ELB(self._provider({"elb_certificate_expiry_days": 15, "other": 2}))

        assert elb.audit_config == {"elb_certificate_expiry_days": 15, "keep": 1, "other": 2}

    def test_without_an_elb_file_only_the_users_config_is_used(self):
        with mock.patch(ELB_LOADER, return_value={}):
            elb = ELB(self._provider({"a": 1}))

        assert elb.audit_config == {"a": 1}

    def test_a_provider_without_a_config_dict_is_tolerated(self):
        with mock.patch(ELB_LOADER, return_value={"a": 1}):
            assert ELB(self._provider(None)).audit_config == {"a": 1}
            assert ELB(self._provider(mock.MagicMock())).audit_config == {"a": 1}

    def test_the_real_elb_file_is_loaded_by_default(self):
        elb = ELB(self._provider({}))

        assert elb.audit_config["elb_certificate_expiry_days"] == 30
        assert elb.audit_config["elb_listener_access_control_public_only"] is False
