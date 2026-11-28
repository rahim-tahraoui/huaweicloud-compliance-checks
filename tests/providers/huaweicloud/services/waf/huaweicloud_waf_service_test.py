from types import SimpleNamespace
from unittest import mock

from huaweicloud_compliance.providers.huaweicloud.services.waf.waf_service import WAF, WAFInstance
from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

REGION = "la-south-2"


def _provider_with_client(service_client):
    """Return a mocked provider whose regional client is the given mock."""
    provider = set_mocked_huaweicloud_provider(region=REGION)
    provider.session.client = mock.MagicMock(return_value=service_client)
    provider.generate_regional_clients = mock.MagicMock(
        return_value={REGION: service_client}
    )
    return provider


class TestWAFService:
    def test_list_instances_parses_instances(self):
        instances = [
            SimpleNamespace(id="waf-1", instancename="waf-primary", status=1),
            # Fallback to instance_name when instancename is missing/empty.
            SimpleNamespace(id="waf-2", instance_name="waf-fallback", status=0),
        ]
        service_client = mock.MagicMock(region=REGION)
        service_client.list_instance.return_value = SimpleNamespace(items=instances)

        waf = WAF(_provider_with_client(service_client))

        assert len(waf.instances) == 2
        by_id = {inst.id: inst for inst in waf.instances}

        primary = by_id["waf-1"]
        assert isinstance(primary, WAFInstance)
        assert primary.name == "waf-primary"
        assert primary.status == 1
        assert primary.region == REGION

        fallback = by_id["waf-2"]
        assert fallback.name == "waf-fallback"
        assert fallback.status == 0

    def test_list_instances_empty(self):
        service_client = mock.MagicMock(region=REGION)
        service_client.list_instance.return_value = SimpleNamespace(items=[])

        waf = WAF(_provider_with_client(service_client))

        assert waf.instances == []

    def test_list_instances_handles_sdk_error(self):
        service_client = mock.MagicMock(region=REGION)
        service_client.list_instance.side_effect = Exception("boom")

        waf = WAF(_provider_with_client(service_client))

        # Errors are logged and swallowed; no partial/garbage resources.
        assert waf.instances == []


def _waf_client(**overrides):
    """A regional client whose new list calls return nothing unless overridden."""
    client = mock.MagicMock(region=REGION)
    client.list_instance.return_value = SimpleNamespace(items=[])
    client.list_host.return_value = SimpleNamespace(items=[], total=0)
    client.list_premium_host.return_value = SimpleNamespace(items=[], total=0)
    client.list_policy.return_value = SimpleNamespace(items=[], total=0)
    client.list_notice_configs.return_value = SimpleNamespace(items=[])
    client.list_certificates.return_value = SimpleNamespace(items=[], total=0)
    client.show_source_ip.return_value = SimpleNamespace(source_ip=[])
    for name, value in overrides.items():
        getattr(client, name).return_value = value
    return client


def _host_item(host_id="h1", **fields):
    values = dict(id=host_id, hostname="shop.example.com", policyid="pol-1", protect_status=1, access_status=1,
                  enterprise_project_id="0", server=[SimpleNamespace(front_protocol="https", back_protocol="http", address="1.2.3.4", port=443)])
    values.update(fields)
    return SimpleNamespace(**values)


class TestWAFServiceNewDatasets:
    def test_domains_are_listed_with_their_project_and_read_in_detail(self):
        client = _waf_client(
            list_host=SimpleNamespace(items=[_host_item()], total=1),
            show_host=SimpleNamespace(protocol="HTTPS", tls="TLS v1.2", certificateid="cert-1", server=[]),
            show_lts_info_config=SimpleNamespace(enabled=False, lts_id_info=None))

        waf = WAF(_provider_with_client(client))

        host = waf.hosts["h1"]
        assert (host.protocol, host.tls, host.certificate_id, host.details_loaded) == ("HTTPS", "TLS v1.2", "cert-1", True)
        assert host.origins[0].front_protocol == "HTTPS" and host.origins[0].address == "1.2.3.4"
        request = client.list_host.call_args_list[0][0][0]
        assert (request.enterprise_project_id, request.page, request.pagesize) == ("all_granted_eps", 1, 100)
        assert client.show_host.call_args[0][0].instance_id == "h1"

    def test_dedicated_mode_list_uses_string_paging_parameters(self):
        client = _waf_client(
            list_premium_host=SimpleNamespace(items=[_host_item("p1", server=None)], total=1),
            show_premium_host=SimpleNamespace(protocol="HTTPS", tls="TLS v1.1", certificateid="c", server=[]),
            show_lts_info_config=SimpleNamespace(enabled=True, lts_id_info=None))

        waf = WAF(_provider_with_client(client))

        request = client.list_premium_host.call_args_list[0][0][0]
        assert (request.page, request.pagesize) == ("1", "100")
        assert waf.hosts["p1"].mode == "premium" and waf.hosts["p1"].tls == "TLS v1.1"

    def test_policies_keep_their_switches_action_and_bound_domains(self):
        options = SimpleNamespace(webattack=True, cc=False, geoip=True)
        policy = SimpleNamespace(id="pol-1", name="p", level=2, action=SimpleNamespace(category="BLOCK"), options=options,
                                 hosts=["h1"], bind_host=[SimpleNamespace(id="h2")])
        empty = SimpleNamespace(items=[], total=0)
        client = _waf_client(list_policy=SimpleNamespace(items=[policy], total=1), list_cc_rules=empty, list_custom_rules=empty,
                             list_whiteblackip_rule=empty, list_geoip_rule=empty, list_antileakage_rules=empty, list_privacy_rule=empty)

        waf = WAF(_provider_with_client(client))

        stored = waf.policies["pol-1"]
        assert stored.action_category == "block" and stored.options["webattack"] and not stored.options["cc"]
        assert stored.bound_host_ids == ["h1", "h2"]

    def test_only_enabled_rules_count_and_log_only_rules_are_separated(self):
        policy = SimpleNamespace(id="pol-1", name="p", level=2, action=None, options=None, hosts=[], bind_host=[])
        rules = SimpleNamespace(total=3, items=[
            SimpleNamespace(id="r1", status=1, action=SimpleNamespace(category="block")),
            SimpleNamespace(id="r2", status=1, action=SimpleNamespace(category="log")),
            SimpleNamespace(id="r3", status=0, action=SimpleNamespace(category="block"))])
        empty = SimpleNamespace(items=[], total=0)
        client = _waf_client(list_policy=SimpleNamespace(items=[policy], total=1), list_cc_rules=rules, list_custom_rules=empty,
                             list_whiteblackip_rule=empty, list_geoip_rule=empty, list_antileakage_rules=empty, list_privacy_rule=empty)

        waf = WAF(_provider_with_client(client))

        summary = waf.rule_summaries["pol-1"]["cc"]
        assert (summary.total, summary.enabled, summary.enabled_not_log_only) == (3, 2, 1)
        assert client.list_cc_rules.call_args[0][0].policy_id == "pol-1"

    def test_certificates_found_only_with_query_scm_are_managed_in_ccm(self):
        def listing(request):
            items = [SimpleNamespace(id="waf-cert", name="a", expire_time=1)]
            if request.query_scm:
                items.append(SimpleNamespace(id="ccm-cert", name="b", expire_time=2))
            return SimpleNamespace(items=items, total=len(items)) if request.page == 1 else SimpleNamespace(items=[], total=len(items))

        client = _waf_client()
        client.list_certificates.side_effect = listing

        waf = WAF(_provider_with_client(client))

        assert {c: v.managed_in_ccm for c, v in waf.certificates.items()} == {"waf-cert": False, "ccm-cert": True}
        flags = {(c[0][0].host, c[0][0].query_scm) for c in client.list_certificates.call_args_list}
        assert flags == {(True, True), (False, True), (True, False), (False, False)}

    def test_lts_is_read_for_every_project_that_has_domains(self):
        client = _waf_client(
            list_host=SimpleNamespace(items=[_host_item("h1"), _host_item("h2", enterprise_project_id="ep-2")], total=2),
            show_host=SimpleNamespace(protocol="HTTPS", tls="TLS v1.2", certificateid="", server=[]))
        client.show_lts_info_config.return_value = SimpleNamespace(
            enabled=True, lts_id_info=SimpleNamespace(lts_group_id="g", lts_access_stream_id="a", lts_attack_stream_id="t"))

        waf = WAF(_provider_with_client(client))

        assert sorted(waf.lts_configs) == [f"{REGION}:0", f"{REGION}:ep-2"]
        assert waf.lts_configs[f"{REGION}:0"].attack_stream_id == "t"

    def test_source_ips_are_flattened_and_deduplicated(self):
        client = _waf_client(show_source_ip=SimpleNamespace(source_ip=[SimpleNamespace(ips=["1.1.1.1", "2.2.2.2"]), SimpleNamespace(ips=["1.1.1.1"])]))

        waf = WAF(_provider_with_client(client))

        assert waf.source_ips[REGION] == ["1.1.1.1", "2.2.2.2"]

    def test_a_failed_dataset_is_recorded_per_region_and_others_still_load(self):
        client = _waf_client(list_notice_configs=SimpleNamespace(items=[SimpleNamespace(
            id="n", name="n", enabled=True, topic_urn="urn", notice_class="c", threat=["xss"])]))
        client.list_policy.side_effect = Exception("denied")

        waf = WAF(_provider_with_client(client))

        assert waf.is_unavailable(REGION, "policies") and not waf.is_unavailable(REGION, "notice_configs")
        assert waf.notice_configs[0].topic_urn == "urn"

    def test_the_waf_audit_config_is_merged_under_the_users_config(self):
        provider = _provider_with_client(_waf_client())
        provider.audit_config = {"waf_min_tls_version": "1.3", "waf_min_rule_types_configured": 99}

        waf = WAF(provider)

        assert waf.config_tls_version() == 1.3
        assert waf.config_int("waf_min_rule_types_configured", 1, 6) == 1  # out of range: default
        assert waf.config_list("waf_lts_required_streams") == ["access", "attack"]  # from waf.yaml
