from unittest import mock

from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

R = "la-south-2"
CHECK_PATH = "huaweicloud_compliance.providers.huaweicloud.services.elb.elb_listener_access_control_enabled.elb_listener_access_control_enabled.elb_client"


def _run(audit_config=None, **client_attrs):
    elb_client = mock.MagicMock()
    with (
        mock.patch(
            "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_huaweicloud_provider(),
        ),
        mock.patch(CHECK_PATH, new=elb_client),
    ):
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_listener_access_control_enabled.elb_listener_access_control_enabled import (
            elb_listener_access_control_enabled,
        )
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_service import (
            Listener, LoadBalancer,
        )

        for name, value in client_attrs.items():
            setattr(elb_client, name, eval(value))
        elb_client.audited_account = "123456789012"
        elb_client.audit_config = audit_config if audit_config is not None else {}

        return elb_listener_access_control_enabled().execute()


def _statuses(result):
    return [r.status for r in result]


def _by_id(result):
    return {r.resource_id: r.status for r in result}


def _listener(id_, protocol="HTTP", lbs=("lb-1",), **kw):
    extra = "".join(f", {k}={v!r}" for k, v in kw.items())
    return f"Listener(id={id_!r}, name={id_!r}, protocol={protocol!r}, loadbalancer_ids={list(lbs)!r}{extra}, region=R)"


class TestElbListenerAccessControlEnabled:
    def test_fail_without_access_control(self):
        result = _run(listeners=f"[{_listener('l-1')}]", load_balancers="[]")

        assert _statuses(result) == ["FAIL"]
        assert "no IP whitelist or blacklist" in result[0].status_extended

    def test_pass_with_whitelist(self):
        result = _run(listeners=f"[{_listener('l-1', ipgroup_id='g-1', ipgroup_enabled=True, ipgroup_type='white')}]", load_balancers="[]")

        assert _statuses(result) == ["PASS"]
        assert "whitelist" in result[0].status_extended and "g-1" in result[0].status_extended
        assert result[0].resource_arn == "huaweicloud:elb:la-south-2:123456789012:listener/l-1"

    def test_pass_with_blacklist(self):
        result = _run(listeners=f"[{_listener('l-1', ipgroup_id='g-1', ipgroup_enabled=True, ipgroup_type='black')}]", load_balancers="[]")

        assert _statuses(result) == ["PASS"]
        assert "blacklist" in result[0].status_extended

    def test_fail_when_group_exists_but_access_control_is_off(self):
        result = _run(listeners=f"[{_listener('l-1', ipgroup_id='g-1', ipgroup_enabled=False, ipgroup_type='white')}]", load_balancers="[]")

        assert _statuses(result) == ["FAIL"]

    def test_fail_when_enabled_without_an_ip_group(self):
        result = _run(listeners=f"[{_listener('l-1', ipgroup_enabled=True)}]", load_balancers="[]")

        assert _statuses(result) == ["FAIL"]

    def test_gateway_listeners_are_skipped(self):
        assert _run(listeners=f"[{_listener('l-1', protocol='IP')}]", load_balancers="[]") == []

    def test_all_listeners_are_evaluated_by_default(self):
        result = _run(
            listeners=f"[{_listener('public', lbs=('lb-pub',))}, {_listener('private', lbs=('lb-priv',))}]",
            load_balancers="[LoadBalancer(id='lb-pub', name='p', is_public=True, region=R), LoadBalancer(id='lb-priv', name='q', region=R)]",
        )

        assert _by_id(result) == {"public": "FAIL", "private": "FAIL"}

    def test_public_only_option_skips_private_load_balancers(self):
        result = _run(
            audit_config={"elb_listener_access_control_public_only": True},
            listeners=f"[{_listener('public', lbs=('lb-pub',))}, {_listener('private', lbs=('lb-priv',))}]",
            load_balancers="[LoadBalancer(id='lb-pub', name='p', is_public=True, region=R), LoadBalancer(id='lb-priv', name='q', region=R)]",
        )

        assert _by_id(result) == {"public": "FAIL"}

    def test_public_only_option_must_be_a_real_boolean(self):
        result = _run(
            audit_config={"elb_listener_access_control_public_only": "yes"},
            listeners=f"[{_listener('private', lbs=('lb-priv',))}]",
            load_balancers="[LoadBalancer(id='lb-priv', name='q', region=R)]",
        )

        assert _by_id(result) == {"private": "FAIL"}
