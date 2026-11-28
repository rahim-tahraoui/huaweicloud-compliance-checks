from unittest import mock

from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

R = "la-south-2"
CHECK_PATH = "huaweicloud_compliance.providers.huaweicloud.services.elb.elb_pool_deregistration_delay_enabled.elb_pool_deregistration_delay_enabled.elb_client"


def _run(audit_config=None, **client_attrs):
    elb_client = mock.MagicMock()
    with (
        mock.patch(
            "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_huaweicloud_provider(),
        ),
        mock.patch(CHECK_PATH, new=elb_client),
    ):
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_pool_deregistration_delay_enabled.elb_pool_deregistration_delay_enabled import (
            elb_pool_deregistration_delay_enabled,
        )
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_service import (
            Pool,
        )

        for name, value in client_attrs.items():
            setattr(elb_client, name, eval(value))
        elb_client.audited_account = "123456789012"
        elb_client.audit_config = audit_config if audit_config is not None else {}

        return elb_pool_deregistration_delay_enabled().execute()


def _statuses(result):
    return [r.status for r in result]


def _by_id(result):
    return {r.resource_id: r.status for r in result}


def _pool(protocol="HTTP", enabled=None, timeout=None):
    return f"[Pool(id='p-1', name='p', protocol={protocol!r}, connection_drain_enabled={enabled!r}, connection_drain_timeout={timeout!r}, region=R)]"


class TestElbPoolDeregistrationDelayEnabled:
    def test_pass_when_enabled(self):
        result = _run(pools=_pool("TCP", True, 300))

        assert _statuses(result) == ["PASS"]
        assert "300 second timeout" in result[0].status_extended
        assert result[0].resource_arn == "huaweicloud:elb:la-south-2:123456789012:pool/p-1"

    def test_pass_when_enabled_without_a_timeout_value(self):
        assert _statuses(_run(pools=_pool("UDP", True))) == ["PASS"]

    def test_fail_when_explicitly_disabled(self):
        for protocol in ("TCP", "UDP", "QUIC"):
            result = _run(pools=_pool(protocol, False))
            assert _statuses(result) == ["FAIL"], protocol
            assert "disabled" in result[0].status_extended

    def test_pass_when_the_api_returns_nothing_because_it_is_on_by_default(self):
        for protocol in ("TCP", "UDP", "QUIC"):
            result = _run(pools=_pool(protocol, None))
            assert _statuses(result) == ["PASS"], protocol
            assert "on by default" in result[0].status_extended

    def test_pools_with_other_protocols_are_not_evaluated(self):
        for protocol in ("HTTP", "HTTPS", "GRPC", "TLS", "IP", ""):
            assert _run(pools=_pool(protocol, False)) == [], protocol

    def test_only_supported_pools_are_reported(self):
        result = _run(pools="[Pool(id='a', name='a', protocol='TCP', region=R), Pool(id='b', name='b', protocol='HTTP', region=R)]")

        assert _by_id(result) == {"a": "PASS"}

    def test_empty(self):
        assert _run(pools="[]") == []
