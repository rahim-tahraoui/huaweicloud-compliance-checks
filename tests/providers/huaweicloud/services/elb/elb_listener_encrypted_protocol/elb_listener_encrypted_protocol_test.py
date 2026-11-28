from unittest import mock

from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

R = "la-south-2"
CHECK_PATH = "huaweicloud_compliance.providers.huaweicloud.services.elb.elb_listener_encrypted_protocol.elb_listener_encrypted_protocol.elb_client"


def _run(audit_config=None, **client_attrs):
    elb_client = mock.MagicMock()
    with (
        mock.patch(
            "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_huaweicloud_provider(),
        ),
        mock.patch(CHECK_PATH, new=elb_client),
    ):
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_listener_encrypted_protocol.elb_listener_encrypted_protocol import (
            elb_listener_encrypted_protocol,
        )
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_service import (
            Listener,
        )

        for name, value in client_attrs.items():
            setattr(elb_client, name, eval(value))
        elb_client.audited_account = "123456789012"
        elb_client.audit_config = audit_config if audit_config is not None else {}

        return elb_listener_encrypted_protocol().execute()


def _statuses(result):
    return [r.status for r in result]


def _by_id(result):
    return {r.resource_id: r.status for r in result}


def _listener(id_, protocol, redirects=False):
    return f"Listener(id={id_!r}, name={id_!r}, protocol={protocol!r}, protocol_port=1, redirects_to_https={redirects!r}, region=R)"


class TestElbListenerEncryptedProtocol:
    def test_encrypted_protocols_pass(self):
        listeners = ", ".join(_listener(p, p) for p in ("HTTPS", "TERMINATED_HTTPS", "TLS", "QUIC"))
        result = _run(listeners=f"[{listeners}]")

        assert set(_statuses(result)) == {"PASS"} and len(result) == 4
        assert "encrypted protocol HTTPS" in next(r for r in result if r.resource_id == "HTTPS").status_extended

    def test_plain_protocols_fail(self):
        listeners = ", ".join(_listener(p, p) for p in ("HTTP", "TCP", "UDP"))
        result = _run(listeners=f"[{listeners}]")

        assert _by_id(result) == {"HTTP": "FAIL", "TCP": "FAIL", "UDP": "FAIL"}
        assert "not encrypted" in result[0].status_extended

    def test_http_listener_that_redirects_to_https_passes(self):
        result = _run(listeners=f"[{_listener('redirect', 'HTTP', redirects=True)}]")

        assert _statuses(result) == ["PASS"]
        assert "redirects to an HTTPS listener" in result[0].status_extended

    def test_protocol_is_case_insensitive(self):
        assert _statuses(_run(listeners=f"[{_listener('a', 'https')}]")) == ["PASS"]

    def test_gateway_listeners_are_skipped(self):
        assert _run(listeners=f"[{_listener('gw', 'IP')}]") == []

    def test_configured_protocols_replace_the_default_list(self):
        result = _run(
            audit_config={"elb_listener_encrypted_protocols": ["tcp"]},
            listeners=f"[{_listener('TCP', 'TCP')}, {_listener('HTTPS', 'HTTPS')}]",
        )

        assert _by_id(result) == {"TCP": "PASS", "HTTPS": "FAIL"}

    def test_invalid_configuration_falls_back_to_the_default_list(self):
        for bad in ([], "HTTPS", [""], [1, 2], None):
            result = _run(audit_config={"elb_listener_encrypted_protocols": bad}, listeners=f"[{_listener('a', 'HTTPS')}, {_listener('b', 'TCP')}]")
            assert _by_id(result) == {"a": "PASS", "b": "FAIL"}, bad

    def test_empty(self):
        assert _run(listeners="[]") == []
