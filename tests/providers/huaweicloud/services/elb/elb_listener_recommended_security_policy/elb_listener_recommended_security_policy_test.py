from unittest import mock

from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

R = "la-south-2"
CHECK_PATH = "huaweicloud_compliance.providers.huaweicloud.services.elb.elb_listener_recommended_security_policy.elb_listener_recommended_security_policy.elb_client"


def _run(audit_config=None, **client_attrs):
    elb_client = mock.MagicMock()
    with (
        mock.patch(
            "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_huaweicloud_provider(),
        ),
        mock.patch(CHECK_PATH, new=elb_client),
    ):
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_listener_recommended_security_policy.elb_listener_recommended_security_policy import (
            elb_listener_recommended_security_policy,
        )
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_service import (
            Listener,
        )

        for name, value in client_attrs.items():
            setattr(elb_client, name, eval(value))
        elb_client.audited_account = "123456789012"
        elb_client.audit_config = audit_config if audit_config is not None else {}

        return elb_listener_recommended_security_policy().execute()


def _statuses(result):
    return [r.status for r in result]


def _by_id(result):
    return {r.resource_id: r.status for r in result}


def _listener(id_, policy="", protocol="HTTPS", sp=""):
    return f"Listener(id={id_!r}, name={id_!r}, protocol={protocol!r}, tls_ciphers_policy={policy!r}, security_policy_id={sp!r}, region=R)"


class TestElbListenerRecommendedSecurityPolicy:
    def test_recommended_policies_pass(self):
        policies = ("tls-1-2", "tls-1-2-strict", "tls-1-2-fs", "tls-1-2-fs-with-1-3", "tls-1-2-strict-no-cbc")
        result = _run(listeners="[" + ", ".join(_listener(p, p) for p in policies) + "]", security_policies="{}")

        assert set(_statuses(result)) == {"PASS"} and len(result) == 5

    def test_policies_that_allow_old_tls_versions_fail(self):
        policies = ("tls-1-0", "tls-1-1", "tls-1-0-inherit", "tls-1-0-with-1-3", "hybrid-policy-1-0")
        result = _run(listeners="[" + ", ".join(_listener(p, p) for p in policies) + "]", security_policies="{}")

        assert set(_statuses(result)) == {"FAIL"} and len(result) == 5
        assert "not a recommended policy" in result[0].status_extended

    def test_custom_policy_with_only_tls12_and_tls13_passes(self):
        result = _run(listeners=f"[{_listener('l', 'tls-1-0', sp='sp-1')}]", security_policies="{'sp-1': ['TLSv1.2', 'TLSv1.3']}")

        assert _statuses(result) == ["PASS"]
        assert "sp-1" in result[0].status_extended

    def test_custom_policy_that_also_allows_tls11_fails(self):
        result = _run(listeners=f"[{_listener('l', 'tls-1-2', sp='sp-1')}]", security_policies="{'sp-1': ['TLSv1.1', 'TLSv1.2']}")

        assert _statuses(result) == ["FAIL"]
        assert "TLSv1.1" in result[0].status_extended

    def test_unknown_custom_policy_falls_back_to_the_listener_policy(self):
        result = _run(listeners=f"[{_listener('bad', 'tls-1-0', sp='missing')}, {_listener('good', 'tls-1-2', sp='missing')}]", security_policies="{}")

        assert _by_id(result) == {"bad": "FAIL", "good": "PASS"}

    def test_tls_listeners_are_evaluated_and_plain_ones_are_not(self):
        result = _run(
            listeners=f"[{_listener('a', 'tls-1-0', protocol='TLS')}, {_listener('b', 'tls-1-0', protocol='HTTP')}, {_listener('c', 'tls-1-0', protocol='TCP')}]",
            security_policies="{}",
        )

        assert _by_id(result) == {"a": "FAIL"}

    def test_listener_without_policy_information_is_skipped(self):
        assert _run(listeners=f"[{_listener('l')}]", security_policies="{}") == []

    def test_policy_names_are_case_insensitive(self):
        assert _statuses(_run(listeners=f"[{_listener('l', 'TLS-1-2')}]", security_policies="{}")) == ["PASS"]

    def test_configured_list_replaces_the_default(self):
        result = _run(
            audit_config={"elb_recommended_security_policies": ["tls-1-2-strict"]},
            listeners=f"[{_listener('a', 'tls-1-2')}, {_listener('b', 'tls-1-2-strict')}]",
            security_policies="{}",
        )

        assert _by_id(result) == {"a": "FAIL", "b": "PASS"}

    def test_invalid_configuration_falls_back_to_the_default_list(self):
        for bad in ([], "tls-1-2", [""], [1], None):
            result = _run(audit_config={"elb_recommended_security_policies": bad}, listeners=f"[{_listener('a', 'tls-1-2')}]", security_policies="{}")
            assert _statuses(result) == ["PASS"], bad
