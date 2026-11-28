from unittest import mock

from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

R = "la-south-2"
CHECK_PATH = (
    "huaweicloud_compliance.providers.huaweicloud.services.elb.elb_listener_weak_tls_policy.elb_listener_weak_tls_policy.elb_client"
)


def _run(**client_attrs):
    elb_client = mock.MagicMock()
    with (
        mock.patch(
            "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_huaweicloud_provider(),
        ),
        mock.patch(CHECK_PATH, new=elb_client),
    ):
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_listener_weak_tls_policy.elb_listener_weak_tls_policy import (
            elb_listener_weak_tls_policy,
        )
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_service import (
            Listener,
        )

        for name, value in client_attrs.items():
            setattr(elb_client, name, eval(value))
        elb_client.audited_account = "123456789012"

        return elb_listener_weak_tls_policy().execute()


class TestElbListenerWeakTlsPolicy:
    def test_fail_weak_policy(self):
        result = _run(listeners="[Listener(id='l-1', name='l', protocol='HTTPS', tls_ciphers_policy='tls-1-0', region=R)]", security_policies='{}')

        assert [r.status for r in result] == ['FAIL']
        assert all(r.resource_arn.startswith("huaweicloud:elb:{R}:123456789012:".format(R=R)) for r in result)

    def test_pass_strong_policy(self):
        result = _run(listeners="[Listener(id='l-1', name='l', protocol='HTTPS', tls_ciphers_policy='tls-1-2', region=R)]", security_policies='{}')

        assert [r.status for r in result] == ['PASS']
        assert all(r.resource_arn.startswith("huaweicloud:elb:{R}:123456789012:".format(R=R)) for r in result)

    def test_fail_custom_policy_with_tls11(self):
        result = _run(listeners="[Listener(id='l-1', name='l', protocol='HTTPS', tls_ciphers_policy='tls-1-2', security_policy_id='sp-1', region=R)]", security_policies="{'sp-1': ['TLSv1.1', 'TLSv1.2']}")

        assert [r.status for r in result] == ['FAIL']
        assert all(r.resource_arn.startswith("huaweicloud:elb:{R}:123456789012:".format(R=R)) for r in result)

    def test_pass_custom_policy_tls12_only(self):
        result = _run(listeners="[Listener(id='l-1', name='l', protocol='HTTPS', tls_ciphers_policy='tls-1-0', security_policy_id='sp-1', region=R)]", security_policies="{'sp-1': ['TLSv1.2', 'TLSv1.3']}")

        assert [r.status for r in result] == ['PASS']
        assert all(r.resource_arn.startswith("huaweicloud:elb:{R}:123456789012:".format(R=R)) for r in result)

    def test_ignores_http_listener(self):
        result = _run(listeners="[Listener(id='l-1', name='l', protocol='HTTP', region=R)]", security_policies='{}')

        assert [r.status for r in result] == []
