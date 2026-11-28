from unittest import mock

from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

R = "la-south-2"
CHECK_PATH = (
    "huaweicloud_compliance.providers.huaweicloud.services.elb.elb_listener_https_has_certificate.elb_listener_https_has_certificate.elb_client"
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
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_listener_https_has_certificate.elb_listener_https_has_certificate import (
            elb_listener_https_has_certificate,
        )
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_service import (
            Listener,
        )

        for name, value in client_attrs.items():
            setattr(elb_client, name, eval(value))
        elb_client.audited_account = "123456789012"

        return elb_listener_https_has_certificate().execute()


class TestElbListenerHttpsHasCertificate:
    def test_fail_no_certificate(self):
        result = _run(listeners="[Listener(id='l-1', name='l', protocol='HTTPS', region=R)]")

        assert [r.status for r in result] == ['FAIL']
        assert all(r.resource_arn.startswith("huaweicloud:elb:{R}:123456789012:".format(R=R)) for r in result)

    def test_pass_with_certificate(self):
        result = _run(listeners="[Listener(id='l-1', name='l', protocol='HTTPS', default_tls_container_ref='cert-1', region=R)]")

        assert [r.status for r in result] == ['PASS']
        assert all(r.resource_arn.startswith("huaweicloud:elb:{R}:123456789012:".format(R=R)) for r in result)

    def test_ignores_http_listener(self):
        result = _run(listeners="[Listener(id='l-1', name='l', protocol='HTTP', region=R)]")

        assert [r.status for r in result] == []
