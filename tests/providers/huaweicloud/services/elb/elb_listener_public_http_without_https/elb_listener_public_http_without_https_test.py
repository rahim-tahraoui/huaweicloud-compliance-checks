from unittest import mock

from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

R = "la-south-2"
CHECK_PATH = (
    "huaweicloud_compliance.providers.huaweicloud.services.elb.elb_listener_public_http_without_https.elb_listener_public_http_without_https.elb_client"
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
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_listener_public_http_without_https.elb_listener_public_http_without_https import (
            elb_listener_public_http_without_https,
        )
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_service import (
            LoadBalancer, Listener,
        )

        for name, value in client_attrs.items():
            setattr(elb_client, name, eval(value))
        elb_client.audited_account = "123456789012"

        return elb_listener_public_http_without_https().execute()


class TestElbListenerPublicHttpWithoutHttps:
    def test_fail_public_http(self):
        result = _run(load_balancers="[LoadBalancer(id='lb-1', name='lb', is_public=True, region=R)]", listeners="[Listener(id='l-1', name='http', protocol='HTTP', protocol_port=80, loadbalancer_ids=['lb-1'], region=R)]")

        assert [r.status for r in result] == ['FAIL']
        assert all(r.resource_arn.startswith("huaweicloud:elb:{R}:123456789012:".format(R=R)) for r in result)

    def test_pass_public_http_redirects(self):
        result = _run(load_balancers="[LoadBalancer(id='lb-1', name='lb', is_public=True, region=R)]", listeners="[Listener(id='l-1', name='http', protocol='HTTP', protocol_port=80, loadbalancer_ids=['lb-1'], redirects_to_https=True, region=R)]")

        assert [r.status for r in result] == ['PASS']
        assert all(r.resource_arn.startswith("huaweicloud:elb:{R}:123456789012:".format(R=R)) for r in result)

    def test_pass_private_http(self):
        result = _run(load_balancers="[LoadBalancer(id='lb-1', name='lb', is_public=False, region=R)]", listeners="[Listener(id='l-1', name='http', protocol='HTTP', protocol_port=80, loadbalancer_ids=['lb-1'], region=R)]")

        assert [r.status for r in result] == ['PASS']
        assert all(r.resource_arn.startswith("huaweicloud:elb:{R}:123456789012:".format(R=R)) for r in result)

    def test_ignores_https_listener(self):
        result = _run(load_balancers="[LoadBalancer(id='lb-1', name='lb', is_public=True, region=R)]", listeners="[Listener(id='l-1', name='https', protocol='HTTPS', protocol_port=443, loadbalancer_ids=['lb-1'], region=R)]")

        assert [r.status for r in result] == []
