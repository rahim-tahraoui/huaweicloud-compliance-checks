from unittest import mock

from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

R = "la-south-2"
CHECK_PATH = (
    "huaweicloud_compliance.providers.huaweicloud.services.elb.elb_operating_status_normal.elb_operating_status_normal.elb_client"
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
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_operating_status_normal.elb_operating_status_normal import (
            elb_operating_status_normal,
        )
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_service import (
            LoadBalancer,
        )

        for name, value in client_attrs.items():
            setattr(elb_client, name, eval(value))
        elb_client.audited_account = "123456789012"

        return elb_operating_status_normal().execute()


class TestElbOperatingStatusNormal:
    def test_fail_frozen(self):
        result = _run(load_balancers="[LoadBalancer(id='lb-1', name='lb', operating_status='FROZEN', region=R)]")

        assert [r.status for r in result] == ['FAIL']
        assert all(r.resource_arn.startswith("huaweicloud:elb:{R}:123456789012:".format(R=R)) for r in result)

    def test_pass_online(self):
        result = _run(load_balancers="[LoadBalancer(id='lb-1', name='lb', operating_status='ONLINE', region=R)]")

        assert [r.status for r in result] == ['PASS']
        assert all(r.resource_arn.startswith("huaweicloud:elb:{R}:123456789012:".format(R=R)) for r in result)

    def test_skip_unknown_status(self):
        result = _run(load_balancers="[LoadBalancer(id='lb-1', name='lb', region=R)]")

        assert [r.status for r in result] == []
