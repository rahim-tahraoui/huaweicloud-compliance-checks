from unittest import mock

from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

R = "la-south-2"
CHECK_PATH = (
    "huaweicloud_compliance.providers.huaweicloud.services.elb.elb_pool_member_healthy.elb_pool_member_healthy.elb_client"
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
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_pool_member_healthy.elb_pool_member_healthy import (
            elb_pool_member_healthy,
        )
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_service import (
            Member,
        )

        for name, value in client_attrs.items():
            setattr(elb_client, name, eval(value))
        elb_client.audited_account = "123456789012"

        return elb_pool_member_healthy().execute()


class TestElbPoolMemberHealthy:
    def test_fail_offline(self):
        result = _run(members="[Member(id='m-1', pool_id='p-1', address='10.0.0.1', protocol_port=80, operating_status='OFFLINE', region=R)]")

        assert [r.status for r in result] == ['FAIL']
        assert all(r.resource_arn.startswith("huaweicloud:elb:{R}:123456789012:".format(R=R)) for r in result)

    def test_pass_online(self):
        result = _run(members="[Member(id='m-1', pool_id='p-1', address='10.0.0.1', protocol_port=80, operating_status='ONLINE', region=R)]")

        assert [r.status for r in result] == ['PASS']
        assert all(r.resource_arn.startswith("huaweicloud:elb:{R}:123456789012:".format(R=R)) for r in result)

    def test_skip_no_monitor(self):
        result = _run(members="[Member(id='m-1', pool_id='p-1', operating_status='NO_MONITOR', region=R)]")

        assert [r.status for r in result] == []
