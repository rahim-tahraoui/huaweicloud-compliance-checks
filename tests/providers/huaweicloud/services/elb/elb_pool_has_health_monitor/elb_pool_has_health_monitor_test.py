from unittest import mock

from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

R = "la-south-2"
CHECK_PATH = (
    "huaweicloud_compliance.providers.huaweicloud.services.elb.elb_pool_has_health_monitor.elb_pool_has_health_monitor.elb_client"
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
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_pool_has_health_monitor.elb_pool_has_health_monitor import (
            elb_pool_has_health_monitor,
        )
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_service import (
            Pool,
        )

        for name, value in client_attrs.items():
            setattr(elb_client, name, eval(value))
        elb_client.audited_account = "123456789012"

        return elb_pool_has_health_monitor().execute()


class TestElbPoolHasHealthMonitor:
    def test_fail_no_monitor(self):
        result = _run(pools="[Pool(id='p-1', name='p', region=R)]")

        assert [r.status for r in result] == ['FAIL']
        assert all(r.resource_arn.startswith("huaweicloud:elb:{R}:123456789012:".format(R=R)) for r in result)

    def test_pass_with_monitor(self):
        result = _run(pools="[Pool(id='p-1', name='p', healthmonitor_id='hm-1', region=R)]")

        assert [r.status for r in result] == ['PASS']
        assert all(r.resource_arn.startswith("huaweicloud:elb:{R}:123456789012:".format(R=R)) for r in result)

    def test_empty(self):
        result = _run(pools='[]')

        assert [r.status for r in result] == []
