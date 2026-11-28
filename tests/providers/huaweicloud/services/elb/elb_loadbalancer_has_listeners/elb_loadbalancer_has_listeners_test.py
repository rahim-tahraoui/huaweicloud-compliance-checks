from unittest import mock

from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

R = "la-south-2"
CHECK_PATH = "huaweicloud_compliance.providers.huaweicloud.services.elb.elb_loadbalancer_has_listeners.elb_loadbalancer_has_listeners.elb_client"


def _run(audit_config=None, **client_attrs):
    elb_client = mock.MagicMock()
    with (
        mock.patch(
            "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_huaweicloud_provider(),
        ),
        mock.patch(CHECK_PATH, new=elb_client),
    ):
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_loadbalancer_has_listeners.elb_loadbalancer_has_listeners import (
            elb_loadbalancer_has_listeners,
        )
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_service import (
            LoadBalancer,
        )

        for name, value in client_attrs.items():
            setattr(elb_client, name, eval(value))
        elb_client.audited_account = "123456789012"
        elb_client.audit_config = audit_config or {}

        return elb_loadbalancer_has_listeners().execute()


def _statuses(result):
    return [r.status for r in result]


class TestElbLoadBalancerHasListeners:
    def test_fail_without_listeners(self):
        result = _run(load_balancers="[LoadBalancer(id='lb-1', name='lb', region=R)]")

        assert _statuses(result) == ["FAIL"]
        assert "no listeners" in result[0].status_extended

    def test_pass_with_listeners(self):
        result = _run(load_balancers="[LoadBalancer(id='lb-1', name='lb', listener_ids=['l-1', 'l-2'], region=R)]")

        assert _statuses(result) == ["PASS"]
        assert "2 listener(s)" in result[0].status_extended

    def test_empty(self):
        assert _run(load_balancers="[]") == []
