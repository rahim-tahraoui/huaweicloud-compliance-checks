from unittest import mock

from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

R = "la-south-2"
CHECK_PATH = "huaweicloud_compliance.providers.huaweicloud.services.elb.elb_loadbalancer_multi_az.elb_loadbalancer_multi_az.elb_client"


def _run(audit_config=None, **client_attrs):
    elb_client = mock.MagicMock()
    with (
        mock.patch(
            "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_huaweicloud_provider(),
        ),
        mock.patch(CHECK_PATH, new=elb_client),
    ):
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_loadbalancer_multi_az.elb_loadbalancer_multi_az import (
            elb_loadbalancer_multi_az,
        )
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_service import (
            LoadBalancer,
        )

        for name, value in client_attrs.items():
            setattr(elb_client, name, eval(value))
        elb_client.audited_account = "123456789012"
        elb_client.audit_config = audit_config if audit_config is not None else {}

        return elb_loadbalancer_multi_az().execute()


def _statuses(result):
    return [r.status for r in result]


def _by_id(result):
    return {r.resource_id: r.status for r in result}


def _lb(zones):
    return f"[LoadBalancer(id='lb-1', name='lb', availability_zones={zones!r}, region=R)]"


class TestElbLoadBalancerMultiAz:
    def test_pass_with_two_zones(self):
        result = _run(load_balancers=_lb(["a", "b"]))

        assert _statuses(result) == ["PASS"]
        assert "2 availability zones" in result[0].status_extended
        assert result[0].resource_arn == "huaweicloud:elb:la-south-2:123456789012:loadbalancer/lb-1"

    def test_pass_with_three_zones(self):
        assert _statuses(_run(load_balancers=_lb(["a", "b", "c"]))) == ["PASS"]

    def test_fail_with_one_zone(self):
        result = _run(load_balancers=_lb(["a"]))

        assert _statuses(result) == ["FAIL"]
        assert "only one availability zone (a)" in result[0].status_extended

    def test_the_same_zone_listed_twice_counts_once(self):
        assert _statuses(_run(load_balancers=_lb(["a", "a"]))) == ["FAIL"]

    def test_skipped_when_the_api_returned_no_zones(self):
        assert _run(load_balancers=_lb([])) == []

    def test_empty(self):
        assert _run(load_balancers="[]") == []
