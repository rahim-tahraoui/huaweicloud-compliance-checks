from unittest import mock

from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

R = "la-south-2"
CHECK_PATH = "huaweicloud_compliance.providers.huaweicloud.services.elb.elb_pool_cross_az_forwarding.elb_pool_cross_az_forwarding.elb_client"


def _run(audit_config=None, **client_attrs):
    elb_client = mock.MagicMock()
    with (
        mock.patch(
            "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_huaweicloud_provider(),
        ),
        mock.patch(CHECK_PATH, new=elb_client),
    ):
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_pool_cross_az_forwarding.elb_pool_cross_az_forwarding import (
            elb_pool_cross_az_forwarding,
        )
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_service import (
            Pool,
        )

        for name, value in client_attrs.items():
            setattr(elb_client, name, eval(value))
        elb_client.audited_account = "123456789012"
        elb_client.audit_config = audit_config if audit_config is not None else {}

        return elb_pool_cross_az_forwarding().execute()


def _statuses(result):
    return [r.status for r in result]


def _by_id(result):
    return {r.resource_id: r.status for r in result}


def _pool(enabled, strategy=""):
    return f"[Pool(id='p-1', name='p', az_affinity_enabled={enabled!r}, az_fallback_strategy={strategy!r}, region=R)]"


class TestElbPoolCrossAzForwarding:
    def test_pass_when_az_affinity_is_off(self):
        result = _run(pools=_pool(False))

        assert _statuses(result) == ["PASS"]
        assert "across AZs" in result[0].status_extended
        assert result[0].resource_arn == "huaweicloud:elb:la-south-2:123456789012:pool/p-1"

    def test_pass_when_the_fallback_leaves_the_local_az(self):
        for strategy in ("forward_to_healthy_member_of_remote_az", "forward_to_all_healthy_member", "forward_to_all_member"):
            assert _statuses(_run(pools=_pool(True, strategy))) == ["PASS"], strategy

    def test_fail_when_the_fallback_keeps_traffic_in_the_local_az(self):
        result = _run(pools=_pool(True, "forward_to_all_member_of_local_az"))

        assert _statuses(result) == ["FAIL"]
        assert "local AZ" in result[0].status_extended

    def test_fail_when_affinity_is_on_without_a_strategy(self):
        result = _run(pools=_pool(True, ""))

        assert _statuses(result) == ["FAIL"]
        assert "default" in result[0].status_extended

    def test_strategy_is_ignored_while_affinity_is_off(self):
        assert _statuses(_run(pools=_pool(False, "forward_to_all_member_of_local_az"))) == ["PASS"]

    def test_empty(self):
        assert _run(pools="[]") == []
