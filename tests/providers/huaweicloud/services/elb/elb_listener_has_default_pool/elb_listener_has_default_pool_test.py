from unittest import mock

from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

R = "la-south-2"
CHECK_PATH = "huaweicloud_compliance.providers.huaweicloud.services.elb.elb_listener_has_default_pool.elb_listener_has_default_pool.elb_client"


def _run(audit_config=None, **client_attrs):
    elb_client = mock.MagicMock()
    with (
        mock.patch(
            "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_huaweicloud_provider(),
        ),
        mock.patch(CHECK_PATH, new=elb_client),
    ):
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_listener_has_default_pool.elb_listener_has_default_pool import (
            elb_listener_has_default_pool,
        )
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_service import (
            Listener,
        )

        for name, value in client_attrs.items():
            setattr(elb_client, name, eval(value))
        elb_client.audited_account = "123456789012"
        elb_client.audit_config = audit_config or {}

        return elb_listener_has_default_pool().execute()


def _statuses(result):
    return [r.status for r in result]


class TestElbListenerHasDefaultPool:
    def test_fail_without_pool_or_policy(self):
        result = _run(listeners="[Listener(id='l-1', name='l', protocol='HTTP', region=R)]")

        assert _statuses(result) == ["FAIL"]

    def test_pass_with_default_pool(self):
        result = _run(listeners="[Listener(id='l-1', name='l', protocol='HTTP', default_pool_id='p-1', region=R)]")

        assert _statuses(result) == ["PASS"]
        assert "p-1" in result[0].status_extended

    def test_pass_with_forwarding_policy_only(self):
        result = _run(listeners="[Listener(id='l-1', name='l', protocol='HTTP', has_l7_policy=True, region=R)]")

        assert _statuses(result) == ["PASS"]
        assert "forwarding policy" in result[0].status_extended

    def test_all_protocols_are_evaluated(self):
        result = _run(listeners="[Listener(id='a', protocol='TCP', region=R), Listener(id='b', protocol='HTTPS', region=R)]")

        assert _statuses(result) == ["FAIL", "FAIL"]

    def test_empty(self):
        assert _run(listeners="[]") == []
