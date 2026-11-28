from unittest import mock

from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

R = "la-south-2"
CHECK_PATH = "huaweicloud_compliance.providers.huaweicloud.services.elb.elb_access_logging_enabled.elb_access_logging_enabled.elb_client"


def _run(audit_config=None, **client_attrs):
    elb_client = mock.MagicMock()
    with (
        mock.patch(
            "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_huaweicloud_provider(),
        ),
        mock.patch(CHECK_PATH, new=elb_client),
    ):
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_access_logging_enabled.elb_access_logging_enabled import (
            elb_access_logging_enabled,
        )
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_service import (
            LoadBalancer,
        )

        for name, value in client_attrs.items():
            setattr(elb_client, name, eval(value))
        elb_client.audited_account = "123456789012"
        elb_client.audit_config = audit_config or {}

        return elb_access_logging_enabled().execute()


def _statuses(result):
    return [r.status for r in result]


class TestElbAccessLoggingEnabled:
    def test_fail_when_logging_disabled(self):
        result = _run(load_balancers="[LoadBalancer(id='lb-1', name='lb', region=R)]")

        assert _statuses(result) == ["FAIL"]
        assert "disabled" in result[0].status_extended

    def test_fail_when_only_group_is_set(self):
        result = _run(load_balancers="[LoadBalancer(id='lb-1', name='lb', log_group_id='g', region=R)]")

        assert _statuses(result) == ["FAIL"]

    def test_pass_when_group_and_topic_are_set(self):
        result = _run(load_balancers="[LoadBalancer(id='lb-1', name='lb', log_group_id='g', log_topic_id='t', region=R)]")

        assert _statuses(result) == ["PASS"]
        assert result[0].resource_arn == "huaweicloud:elb:la-south-2:123456789012:loadbalancer/lb-1"
        assert result[0].region == R

    def test_empty(self):
        assert _run(load_balancers="[]") == []
