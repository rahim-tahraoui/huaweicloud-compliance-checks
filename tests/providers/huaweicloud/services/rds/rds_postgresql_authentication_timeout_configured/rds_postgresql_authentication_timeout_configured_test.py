from unittest import mock

from huaweicloud_compliance.providers.huaweicloud.services.rds.rds_service import (
    AuditPolicy,
    RDSInstance,
)
from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

GET_PROVIDER = "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider"
MODULE = "huaweicloud_compliance.providers.huaweicloud.services.rds.rds_postgresql_authentication_timeout_configured.rds_postgresql_authentication_timeout_configured"


def _client(instances=(), unreadable=(), **config):
    client = mock.MagicMock()
    client.audited_account = "123456789012"
    client.instances = list(instances)
    client.unreadable_instance_regions.return_value = list(unreadable)
    client.config_int.side_effect = lambda name, minimum=1: config.get(name, 60)
    client.config_list.side_effect = lambda name: config.get(name, [])
    return client


def _instance(engine="MySQL", **fields):
    return RDSInstance(id=fields.pop("id", "rds-1"), name=fields.pop("name", "db"), engine=engine, region="la-south-2", **fields)


def _run(client):
    with (
        mock.patch(GET_PROVIDER, return_value=set_mocked_huaweicloud_provider()),
        mock.patch(f"{MODULE}.rds_client", new=client),
    ):
        from huaweicloud_compliance.providers.huaweicloud.services.rds.rds_postgresql_authentication_timeout_configured.rds_postgresql_authentication_timeout_configured import (
            rds_postgresql_authentication_timeout_configured,
        )

        return rds_postgresql_authentication_timeout_configured().execute()


def _statuses(client):
    return [r.status for r in _run(client)]



def _pg(value):
    return _instance("PostgreSQL", parameters={} if value is None else {"authentication_timeout": value})


class TestRdsPostgresqlAuthenticationTimeoutConfigured:
    def test_within_range_passes(self):
        assert _statuses(_client([_pg("30")])) == ["PASS"]
        assert _statuses(_client([_pg("60")])) == ["PASS"]

    def test_above_the_maximum_fails(self):
        assert _statuses(_client([_pg("61")])) == ["FAIL"]

    def test_zero_fails(self):
        assert _statuses(_client([_pg("0")])) == ["FAIL"]

    def test_the_maximum_is_configurable(self):
        client = _client([_pg("30")], rds_postgresql_authentication_timeout_max_seconds=20)
        assert _statuses(client) == ["FAIL"]

    def test_not_a_number_or_missing_is_manual(self):
        assert _statuses(_client([_pg("1min")])) == ["MANUAL"]
        assert _statuses(_client([_pg(None)])) == ["MANUAL"]
