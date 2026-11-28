from unittest import mock

from huaweicloud_compliance.providers.huaweicloud.services.rds.rds_service import (
    AuditPolicy,
    RDSInstance,
)
from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

GET_PROVIDER = "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider"
MODULE = "huaweicloud_compliance.providers.huaweicloud.services.rds.rds_postgresql_default_port_not_used.rds_postgresql_default_port_not_used"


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
        from huaweicloud_compliance.providers.huaweicloud.services.rds.rds_postgresql_default_port_not_used.rds_postgresql_default_port_not_used import (
            rds_postgresql_default_port_not_used,
        )

        return rds_postgresql_default_port_not_used().execute()


def _statuses(client):
    return [r.status for r in _run(client)]



class TestRdsPostgresqlDefaultPortNotUsed:
    def test_default_port_fails(self):
        assert _statuses(_client([_instance("PostgreSQL", port=5432)])) == ["FAIL"]

    def test_other_port_passes(self):
        assert _statuses(_client([_instance("PostgreSQL", port=15432)])) == ["PASS"]

    def test_port_not_returned_is_manual(self):
        assert _statuses(_client([_instance("PostgreSQL")])) == ["MANUAL"]

    def test_other_engines_are_skipped(self):
        assert _statuses(_client([_instance("MySQL", port=3306)])) == []
