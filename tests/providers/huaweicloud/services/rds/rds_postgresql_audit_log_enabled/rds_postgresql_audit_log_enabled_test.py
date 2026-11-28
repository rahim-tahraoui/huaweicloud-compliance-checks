from unittest import mock

from huaweicloud_compliance.providers.huaweicloud.services.rds.rds_service import (
    AuditPolicy,
    RDSInstance,
)
from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

GET_PROVIDER = "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider"
MODULE = "huaweicloud_compliance.providers.huaweicloud.services.rds.rds_postgresql_audit_log_enabled.rds_postgresql_audit_log_enabled"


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
        from huaweicloud_compliance.providers.huaweicloud.services.rds.rds_postgresql_audit_log_enabled.rds_postgresql_audit_log_enabled import (
            rds_postgresql_audit_log_enabled,
        )

        return rds_postgresql_audit_log_enabled().execute()


def _statuses(client):
    return [r.status for r in _run(client)]



def _pg(value=None, parameters="given"):
    params = None if parameters is None else ({} if value is None else {"pgaudit.log": value})
    return _instance("PostgreSQL", parameters=params)


class TestRdsPostgresqlAuditLogEnabled:
    def test_classes_pass(self):
        assert _statuses(_client([_pg("ddl,write")])) == ["PASS"]

    def test_none_fails(self):
        assert _statuses(_client([_pg("none")])) == ["FAIL"]

    def test_only_excluded_classes_fail(self):
        assert _statuses(_client([_pg("-read")])) == ["FAIL"]

    def test_parameter_missing_is_manual(self):
        assert _statuses(_client([_pg(None)])) == ["MANUAL"]

    def test_parameters_unreadable_is_manual(self):
        assert _statuses(_client([_pg(parameters=None)])) == ["MANUAL"]
