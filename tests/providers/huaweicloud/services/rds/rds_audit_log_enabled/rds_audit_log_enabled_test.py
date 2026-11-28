from unittest import mock

from huaweicloud_compliance.providers.huaweicloud.services.rds.rds_service import (
    AuditPolicy,
    RDSInstance,
)
from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

GET_PROVIDER = "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider"
MODULE = "huaweicloud_compliance.providers.huaweicloud.services.rds.rds_audit_log_enabled.rds_audit_log_enabled"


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
        from huaweicloud_compliance.providers.huaweicloud.services.rds.rds_audit_log_enabled.rds_audit_log_enabled import (
            rds_audit_log_enabled,
        )

        return rds_audit_log_enabled().execute()


def _statuses(client):
    return [r.status for r in _run(client)]



class TestRdsAuditLogEnabled:
    def test_mysql_uses_the_audit_policy(self):
        on = _instance(audit_policy=AuditPolicy(keep_days=7))
        off = _instance(id="rds-2", audit_policy=AuditPolicy(keep_days=0))
        assert sorted(_statuses(_client([on, off]))) == ["FAIL", "PASS"]

    def test_postgresql_uses_pgaudit(self):
        on = _instance("PostgreSQL", parameters={"pgaudit.log": "all"})
        off = _instance("PostgreSQL", id="rds-2", parameters={"pgaudit.log": "none"})
        assert sorted(_statuses(_client([on, off]))) == ["FAIL", "PASS"]

    def test_other_engines_are_skipped(self):
        assert _statuses(_client([_instance("SQLServer"), _instance("MariaDB", id="rds-2")])) == []
