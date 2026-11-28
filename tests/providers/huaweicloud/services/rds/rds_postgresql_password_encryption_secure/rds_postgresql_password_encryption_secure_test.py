from unittest import mock

from huaweicloud_compliance.providers.huaweicloud.services.rds.rds_service import (
    AuditPolicy,
    RDSInstance,
)
from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

GET_PROVIDER = "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider"
MODULE = "huaweicloud_compliance.providers.huaweicloud.services.rds.rds_postgresql_password_encryption_secure.rds_postgresql_password_encryption_secure"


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
        from huaweicloud_compliance.providers.huaweicloud.services.rds.rds_postgresql_password_encryption_secure.rds_postgresql_password_encryption_secure import (
            rds_postgresql_password_encryption_secure,
        )

        return rds_postgresql_password_encryption_secure().execute()


def _statuses(client):
    return [r.status for r in _run(client)]



SECURE = "rds_postgresql_secure_password_encryption"


def _pg(value):
    return _instance("PostgreSQL", parameters={} if value is None else {"password_encryption": value})


class TestRdsPostgresqlPasswordEncryptionSecure:
    def test_scram_passes(self):
        assert _statuses(_client([_pg("scram-sha-256")], **{SECURE: ["scram-sha-256"]})) == ["PASS"]

    def test_md5_fails(self):
        assert _statuses(_client([_pg("md5")], **{SECURE: ["scram-sha-256"]})) == ["FAIL"]

    def test_accepted_values_are_configurable_and_case_insensitive(self):
        assert _statuses(_client([_pg("MD5")], **{SECURE: ["md5"]})) == ["PASS"]

    def test_missing_parameter_is_manual(self):
        assert _statuses(_client([_pg(None)], **{SECURE: ["scram-sha-256"]})) == ["MANUAL"]
