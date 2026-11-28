from unittest import mock

from huaweicloud_compliance.providers.huaweicloud.services.rds.rds_service import (
    AuditPolicy,
    RDSInstance,
)
from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

GET_PROVIDER = "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider"
MODULE = "huaweicloud_compliance.providers.huaweicloud.services.rds.rds_mysql_ssl_enabled.rds_mysql_ssl_enabled"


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
        from huaweicloud_compliance.providers.huaweicloud.services.rds.rds_mysql_ssl_enabled.rds_mysql_ssl_enabled import (
            rds_mysql_ssl_enabled,
        )

        return rds_mysql_ssl_enabled().execute()


def _statuses(client):
    return [r.status for r in _run(client)]



class TestRdsMysqlSslEnabled:
    def test_ssl_on_passes(self):
        assert _statuses(_client([_instance(ssl_enabled=True)])) == ["PASS"]

    def test_ssl_off_fails(self):
        assert _statuses(_client([_instance(ssl_enabled=False)])) == ["FAIL"]

    def test_setting_not_returned_is_manual(self):
        assert _statuses(_client([_instance()])) == ["MANUAL"]

    def test_other_engines_are_skipped(self):
        assert _statuses(_client([_instance("PostgreSQL", ssl_enabled=False)])) == []

    def test_unreadable_region_gives_a_manual(self):
        result = _run(_client([], unreadable=["eu-west-101"]))
        assert [r.status for r in result] == ["MANUAL"] and "eu-west-101" in result[0].status_extended
