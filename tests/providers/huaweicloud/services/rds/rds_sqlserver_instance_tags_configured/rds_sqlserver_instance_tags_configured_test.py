from unittest import mock

from huaweicloud_compliance.providers.huaweicloud.services.rds.rds_service import (
    AuditPolicy,
    RDSInstance,
)
from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

GET_PROVIDER = "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider"
MODULE = "huaweicloud_compliance.providers.huaweicloud.services.rds.rds_sqlserver_instance_tags_configured.rds_sqlserver_instance_tags_configured"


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
        from huaweicloud_compliance.providers.huaweicloud.services.rds.rds_sqlserver_instance_tags_configured.rds_sqlserver_instance_tags_configured import (
            rds_sqlserver_instance_tags_configured,
        )

        return rds_sqlserver_instance_tags_configured().execute()


def _statuses(client):
    return [r.status for r in _run(client)]



def _sql(tags):
    return _instance("SQLServer", tags=tags)


class TestRdsSqlserverInstanceTagsConfigured:
    def test_a_tag_passes(self):
        assert _statuses(_client([_sql({"env": "prod"})])) == ["PASS"]

    def test_no_tags_fails(self):
        assert _statuses(_client([_sql({})])) == ["FAIL"]

    def test_tags_not_returned_is_manual(self):
        assert _statuses(_client([_sql(None)])) == ["MANUAL"]

    def test_required_keys_must_all_be_present(self):
        result = _run(_client([_sql({"owner": "a"})], rds_required_tag_keys=["owner", "env"]))
        assert result[0].status == "FAIL" and "env" in result[0].status_extended
        full = _client([_sql({"owner": "a", "env": "x"})], rds_required_tag_keys=["owner", "env"])
        assert _statuses(full) == ["PASS"]

    def test_other_engines_are_skipped(self):
        assert _statuses(_client([_instance("MySQL", tags={})])) == []
