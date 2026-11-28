from types import SimpleNamespace
from unittest import mock

from huaweicloud_compliance.providers.huaweicloud.services.rds.rds_service import RDS, RDSInstance
from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

REGION = "la-south-2"


def _provider_with_client(regional_client):
    """Return a mocked provider whose regional client is the given mock.

    RDS iterates ``self.regional_clients`` in ``_list_instances``, so the
    controlled client is wired through ``generate_regional_clients``.
    """
    provider = set_mocked_huaweicloud_provider(region=REGION)
    provider.generate_regional_clients = mock.MagicMock(
        return_value={REGION: regional_client}
    )
    return provider


class TestRDSService:
    def test_list_instances_parses(self):
        public_instance = SimpleNamespace(
            id="rds-public",
            name="public-db",
            status="ACTIVE",
            public_ips=["1.2.3.4"],
            backup_strategy=SimpleNamespace(keep_days=7),
            datastore=SimpleNamespace(type="MySQL", version="8.0"),
            disk_encryption_id="kms-key-1",
        )
        private_instance = SimpleNamespace(
            id="rds-private",
            name="private-db",
            status="ACTIVE",
            public_ips=[],
            backup_strategy=SimpleNamespace(keep_days=0),
            datastore=SimpleNamespace(type="PostgreSQL", version="14"),
            disk_encryption_id="",
        )

        regional_client = mock.MagicMock(region=REGION)
        regional_client.list_instances.return_value = SimpleNamespace(
            instances=[public_instance, private_instance]
        )

        rds = RDS(_provider_with_client(regional_client))

        assert len(rds.instances) == 2
        by_id = {inst.id: inst for inst in rds.instances}

        public_db = by_id["rds-public"]
        assert isinstance(public_db, RDSInstance)
        assert public_db.name == "public-db"
        assert public_db.region == REGION
        assert public_db.engine == "MySQL"
        assert public_db.engine_version == "8.0"
        # is_public derives from public_ips list
        assert public_db.is_public is True
        assert public_db.public_ip == "1.2.3.4"
        # backup_enabled derives from backup_strategy.keep_days
        assert public_db.backup_enabled is True
        assert public_db.disk_encryption_id == "kms-key-1"

        private_db = by_id["rds-private"]
        assert private_db.is_public is False
        assert private_db.public_ip == ""
        assert private_db.backup_enabled is False
        assert private_db.engine == "PostgreSQL"
        assert private_db.disk_encryption_id == ""

    def test_list_instances_empty(self):
        regional_client = mock.MagicMock(region=REGION)
        regional_client.list_instances.return_value = SimpleNamespace(instances=[])

        rds = RDS(_provider_with_client(regional_client))

        assert rds.instances == []

    def test_list_instances_handles_sdk_error(self):
        regional_client = mock.MagicMock(region=REGION)
        regional_client.list_instances.side_effect = Exception("boom")

        rds = RDS(_provider_with_client(regional_client))

        # Errors are logged and swallowed; no partial/garbage resources.
        assert rds.instances == []


class TestRDSServiceDetails:
    @staticmethod
    def _instance(**fields):
        base = dict(id="i", name="db", status="ACTIVE", public_ips=[], backup_strategy=None, disk_encryption_id="")
        return SimpleNamespace(**{**base, **fields})

    def test_port_tags_and_ssl_are_parsed(self):
        inst = self._instance(
            datastore=SimpleNamespace(type="SQLServer", version="2019"),
            port="1433",
            tags=[SimpleNamespace(key="env", value="prod")],
            enable_ssl=True,
        )
        client = mock.MagicMock(region=REGION)
        client.list_instances.return_value = SimpleNamespace(instances=[inst])

        parsed = RDS(_provider_with_client(client)).instances[0]

        assert (parsed.port, parsed.tags, parsed.ssl_enabled, parsed.engine_key) == (1433, {"env": "prod"}, True, "sqlserver")

    def test_values_the_api_did_not_return_stay_unknown(self):
        client = mock.MagicMock(region=REGION)
        client.list_instances.return_value = SimpleNamespace(
            instances=[self._instance(datastore=SimpleNamespace(type="SQLServer", version="2019"), tags=None)]
        )

        parsed = RDS(_provider_with_client(client)).instances[0]

        assert parsed.tags is None and parsed.ssl_enabled is None and parsed.port is None

    def test_every_page_is_read(self):
        def page(start, count):
            return [self._instance(id=f"i{n}", datastore=SimpleNamespace(type="MySQL", version="8")) for n in range(start, start + count)]

        client = mock.MagicMock(region=REGION)
        client.list_instances.side_effect = [
            SimpleNamespace(instances=page(0, 100), total_count=150),
            SimpleNamespace(instances=page(100, 50), total_count=150),
        ]
        client.show_auditlog_policy.return_value = SimpleNamespace(keep_days=7, audit_types=[])

        rds = RDS(_provider_with_client(client))

        assert len(rds.instances) == 150
        assert [c.args[0].offset for c in client.list_instances.call_args_list] == [0, 100]

    def test_mysql_audit_policy_and_postgresql_parameters_are_read(self):
        mysql = self._instance(id="m", datastore=SimpleNamespace(type="MySQL", version="8"))
        pg = self._instance(id="p", datastore=SimpleNamespace(type="PostgreSQL", version="14"))
        client = mock.MagicMock(region=REGION)
        client.list_instances.return_value = SimpleNamespace(instances=[mysql, pg])
        client.show_auditlog_policy.return_value = SimpleNamespace(keep_days=30, audit_types=["SELECT"])
        client.show_instance_configuration.return_value = SimpleNamespace(
            configuration_parameters=[SimpleNamespace(name="pgaudit.log", value="ddl")]
        )

        by_id = {i.id: i for i in RDS(_provider_with_client(client)).instances}

        assert by_id["m"].audit_policy.keep_days == 30 and by_id["m"].parameters is None
        assert by_id["p"].parameters == {"pgaudit.log": "ddl"} and by_id["p"].audit_policy is None

    def test_unreadable_data_is_recorded(self):
        mysql = self._instance(id="m", datastore=SimpleNamespace(type="MySQL", version="8"))
        client = mock.MagicMock(region=REGION)
        client.list_instances.return_value = SimpleNamespace(instances=[mysql])
        client.show_auditlog_policy.side_effect = Exception("denied")

        rds = RDS(_provider_with_client(client))

        assert rds.unavailable == {"auditlog:m"} and rds.instances[0].audit_policy is None

        failing = mock.MagicMock(region=REGION)
        failing.list_instances.side_effect = Exception("boom")
        rds = RDS(_provider_with_client(failing))
        assert rds.instances == [] and rds.unreadable_instance_regions() == [REGION]

    def test_config_inputs_fall_back_on_bad_values(self):
        client = mock.MagicMock(region=REGION)
        client.list_instances.return_value = SimpleNamespace(instances=[])
        provider = _provider_with_client(client)
        provider.audit_config = {
            "rds_postgresql_authentication_timeout_max_seconds": "soon",
            "rds_required_tag_keys": "owner",
        }

        rds = RDS(provider)

        assert rds.config_int("rds_postgresql_authentication_timeout_max_seconds") == 60
        assert rds.config_list("rds_required_tag_keys") == ["owner"]
