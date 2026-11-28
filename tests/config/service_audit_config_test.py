import pytest

from huaweicloud_compliance.config.config import (
    load_service_audit_config,
    service_audit_config_directory,
)


def _write(tmp_path, name, text):
    (tmp_path / f"{name}.yaml").write_text(text, encoding="utf-8")


class TestLoadServiceAuditConfig:
    def test_reads_the_provider_section_of_the_service_file(self, tmp_path):
        _write(tmp_path, "elb", "huaweicloud:\n  elb_certificate_expiry_days: 45\n  names: [a, b]\n")

        assert load_service_audit_config("huaweicloud", "elb", tmp_path) == {
            "elb_certificate_expiry_days": 45,
            "names": ["a", "b"],
        }

    def test_missing_file_returns_an_empty_dict(self, tmp_path):
        assert load_service_audit_config("huaweicloud", "elb", tmp_path) == {}

    def test_other_services_are_not_read(self, tmp_path):
        _write(tmp_path, "ecs", "huaweicloud:\n  only_ecs: true\n")

        assert load_service_audit_config("huaweicloud", "elb", tmp_path) == {}

    @pytest.mark.parametrize(
        "text",
        [
            "not: [valid",                        # broken YAML
            "other_provider:\n  a: 1\n",          # no huaweicloud section
            "huaweicloud: just-a-string\n",       # section is not a mapping
            "",                                    # empty file
            "- a\n- b\n",                          # list instead of mapping
        ],
    )
    def test_unusable_files_return_an_empty_dict(self, tmp_path, text):
        _write(tmp_path, "elb", text)

        assert load_service_audit_config("huaweicloud", "elb", tmp_path) == {}

    def test_empty_provider_section_returns_an_empty_dict(self, tmp_path):
        _write(tmp_path, "elb", "huaweicloud:\n")

        assert load_service_audit_config("huaweicloud", "elb", tmp_path) == {}

    def test_directory_can_be_given_as_text(self, tmp_path):
        _write(tmp_path, "elb", "huaweicloud:\n  a: 1\n")

        assert load_service_audit_config("huaweicloud", "elb", str(tmp_path)) == {"a": 1}

    def test_the_default_directory_ships_the_elb_file(self):
        assert (service_audit_config_directory / "elb.yaml").is_file()
        assert "elb_certificate_expiry_days" in load_service_audit_config("huaweicloud", "elb")


class TestIamAuditConfigFile:
    def test_the_default_directory_ships_the_iam_file(self):
        assert (service_audit_config_directory / "iam.yaml").is_file()
        config = load_service_audit_config("huaweicloud", "iam")
        assert config["iam_password_max_age_days"] == 180
        assert config["iam_access_key_max_age_days"] == 90

    def test_the_file_matches_the_built_in_defaults_of_the_checks(self):
        from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_service import IAM_CONFIG_DEFAULTS

        assert load_service_audit_config("huaweicloud", "iam") == IAM_CONFIG_DEFAULTS


class TestCtsAuditConfigFile:
    def test_the_default_directory_ships_the_cts_file(self):
        assert (service_audit_config_directory / "cts.yaml").is_file()
        config = load_service_audit_config("huaweicloud", "cts")
        assert config["cts_key_event_notification_scope"] == "any_region"
        assert config["cts_key_event_notification_types"] == ["smn"]

    def test_the_file_matches_the_built_in_defaults_of_the_checks(self):
        from huaweicloud_compliance.providers.huaweicloud.services.cts.cts_service import CTS_CONFIG_DEFAULTS

        assert load_service_audit_config("huaweicloud", "cts") == CTS_CONFIG_DEFAULTS


class TestRdsAuditConfigFile:
    def test_the_default_directory_ships_the_rds_file(self):
        assert (service_audit_config_directory / "rds.yaml").is_file()
        config = load_service_audit_config("huaweicloud", "rds")
        assert config["rds_postgresql_authentication_timeout_max_seconds"] == 60
        assert config["rds_required_tag_keys"] == []

    def test_the_file_matches_the_built_in_defaults_of_the_checks(self):
        from huaweicloud_compliance.providers.huaweicloud.services.rds.rds_service import RDS_CONFIG_DEFAULTS

        assert load_service_audit_config("huaweicloud", "rds") == RDS_CONFIG_DEFAULTS
