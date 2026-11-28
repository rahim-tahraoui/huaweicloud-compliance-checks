"""Smoke tests for the Huawei Cloud Compliance Checks CLI core."""
from huaweicloud_compliance.config.config import hwcc_version
from huaweicloud_compliance.lib.check.compliance_models import Compliance
from huaweicloud_compliance.lib.check.models import CheckMetadata
from huaweicloud_compliance.lib.cli.parser import ComplianceArgumentParser
from huaweicloud_compliance.providers.common.provider import Provider


def test_only_huaweicloud_provider_available():
    assert Provider.get_available_providers() == ["huaweicloud"]


def test_default_provider_is_huaweicloud(monkeypatch):
    monkeypatch.setattr("sys.argv", ["huaweicloud-compliance"])
    args = ComplianceArgumentParser().parse()
    assert args.provider == "huaweicloud"


def test_all_check_metadata_loads():
    bulk = CheckMetadata.get_bulk("huaweicloud")
    assert len(bulk) == 72
    assert all(m.Provider == "huaweicloud" for m in bulk.values())


def test_compliance_framework_loads():
    bulk = Compliance.get_bulk("huaweicloud")
    assert "cis_1.0_huaweicloud" in bulk


def test_version_is_defined():
    assert hwcc_version

