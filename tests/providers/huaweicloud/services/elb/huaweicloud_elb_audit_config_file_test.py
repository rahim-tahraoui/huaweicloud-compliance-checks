"""Keeps config/audit_config/elb.yaml and the ELB checks in step with each other."""
import importlib
import re
from pathlib import Path
from unittest import mock

import yaml

from huaweicloud_compliance.config.config import service_audit_config_directory
from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

ELB_DIR = Path(__file__).resolve().parents[5] / "huaweicloud_compliance/providers/huaweicloud/services/elb"
ELB_PACKAGE = "huaweicloud_compliance.providers.huaweicloud.services.elb"
YAML_PATH = service_audit_config_directory / "elb.yaml"
CHECK_IDS = sorted(d.name for d in ELB_DIR.iterdir() if (d / f"{d.name}.metadata.json").is_file())
GET_PROVIDER = "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider"


def _keys_read_by_checks():
    """Every quoted elb_* string in a check file that is not a check id is a config key."""
    used = {}
    for check in CHECK_IDS:
        source = (ELB_DIR / check / f"{check}.py").read_text(encoding="utf-8")
        for key in re.findall(r'"(elb_[a-z0-9_]+)"', source):
            if key not in CHECK_IDS:
                used.setdefault(check, set()).add(key)
    return used


def _module(check):
    with mock.patch(GET_PROVIDER, return_value=set_mocked_huaweicloud_provider()):
        return importlib.import_module(f"{ELB_PACKAGE}.{check}.{check}")


def test_the_file_has_exactly_the_keys_the_checks_read():
    yaml_keys = set(yaml.safe_load(YAML_PATH.read_text(encoding="utf-8"))["huaweicloud"])
    code_keys = set().union(*_keys_read_by_checks().values())

    assert yaml_keys == code_keys


def test_the_file_header_names_the_check_for_every_key():
    text = YAML_PATH.read_text(encoding="utf-8")
    for check, keys in _keys_read_by_checks().items():
        for key in keys:
            assert re.search(rf"{check}\s+-> {key}\b", text), f"{check} -> {key} is missing from the header of elb.yaml"
            assert f"# Check: {check}" in text, f"no section for {check} in elb.yaml"


def test_every_key_is_documented_in_the_file():
    text = YAML_PATH.read_text(encoding="utf-8")
    for keys in _keys_read_by_checks().values():
        for key in keys:
            section = text.split(f"  {key}:")[0]
            assert "# Accepts:" in section.split("# Check:")[-1], f"{key} has no 'Accepts' line"


def test_values_in_the_file_match_the_built_in_defaults_of_the_checks():
    values = yaml.safe_load(YAML_PATH.read_text(encoding="utf-8"))["huaweicloud"]

    assert values["elb_certificate_expiry_days"] == _module("elb_certificate_expiring_soon").DEFAULT_EXPIRY_DAYS
    assert tuple(values["elb_listener_encrypted_protocols"]) == _module("elb_listener_encrypted_protocol").DEFAULT_PROTOCOLS
    assert tuple(values["elb_recommended_security_policies"]) == _module("elb_listener_recommended_security_policy").DEFAULT_RECOMMENDED
    assert values["elb_listener_access_control_public_only"] is False


def test_exactly_four_checks_need_input():
    assert sorted(_keys_read_by_checks()) == [
        "elb_certificate_expiring_soon",
        "elb_listener_access_control_enabled",
        "elb_listener_encrypted_protocol",
        "elb_listener_recommended_security_policy",
    ]
