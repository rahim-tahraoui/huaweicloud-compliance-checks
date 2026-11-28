import importlib.metadata
import os
import pathlib
from datetime import datetime, timezone
from enum import Enum
from os import getcwd
from typing import Tuple

import yaml

from huaweicloud_compliance.lib.check.compliance_models import (
    get_universal_compliance_entry_point_dirs,
    load_compliance_framework_universal,
)

from huaweicloud_compliance.lib.logger import logger


class _MutableTimestamp:
    """Lightweight proxy to keep timestamp references in sync across modules."""

    def __init__(self, value: datetime) -> None:
        self.value = value

    def set(self, value: datetime) -> None:
        self.value = value

    def __getattr__(self, name):
        return getattr(self.value, name)

    def __str__(self) -> str:  # pragma: no cover - trivial forwarder
        return str(self.value)

    def __repr__(self) -> str:  # pragma: no cover - trivial forwarder
        return repr(self.value)

    def __eq__(self, other) -> bool:
        if isinstance(other, _MutableTimestamp):
            return self.value == other.value
        return self.value == other


timestamp = _MutableTimestamp(datetime.today())
timestamp_utc = _MutableTimestamp(datetime.now(timezone.utc))
hwcc_version = "1.0.0"
html_logo_url = ""

orange_color = "\033[38;5;208m"
banner_color = "\033[1;92m"


class Provider(str, Enum):
    HUAWEICLOUD = "huaweicloud"


# Compliance
actual_directory = pathlib.Path(os.path.dirname(os.path.realpath(__file__)))


def _get_ep_compliance_dirs() -> dict:
    """Discover compliance directories from entry points. Returns {provider: [paths]}.

    A provider may be contributed by several packages, so accumulate every
    directory instead of overwriting.
    """
    dirs = {}
    for ep in importlib.metadata.entry_points(group="huaweicloud_compliance.compliance"):
        try:
            module = ep.load()
            if hasattr(module, "__path__"):
                path = module.__path__[0]
            elif hasattr(module, "__file__"):
                path = os.path.dirname(module.__file__)
            else:
                continue
            dirs.setdefault(ep.name, []).append(path)
        except Exception as error:
            logger.warning(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
    return dirs


def get_available_compliance_frameworks(provider=None):
    available_compliance_frameworks = []
    # Built-in compliance
    compliance_base = f"{actual_directory}/../compliance"
    if provider:
        providers = [provider]
    else:
        # Scan compliance directory for all provider subdirectories
        providers = []
        if os.path.isdir(compliance_base):
            for entry in os.scandir(compliance_base):
                if entry.is_dir():
                    providers.append(entry.name)
    for prov in providers:
        compliance_dir = f"{compliance_base}/{prov}"
        if not os.path.isdir(compliance_dir):
            continue
        with os.scandir(compliance_dir) as files:
            for file in files:
                if file.is_file() and file.name.endswith(".json"):
                    available_compliance_frameworks.append(
                        file.name.removesuffix(".json")
                    )
    # Built-in multi-provider frameworks at top-level compliance/ directory.
    # Placed before external entry points so built-ins win on name collisions.
    # When a specific provider was requested, only include the framework if it
    # declares support for that provider; otherwise include all universal frameworks.
    compliance_root = f"{actual_directory}/../compliance"
    if os.path.isdir(compliance_root):
        with os.scandir(compliance_root) as files:
            for file in files:
                if file.is_file() and file.name.endswith(".json"):
                    name = file.name.removesuffix(".json")
                    if provider:
                        framework = load_compliance_framework_universal(file.path)
                        if framework is None or not framework.supports_provider(
                            provider
                        ):
                            continue
                    if name not in available_compliance_frameworks:
                        available_compliance_frameworks.append(name)
    # External compliance via entry points; a provider may be served by
    # several packages, so iterate every directory it contributes.
    ep_dirs = _get_ep_compliance_dirs()
    for prov, paths in ep_dirs.items():
        if provider and prov != provider:
            continue
        for path in paths:
            if not os.path.isdir(path):
                continue
            for file in os.scandir(path):
                if file.is_file() and file.name.endswith(".json"):
                    name = file.name.removesuffix(".json")
                    if name not in available_compliance_frameworks:
                        available_compliance_frameworks.append(name)
    # External multi-provider frameworks via the dedicated universal group;
    # filtered by supports_provider when a provider is given.
    for path in get_universal_compliance_entry_point_dirs():
        for file in os.scandir(path):
            if file.is_file() and file.name.endswith(".json"):
                name = file.name.removesuffix(".json")
                if provider:
                    framework = load_compliance_framework_universal(file.path)
                    if framework is None or not framework.supports_provider(provider):
                        continue
                if name not in available_compliance_frameworks:
                    available_compliance_frameworks.append(name)
    return available_compliance_frameworks


available_compliance_frameworks = get_available_compliance_frameworks()


default_output_directory = getcwd() + "/output"
output_file_timestamp = timestamp.strftime("%Y%m%d%H%M%S")
timestamp_iso = timestamp.isoformat(sep=" ", timespec="seconds")
csv_file_suffix = ".csv"
json_file_suffix = ".json"
json_ocsf_file_suffix = ".ocsf.json"
html_file_suffix = ".html"
sarif_file_suffix = ".sarif"
default_config_file_path = (
    f"{pathlib.Path(os.path.dirname(os.path.realpath(__file__)))}/config.yaml"
)
default_fixer_config_file_path = (
    f"{pathlib.Path(os.path.dirname(os.path.realpath(__file__)))}/fixer_config.yaml"
)
encoding_format_utf_8 = "utf-8"
available_output_formats = ["csv", "json-ocsf", "html", "sarif"]

def set_output_timestamp(
    new_timestamp: datetime,
) -> Tuple[datetime, datetime, str, str]:
    """
    Override the global output timestamps so generated artifacts reflect a specific scan.
    Returns the previous values so callers can restore them afterwards.
    """
    global output_file_timestamp, timestamp_iso

    previous_values = (
        timestamp.value,
        timestamp_utc.value,
        output_file_timestamp,
        timestamp_iso,
    )

    timestamp.set(new_timestamp)
    timestamp_utc.set(
        new_timestamp.astimezone(timezone.utc)
        if new_timestamp.tzinfo
        else new_timestamp.replace(tzinfo=timezone.utc)
    )
    output_file_timestamp = timestamp.strftime("%Y%m%d%H%M%S")
    timestamp_iso = timestamp.isoformat(sep=" ", timespec="seconds")

    return previous_values


def get_default_mute_file_path(provider: str):
    """
    get_default_mute_file_path returns the default mute file path for the provider
    """
    # TODO: create default mutelist file for kubernetes, azure and gcp
    mutelist_path = f"{pathlib.Path(os.path.dirname(os.path.realpath(__file__)))}/{provider}_mutelist.yaml"
    if not os.path.isfile(mutelist_path):
        mutelist_path = None
    return mutelist_path


def check_current_version():
    return f"Huawei Cloud Compliance Checks {hwcc_version}"


def load_and_validate_config_file(provider: str, config_file_path: str) -> dict:
    """
    Reads the Huawei Cloud Compliance Checks config file in YAML format from the default location or the file passed with the --config-file flag.

    Args:
        provider (str): The provider name (e.g., 'huaweicloud').
        config_file_path (str): The path to the configuration file.

    Returns:
        dict: The configuration dictionary for the specified provider.
    """
    try:
        with open(config_file_path, "r", encoding=encoding_format_utf_8) as f:
            config_file = yaml.safe_load(f)

            # Namespaced format: each provider has its own top-level key.
            # Works for every built-in and every external plugin without a hardcoded list.
            # Flat legacy format is AWS-only (historical, pre-multicloud). We identify it
            # by the absence of nested-dict top-level values (namespaced files always
            # have dict values; the legacy AWS format only has primitives/lists).
            if (
                isinstance(config_file, dict)
                and provider in config_file
                and isinstance(config_file[provider], dict)
            ):
                config = config_file.get(provider, {}) or {}
            else:
                config = {}

            return config if isinstance(config, dict) else {}

    except FileNotFoundError as error:
        logger.error(
            f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}] -- {error}"
        )
    except yaml.YAMLError as error:
        logger.error(
            f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}] -- {error}"
        )
    except UnicodeDecodeError as error:
        logger.error(
            f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}] -- {error}"
        )
    except Exception as error:
        logger.error(
            f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}] -- {error}"
        )

    return {}


# Per-service audit configuration files (one YAML file per service, for example elb.yaml).
service_audit_config_directory = actual_directory / "audit_config"


def load_service_audit_config(
    provider: str, service: str, directory: pathlib.Path | str | None = None
) -> dict:
    """
    Reads the audit configuration file of one service (<config dir>/audit_config/<service>.yaml).

    The file uses the same format as config.yaml: a top-level key with the provider name
    that holds the check parameters. A missing file is not an error and returns an empty dict,
    so every check keeps working with its built-in defaults.

    Args:
        provider (str): The provider name (e.g., 'huaweicloud').
        service (str): The service name (e.g., 'elb').
        directory: Optional directory that holds the service files (used by tests).

    Returns:
        dict: The parameters of the service, or {} when there is no usable file.
    """
    path = pathlib.Path(directory or service_audit_config_directory) / f"{service}.yaml"
    if not path.is_file():
        return {}
    return load_and_validate_config_file(provider, str(path))


def load_and_validate_fixer_config_file(
    provider: str, fixer_config_file_path: str
) -> dict:
    """
    Reads the Huawei Cloud Compliance Checks fixer config file in YAML format from the default location or the file passed with the --fixer-config flag.

    Args:
        provider (str): The provider name (e.g., 'huaweicloud').
        fixer_config_file_path (str): The path to the fixer configuration file.

    Returns:
        dict: The fixer configuration dictionary for the specified provider.
    """
    try:
        with open(fixer_config_file_path, "r", encoding=encoding_format_utf_8) as f:
            fixer_config_file = yaml.safe_load(f)
            return fixer_config_file.get(provider, {})

    except FileNotFoundError as error:
        logger.error(
            f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}] -- {error}"
        )
    except yaml.YAMLError as error:
        logger.error(
            f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}] -- {error}"
        )
    except UnicodeDecodeError as error:
        logger.error(
            f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}] -- {error}"
        )
    except Exception as error:
        logger.error(
            f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}] -- {error}"
        )

    return {}
