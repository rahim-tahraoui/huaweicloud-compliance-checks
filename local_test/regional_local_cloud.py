"""Shared plumbing of the CBH / CBR / CFW local clouds (no network, no credentials).

Each local cloud serves real SDK model objects through stand-in clients that plug into the
unchanged service classes and the unchanged check classes.
"""
from __future__ import annotations

import importlib
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional
from unittest import mock

from freezegun import freeze_time

from huaweicloud_compliance.lib.logger import logger

HERE = Path(__file__).resolve().parent
SERVICES_DIR = HERE.parent / "huaweicloud_compliance" / "providers" / "huaweicloud" / "services"
PACKAGE = "huaweicloud_compliance.providers.huaweicloud.services"
GET_PROVIDER = "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider"
ACCOUNT_ID = "123456789012"
LOCAL_NOW = "2026-11-08 00:00:00"


def build_provider(
    clients: Dict[str, Dict[str, Any]],
    audit_config: Optional[Dict[str, Any]] = None,
    default_region: str = "ap-southeast-1",
):
    """A provider stand-in. ``clients`` maps a service name to {region: client}."""
    provider = mock.MagicMock()
    provider.identity = SimpleNamespace(
        account_id=ACCOUNT_ID, account_name="local-account", domain_id=ACCOUNT_ID, user_id=""
    )
    provider.audit_resources = []
    provider.audit_metadata = SimpleNamespace(expected_checks=[])
    provider.audit_config = dict(audit_config or {})
    provider.get_default_region = mock.MagicMock(return_value=default_region)
    provider.session = mock.MagicMock()
    provider.session.client = mock.MagicMock(
        side_effect=lambda service, region=None: (clients.get(service, {}).get(region or default_region))
        or mock.MagicMock(region=region or default_region)
    )
    provider.generate_regional_clients = mock.MagicMock(
        side_effect=lambda service: dict(clients.get(service, {}))
    )
    return provider


def discover_check_ids(service: str) -> List[str]:
    """Every folder in services/<service> that has a <n>.metadata.json is a check."""
    root = SERVICES_DIR / service
    return sorted(d.name for d in root.iterdir() if d.is_dir() and (d / f"{d.name}.metadata.json").is_file())


def run_service_check(service: str, check_id: str, client_attr: str, service_object):
    """Run an unchanged check class against the given (local-data) service object."""
    with mock.patch(GET_PROVIDER, return_value=build_provider({})):
        # Importing a check module builds its module level service client on a mock provider;
        # what that throw-away service logs is noise, so it is not shown.
        with mock.patch.object(logger, "error"):
            module = importlib.import_module(f"{PACKAGE}.{service}.{check_id}.{check_id}")
        with mock.patch.object(module, client_attr, service_object), freeze_time(LOCAL_NOW):
            return getattr(module, check_id)().execute()
