"""The real SDK clients of the CBH, CBR and CFW services (no network: clients are only built).

The local clouds replace the SDK clients, so these tests make sure that the real clients can be
created for the services and offer every operation the services call.
"""
import pytest

from huaweicloud_compliance.providers.huaweicloud.models import (
    HuaweiCloudCredentials,
    HuaweiCloudSession,
)

OPERATIONS = {
    "cbh": ("CbhClient", ["list_instances"]),
    "ces": ("CesClient", ["list_alarm_rules", "list_alarm_rule_resources"]),
    "cbr": ("CbrClient", ["list_vault", "list_policies"]),
    "evs": ("EvsClient", ["show_volume"]),
    "iam": ("IamClient", ["show_domain_protect_policy"]),
    "cfw": (
        "CfwClient",
        [
            "list_firewall_detail", "list_log_config", "show_alarm_config", "list_resource_tags",
            "list_eip_count", "list_protected_vpcs", "list_acl_rules",
        ],
    ),
}


@pytest.fixture(autouse=True)
def _offline_credentials(monkeypatch):
    """The SDK looks the project id up over the network when it is not set: give it one."""
    from huaweicloudsdkcore.auth.credentials import BasicCredentials

    monkeypatch.setattr(
        HuaweiCloudSession,
        "_get_basic_credentials",
        lambda self, region=None: BasicCredentials(ak="AK", sk="SK", project_id="project-id"),
    )


@pytest.mark.parametrize("service", sorted(OPERATIONS))
def test_the_session_builds_the_real_client_with_the_operations_the_service_calls(service):
    session = HuaweiCloudSession(HuaweiCloudCredentials(ak="AK", sk="SK"), region="ap-southeast-1")
    client = session.client(service, "ap-southeast-1")
    class_name, methods = OPERATIONS[service]
    assert type(client).__name__ == class_name
    for method in methods:
        assert callable(getattr(client, method)), f"{class_name} has no {method}"


@pytest.mark.parametrize("service", ["cbh", "cbr", "cfw", "ces"])
def test_a_region_without_an_endpoint_is_refused_instead_of_guessed(service):
    session = HuaweiCloudSession(HuaweiCloudCredentials(ak="AK", sk="SK"), region="ap-southeast-1")
    with pytest.raises(Exception):
        session.client(service, "not-a-region")
