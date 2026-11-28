"""
Run every ELB check against the local cloud (no network, no credentials).

    pytest local_test -v

The check classes and elb_service.py are the real, unchanged ones. Only the
Huawei Cloud client is replaced by local_test/local_cloud.py.
"""
import json

import huaweicloudsdkelb.v3.model as sdk
import pytest

from local_test.local_cloud import (
    ACCOUNT_ID,
    HERE,
    LocalCloud,
    build_model,
    discover_elb_check_ids,
    run_check,
)

EXPECTED = {
    k: v
    for k, v in json.loads((HERE / "expected_elb_results.json").read_text(encoding="utf-8")).items()
    if not k.startswith("_")
}
CHECK_IDS = discover_elb_check_ids()


@pytest.fixture(scope="module")
def cloud():
    return LocalCloud()


@pytest.fixture(scope="module")
def cloud_paged():
    """Same data, but the local API returns at most 2 items per page."""
    return LocalCloud(page_cap=2)


def statuses(findings):
    result = {f.resource_id: f.status for f in findings}
    assert len(result) == len(findings), "a check returned two findings for the same resource"
    return result


# ------------------------------------------------------------------ checks
@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_check_results_match_expected(check_id, cloud):
    assert check_id in EXPECTED, f"Add expected results for {check_id} to expected_elb_results.json"
    assert statuses(run_check(check_id, cloud.elb)) == EXPECTED[check_id]


@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_results_do_not_change_when_api_is_paginated(check_id, cloud_paged):
    assert statuses(run_check(check_id, cloud_paged.elb)) == EXPECTED[check_id]


@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_findings_have_region_arn_and_text(check_id, cloud):
    findings = run_check(check_id, cloud.elb)
    assert findings
    for f in findings:
        region = cloud.region_of[f.resource_id]
        assert f.region == region
        assert f.resource_arn.startswith(f"huaweicloud:elb:{region}:{ACCOUNT_ID}:")
        assert f.resource_arn.endswith(f.resource_id)
        assert f.status in ("PASS", "FAIL")
        assert f.status_extended


def test_every_check_has_expectations_and_both_outcomes():
    assert set(EXPECTED) == set(CHECK_IDS), "expected_elb_results.json and the check folders differ"
    for check_id, results in EXPECTED.items():
        assert "PASS" in results.values(), f"{check_id} has no PASS scenario"
        assert "FAIL" in results.values(), f"{check_id} has no FAIL scenario"


# ------------------------------------------------------------------ service (local API -> service models)
def test_public_detection_uses_publicips_eips_and_global_eips(cloud):
    assert {lb.id: lb.is_public for lb in cloud.elb.load_balancers} == {
        "lb-01-public-ok": True,       # publicips
        "lb-02-public-eip": True,      # eips
        "lb-03-private": False,
        "lb-04-no-vpc-frozen": True,   # global_eips
        "lb-05-minimal": False,        # most optional fields missing
        "lb-eu-01-private": False,
    }


def test_https_redirect_detection(cloud):
    flags = {l.id: l.redirects_to_https for l in cloud.elb.listeners if l.protocol == "HTTP"}
    assert flags["l-http-redirect"] is True
    assert flags["l-http-redirect-to-http"] is False
    assert flags["l-http-disabled-redirect"] is False
    assert flags["l-http-public-noredirect"] is False


def test_service_collects_every_resource_type(cloud):
    elb = cloud.elb
    assert len(elb.load_balancers) == 6
    assert len(elb.listeners) == 16
    assert len(elb.certificates) == 10
    assert len(elb.pools) == 6
    assert len(elb.health_monitors) == 2
    assert len(elb.members) == 9
    assert elb.security_policies == {
        "sp-legacy": ["TLSv1.1", "TLSv1.2"],
        "sp-modern": ["TLSv1.2", "TLSv1.3"],
    }


def test_members_are_only_requested_for_pools_that_have_members(cloud_paged):
    asked = {
        region: {c["pool_id"] for c in client.calls if c["method"] == "list_members"}
        for region, client in cloud_paged.clients.items()
    }
    assert asked == {
        "ap-southeast-1": {"pool-ok", "pool-no-monitor", "pool-many"},
        "eu-west-101": {"pool-eu"},
    }


def test_paginated_local_api_really_returns_several_pages(cloud_paged):
    calls = cloud_paged.clients["ap-southeast-1"].calls
    assert sum(c["method"] == "list_load_balancers" for c in calls) == 3  # 5 items, 2 per page
    assert sum(c["method"] == "list_listeners" for c in calls) == 8       # 15 items, 2 per page


# ------------------------------------------------------------------ the local data itself
def test_local_data_rejects_fields_the_sdk_does_not_have():
    with pytest.raises(ValueError, match="not_a_real_field"):
        build_model(sdk.LoadBalancer, {"id": "x", "not_a_real_field": 1})
    with pytest.raises(ValueError, match="bogus"):
        build_model(sdk.Listener, {"id": "x", "loadbalancers": [{"id": "lb", "bogus": 1}]})


def test_local_data_is_built_from_real_sdk_model_classes(cloud):
    client = cloud.clients["ap-southeast-1"]
    response = client.list_load_balancers(sdk.ListLoadBalancersRequest(limit=100))
    assert isinstance(response, sdk.ListLoadBalancersResponse)
    assert isinstance(response.loadbalancers[0], sdk.LoadBalancer)
    assert isinstance(response.loadbalancers[0].publicips[0], sdk.PublicIpInfo)


# ------------------------------------------------------------------ new fields, clock and configuration
def test_service_reads_logging_listener_and_default_pool_fields(cloud):
    lbs = {lb.id: lb for lb in cloud.elb.load_balancers}
    assert (lbs["lb-01-public-ok"].log_group_id, lbs["lb-01-public-ok"].log_topic_id) == ("lts-group-01", "lts-topic-01")
    assert (lbs["lb-03-private"].log_group_id, lbs["lb-03-private"].log_topic_id) == ("lts-group-02", "")
    assert lbs["lb-04-no-vpc-frozen"].listener_ids == []
    assert lbs["lb-05-minimal"].listener_ids == ["l-https-no-policy"]

    listeners = {l.id: l for l in cloud.elb.listeners}
    assert listeners["l-https-good"].default_pool_id == "pool-ok"
    assert listeners["l-http-public-noredirect"].default_pool_id == ""
    assert listeners["l-http-public-noredirect"].has_l7_policy is True   # REDIRECT_TO_POOL policy
    assert listeners["l-http-redirect"].has_l7_policy is True            # REDIRECT_TO_LISTENER policy
    assert listeners["l-http-disabled-redirect"].has_l7_policy is False  # disabled policy is ignored


def test_checks_run_with_the_frozen_clock(cloud):
    findings = run_check("elb_certificate_expiring_soon", cloud.elb)
    detail = {f.resource_id: f.status_extended for f in findings}
    assert "10 day(s)" in detail["cert-expiring-10d"]
    assert "30 day(s)" in detail["cert-expiring-on-limit"]


def test_certificate_warning_days_can_be_configured():
    cloud = LocalCloud(audit_config={"elb_certificate_expiry_days": 60})
    result = statuses(run_check("elb_certificate_expiring_soon", cloud.elb))
    assert result["cert-expiring-on-limit"] == "FAIL"   # 30 days away, inside a 60 day window
    assert result["cert-valid-1"] == "PASS"


# ------------------------------------------------------------------ second batch: new fields and options
def test_service_reads_az_waf_ipgroup_certificate_and_pool_fields(cloud):
    lbs = {lb.id: lb for lb in cloud.elb.load_balancers}
    assert lbs["lb-01-public-ok"].availability_zones == ["ap-southeast-1a", "ap-southeast-1b"]
    assert lbs["lb-04-no-vpc-frozen"].availability_zones == ["ap-southeast-1a"]
    assert lbs["lb-05-minimal"].availability_zones == []
    assert (lbs["lb-01-public-ok"].waf_failure_action, lbs["lb-02-public-eip"].waf_failure_action) == ("forward", "")

    listeners = {l.id: l for l in cloud.elb.listeners}
    group = listeners["l-https-good"]
    assert (group.ipgroup_id, group.ipgroup_enabled, group.ipgroup_type) == ("ipgroup-office", True, "white")
    assert (listeners["l-http-private"].ipgroup_type, listeners["l-http-private"].ipgroup_enabled) == ("black", True)
    switched_off = listeners["l-http-public-noredirect"]
    assert (switched_off.ipgroup_id, switched_off.ipgroup_enabled) == ("ipgroup-old", False)
    assert (listeners["l-https-weak"].ipgroup_id, listeners["l-https-weak"].ipgroup_enabled) == ("", False)

    certs = {c.id: c for c in cloud.elb.certificates}
    assert (certs["cert-valid-1"].source, certs["cert-valid-1"].scm_certificate_id) == ("scm", "scm-0001")
    assert certs["cert-valid-2"].source == "" and certs["cert-valid-2"].scm_certificate_id == ""

    pools = {p.id: p for p in cloud.elb.pools}
    many = pools["pool-many"]
    assert (many.protocol, many.az_affinity_enabled, many.az_fallback_strategy) == ("TCP", True, "forward_to_all_member_of_local_az")
    assert (many.connection_drain_enabled, many.connection_drain_timeout) == (True, 300)
    assert (pools["pool-ok"].protocol, pools["pool-ok"].connection_drain_enabled) == ("HTTP", None)       # not offered for HTTP pools
    assert (pools["pool-no-monitor"].protocol, pools["pool-no-monitor"].connection_drain_enabled) == ("TCP", None)   # API returned nothing
    assert pools["pool-no-members"].connection_drain_enabled is False
    assert pools["pool-bare"].az_affinity_enabled is False and pools["pool-bare"].az_fallback_strategy == ""


def test_access_control_can_be_limited_to_public_load_balancers():
    cloud = LocalCloud(audit_config={"elb_listener_access_control_public_only": True})
    result = statuses(run_check("elb_listener_access_control_enabled", cloud.elb))
    assert result == {
        # lb-01 (publicips) and lb-02 (eips) are public; lb-03, lb-05 and the EU load balancer are not
        "l-https-good": "PASS", "l-http-redirect": "PASS", "l-http-public-noredirect": "FAIL", "l-http-redirect-to-http": "FAIL",
        "l-http-disabled-redirect": "FAIL", "l-https-weak": "FAIL", "l-https-weak-tls11": "FAIL", "l-https-nocert": "FAIL",
    }


def test_accepted_encrypted_protocols_can_be_configured():
    cloud = LocalCloud(audit_config={"elb_listener_encrypted_protocols": ["HTTPS", "TLS", "TCP"]})
    result = statuses(run_check("elb_listener_encrypted_protocol", cloud.elb))
    assert result["l-tcp-db"] == "PASS"            # TCP is now accepted
    assert result["l-http-private"] == "FAIL"      # plain HTTP is still not


def test_recommended_security_policies_can_be_configured():
    cloud = LocalCloud(audit_config={"elb_recommended_security_policies": ["tls-1-2-strict"]})
    result = statuses(run_check("elb_listener_recommended_security_policy", cloud.elb))
    assert result["l-https-good"] == "PASS"        # tls-1-2-strict
    assert result["l-https-nocert"] == "FAIL"      # tls-1-2 is no longer on the list
    assert result["l-https-custom-strong"] == "PASS"   # custom policy limited to TLS 1.2/1.3 is judged by its protocols


def test_ccm_check_only_looks_at_certificates_that_listeners_use(cloud):
    result = statuses(run_check("elb_certificate_managed_in_ccm", cloud.elb))
    assert "cert-expired-2" not in result          # CCM certificate that no listener uses
    assert "cert-client-ca" not in result          # CA certificates are skipped
    assert "cert-expiring-10d" not in result       # manually uploaded but unused


# ------------------------------------------------------------------ audit config file (config/audit_config/elb.yaml)
ELB_LOADER = "huaweicloud_compliance.providers.huaweicloud.services.elb.elb_service.load_service_audit_config"


def test_the_elb_audit_config_file_is_loaded_by_default(cloud):
    config = cloud.elb.audit_config
    assert config["elb_certificate_expiry_days"] == 30
    assert config["elb_listener_access_control_public_only"] is False
    assert "HTTPS" in config["elb_listener_encrypted_protocols"]
    assert "tls-1-2" in config["elb_recommended_security_policies"]


def test_values_written_in_the_elb_file_change_the_results():
    from unittest import mock

    with mock.patch(ELB_LOADER, return_value={"elb_certificate_expiry_days": 60}):
        cloud = LocalCloud()
    assert statuses(run_check("elb_certificate_expiring_soon", cloud.elb))["cert-expiring-on-limit"] == "FAIL"


def test_the_users_config_beats_the_elb_file():
    from unittest import mock

    with mock.patch(ELB_LOADER, return_value={"elb_certificate_expiry_days": 60}):
        cloud = LocalCloud(audit_config={"elb_certificate_expiry_days": 15})
    assert statuses(run_check("elb_certificate_expiring_soon", cloud.elb))["cert-expiring-on-limit"] == "PASS"


def test_checks_still_work_when_there_is_no_elb_file():
    from unittest import mock

    with mock.patch(ELB_LOADER, return_value={}):
        cloud = LocalCloud()
    assert statuses(run_check("elb_listener_encrypted_protocol", cloud.elb))["l-https-good"] == "PASS"
    assert statuses(run_check("elb_certificate_expiring_soon", cloud.elb))["cert-expiring-10d"] == "FAIL"
