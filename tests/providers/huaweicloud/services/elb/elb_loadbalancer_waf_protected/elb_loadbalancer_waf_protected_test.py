from unittest import mock

from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

R = "la-south-2"
CHECK_PATH = "huaweicloud_compliance.providers.huaweicloud.services.elb.elb_loadbalancer_waf_protected.elb_loadbalancer_waf_protected.elb_client"


def _run(audit_config=None, **client_attrs):
    elb_client = mock.MagicMock()
    with (
        mock.patch(
            "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_huaweicloud_provider(),
        ),
        mock.patch(CHECK_PATH, new=elb_client),
    ):
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_loadbalancer_waf_protected.elb_loadbalancer_waf_protected import (
            elb_loadbalancer_waf_protected,
        )
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_service import (
            LoadBalancer, Listener,
        )

        for name, value in client_attrs.items():
            setattr(elb_client, name, eval(value))
        elb_client.audited_account = "123456789012"
        elb_client.audit_config = audit_config if audit_config is not None else {}

        return elb_loadbalancer_waf_protected().execute()


def _statuses(result):
    return [r.status for r in result]


def _by_id(result):
    return {r.resource_id: r.status for r in result}


def _lb(id_, waf=""):
    return f"LoadBalancer(id={id_!r}, name={id_!r}, waf_failure_action={waf!r}, region=R)"


def _listener(protocol, *lbs):
    return f"Listener(id='l-{protocol}', name='l', protocol={protocol!r}, loadbalancer_ids={list(lbs)!r}, region=R)"


class TestElbLoadBalancerWafProtected:
    def test_pass_when_connected_to_waf(self):
        result = _run(load_balancers=f"[{_lb('lb-1', 'forward')}]", listeners=f"[{_listener('HTTPS', 'lb-1')}]")

        assert _statuses(result) == ["PASS"]
        assert "failure action: forward" in result[0].status_extended
        assert result[0].resource_arn == "huaweicloud:elb:la-south-2:123456789012:loadbalancer/lb-1"

    def test_fail_when_web_listeners_have_no_waf(self):
        result = _run(load_balancers=f"[{_lb('lb-1')}]", listeners=f"[{_listener('HTTP', 'lb-1')}]")

        assert _statuses(result) == ["FAIL"]
        assert "without WAF" in result[0].status_extended

    def test_load_balancers_without_web_listeners_are_skipped(self):
        assert _run(load_balancers=f"[{_lb('lb-1')}]", listeners=f"[{_listener('TCP', 'lb-1')}]") == []

    def test_load_balancers_without_listeners_are_skipped(self):
        assert _run(load_balancers=f"[{_lb('lb-1')}]", listeners="[]") == []

    def test_only_load_balancers_with_web_listeners_are_reported(self):
        result = _run(
            load_balancers=f"[{_lb('web', 'discard')}, {_lb('tcp-only')}, {_lb('web-no-waf')}]",
            listeners=f"[{_listener('HTTP', 'web', 'web-no-waf')}, {_listener('TCP', 'tcp-only')}]",
        )

        assert _by_id(result) == {"web": "PASS", "web-no-waf": "FAIL"}

    def test_terminated_https_counts_as_a_web_listener(self):
        result = _run(load_balancers=f"[{_lb('lb-1')}]", listeners=f"[{_listener('TERMINATED_HTTPS', 'lb-1')}]")

        assert _statuses(result) == ["FAIL"]
