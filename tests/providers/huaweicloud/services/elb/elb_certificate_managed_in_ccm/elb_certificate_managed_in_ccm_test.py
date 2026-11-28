from unittest import mock

from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

R = "la-south-2"
CHECK_PATH = "huaweicloud_compliance.providers.huaweicloud.services.elb.elb_certificate_managed_in_ccm.elb_certificate_managed_in_ccm.elb_client"


def _run(audit_config=None, **client_attrs):
    elb_client = mock.MagicMock()
    with (
        mock.patch(
            "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_huaweicloud_provider(),
        ),
        mock.patch(CHECK_PATH, new=elb_client),
    ):
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_certificate_managed_in_ccm.elb_certificate_managed_in_ccm import (
            elb_certificate_managed_in_ccm,
        )
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_service import (
            Certificate, Listener,
        )

        for name, value in client_attrs.items():
            setattr(elb_client, name, eval(value))
        elb_client.audited_account = "123456789012"
        elb_client.audit_config = audit_config if audit_config is not None else {}

        return elb_certificate_managed_in_ccm().execute()


def _statuses(result):
    return [r.status for r in result]


def _by_id(result):
    return {r.resource_id: r.status for r in result}


def _cert(id_, **kw):
    extra = "".join(f", {k}={v!r}" for k, v in kw.items())
    return f"Certificate(id={id_!r}, name={id_!r}{extra}, region=R)"


def _listener(default="", sni=()):
    return f"Listener(id='l-1', name='l', protocol='HTTPS', default_tls_container_ref={default!r}, sni_container_refs={list(sni)!r}, region=R)"


class TestElbCertificateManagedInCcm:
    def test_pass_when_source_is_scm(self):
        result = _run(certificates=f"[{_cert('c-1', type='server', source='scm')}]", listeners=f"[{_listener('c-1')}]")

        assert _statuses(result) == ["PASS"]
        assert "managed in CCM" in result[0].status_extended
        assert result[0].resource_arn == "huaweicloud:elb:la-south-2:123456789012:certificate/c-1"

    def test_pass_when_only_the_scm_certificate_id_is_present(self):
        result = _run(certificates=f"[{_cert('c-1', type='server', scm_certificate_id='scm-1')}]", listeners=f"[{_listener('c-1')}]")

        assert _statuses(result) == ["PASS"]

    def test_fail_for_a_manually_uploaded_certificate_in_use(self):
        result = _run(certificates=f"[{_cert('c-1', type='server')}]", listeners=f"[{_listener('c-1')}]")

        assert _statuses(result) == ["FAIL"]
        assert "not managed in CCM" in result[0].status_extended

    def test_sni_certificates_count_as_in_use(self):
        result = _run(certificates=f"[{_cert('c-2', type='server')}]", listeners=f"[{_listener('c-1', sni=('c-2',))}]")

        assert _by_id(result) == {"c-2": "FAIL"}

    def test_certificates_that_no_listener_uses_are_skipped(self):
        assert _run(certificates=f"[{_cert('c-1', type='server')}]", listeners=f"[{_listener('other')}]") == []

    def test_ca_certificates_are_skipped(self):
        assert _run(certificates=f"[{_cert('c-1', type='client')}]", listeners=f"[{_listener('c-1')}]") == []

    def test_sm_server_certificates_are_evaluated(self):
        result = _run(certificates=f"[{_cert('c-1', type='server_sm')}]", listeners=f"[{_listener('c-1')}]")

        assert _statuses(result) == ["FAIL"]

    def test_certificate_without_a_type_is_evaluated(self):
        result = _run(certificates=f"[{_cert('c-1')}]", listeners=f"[{_listener('c-1')}]")

        assert _statuses(result) == ["FAIL"]
