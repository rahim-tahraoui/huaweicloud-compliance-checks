from freezegun import freeze_time
from unittest import mock

from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

R = "la-south-2"
CHECK_PATH = "huaweicloud_compliance.providers.huaweicloud.services.elb.elb_certificate_expiring_soon.elb_certificate_expiring_soon.elb_client"


def _run(audit_config=None, **client_attrs):
    elb_client = mock.MagicMock()
    with (
        mock.patch(
            "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_huaweicloud_provider(),
        ),
        mock.patch(CHECK_PATH, new=elb_client),
    ):
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_certificate_expiring_soon.elb_certificate_expiring_soon import (
            elb_certificate_expiring_soon,
        )
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_service import (
            Certificate,
        )

        for name, value in client_attrs.items():
            setattr(elb_client, name, eval(value))
        elb_client.audited_account = "123456789012"
        elb_client.audit_config = audit_config or {}

        return elb_certificate_expiring_soon().execute()


def _statuses(result):
    return [r.status for r in result]


NOW = "2026-11-08 00:00:00"


def _cert(expire_time, cid="c-1"):
    return f"Certificate(id='{cid}', name='c', expire_time='{expire_time}', region=R)"


@freeze_time(NOW)
class TestElbCertificateExpiringSoon:
    def test_fail_when_expiring_within_30_days(self):
        result = _run(certificates=f"[{_cert('2026-11-18T00:00:00Z')}]")

        assert _statuses(result) == ["FAIL"]
        assert "10 day(s)" in result[0].status_extended

    def test_pass_when_far_from_expiry(self):
        result = _run(certificates=f"[{_cert('2027-06-01T00:00:00Z')}]")

        assert _statuses(result) == ["PASS"]

    def test_exactly_30_days_passes_and_just_under_fails(self):
        result = _run(
            certificates=f"[{_cert('2026-12-08T00:00:00Z', 'on-limit')}, {_cert('2026-12-07T23:59:59Z', 'just-under')}]"
        )

        assert {r.resource_id: r.status for r in result} == {"on-limit": "PASS", "just-under": "FAIL"}

    def test_expired_certificates_are_left_to_the_not_expired_check(self):
        assert _run(certificates=f"[{_cert('2020-01-01T00:00:00Z')}]") == []

    def test_unparseable_or_missing_expiry_is_skipped(self):
        assert _run(certificates=f"[{_cert('not-a-date', 'a')}, {_cert('', 'b')}]") == []

    def test_other_expiry_formats_are_understood(self):
        result = _run(certificates=f"[{_cert('2026-11-20 10:00:00')}]")

        assert _statuses(result) == ["FAIL"]

    def test_configured_warning_days_are_used(self):
        cert = f"[{_cert('2026-12-23T00:00:00Z')}]"  # 45 days away

        assert _statuses(_run(certificates=cert)) == ["PASS"]
        assert _statuses(_run(audit_config={"elb_certificate_expiry_days": 60}, certificates=cert)) == ["FAIL"]

    def test_invalid_configuration_falls_back_to_30_days(self):
        cert = f"[{_cert('2026-11-18T00:00:00Z')}]"  # 10 days away

        for bad in ("soon", True, 0, -5, None):
            result = _run(audit_config={"elb_certificate_expiry_days": bad}, certificates=cert)
            assert _statuses(result) == ["FAIL"], bad

    def test_empty(self):
        assert _run(certificates="[]") == []
