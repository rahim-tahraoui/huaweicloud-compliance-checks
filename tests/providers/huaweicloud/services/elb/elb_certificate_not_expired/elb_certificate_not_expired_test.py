from unittest import mock

from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

R = "la-south-2"
CHECK_PATH = (
    "huaweicloud_compliance.providers.huaweicloud.services.elb.elb_certificate_not_expired.elb_certificate_not_expired.elb_client"
)


def _run(**client_attrs):
    elb_client = mock.MagicMock()
    with (
        mock.patch(
            "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_huaweicloud_provider(),
        ),
        mock.patch(CHECK_PATH, new=elb_client),
    ):
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_certificate_not_expired.elb_certificate_not_expired import (
            elb_certificate_not_expired,
        )
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_service import (
            Certificate,
        )

        for name, value in client_attrs.items():
            setattr(elb_client, name, eval(value))
        elb_client.audited_account = "123456789012"

        return elb_certificate_not_expired().execute()


class TestElbCertificateNotExpired:
    def test_fail_expired(self):
        result = _run(certificates="[Certificate(id='c-1', name='c', expire_time='2020-01-01T00:00:00Z', region=R)]")

        assert [r.status for r in result] == ['FAIL']
        assert all(r.resource_arn.startswith("huaweicloud:elb:{R}:123456789012:".format(R=R)) for r in result)

    def test_pass_valid(self):
        result = _run(certificates="[Certificate(id='c-1', name='c', expire_time='2999-01-01T00:00:00Z', region=R)]")

        assert [r.status for r in result] == ['PASS']
        assert all(r.resource_arn.startswith("huaweicloud:elb:{R}:123456789012:".format(R=R)) for r in result)

    def test_fail_expired_space_format(self):
        result = _run(certificates="[Certificate(id='c-1', name='c', expire_time='2020-01-01 00:00:00', region=R)]")

        assert [r.status for r in result] == ['FAIL']
        assert all(r.resource_arn.startswith("huaweicloud:elb:{R}:123456789012:".format(R=R)) for r in result)

    def test_skip_unparseable(self):
        result = _run(certificates="[Certificate(id='c-1', name='c', expire_time='not-a-date', region=R)]")

        assert [r.status for r in result] == []
