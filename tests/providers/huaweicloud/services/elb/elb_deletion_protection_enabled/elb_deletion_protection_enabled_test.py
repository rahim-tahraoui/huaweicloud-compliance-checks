from unittest import mock

from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

R = "la-south-2"
CHECK_PATH = (
    "huaweicloud_compliance.providers.huaweicloud.services.elb.elb_deletion_protection_enabled.elb_deletion_protection_enabled.elb_client"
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
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_deletion_protection_enabled.elb_deletion_protection_enabled import (
            elb_deletion_protection_enabled,
        )
        from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_service import (
            LoadBalancer,
        )

        for name, value in client_attrs.items():
            setattr(elb_client, name, eval(value))
        elb_client.audited_account = "123456789012"

        return elb_deletion_protection_enabled().execute()


class TestElbDeletionProtectionEnabled:
    def test_fail_disabled(self):
        result = _run(load_balancers="[LoadBalancer(id='lb-1', name='lb', deletion_protection_enable=False, region=R)]")

        assert [r.status for r in result] == ['FAIL']
        assert all(r.resource_arn.startswith("huaweicloud:elb:{R}:123456789012:".format(R=R)) for r in result)

    def test_pass_enabled(self):
        result = _run(load_balancers="[LoadBalancer(id='lb-1', name='lb', deletion_protection_enable=True, region=R)]")

        assert [r.status for r in result] == ['PASS']
        assert all(r.resource_arn.startswith("huaweicloud:elb:{R}:123456789012:".format(R=R)) for r in result)

    def test_empty(self):
        result = _run(load_balancers='[]')

        assert [r.status for r in result] == []
