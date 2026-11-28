from unittest import mock

from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)


class TestKmsKeyRotationEnabled:
    def test_rotation_enabled_passes(self):
        kms_client = mock.MagicMock()

        with (
            mock.patch(
                "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_huaweicloud_provider(),
            ),
            mock.patch(
                "huaweicloud_compliance.providers.huaweicloud.services.kms.kms_key_rotation_enabled.kms_key_rotation_enabled.kms_client",
                new=kms_client,
            ),
        ):
            from huaweicloud_compliance.providers.huaweicloud.services.kms.kms_key_rotation_enabled.kms_key_rotation_enabled import (
                kms_key_rotation_enabled,
            )
            from huaweicloud_compliance.providers.huaweicloud.services.kms.kms_service import KMSKey

            key = KMSKey(
                id="key-1",
                alias="rotated-key",
                is_rotation_enabled=True,
                region="la-south-2",
            )
            kms_client.keys = [key]
            kms_client.audited_account = "123456789012"

            check = kms_key_rotation_enabled()
            result = check.execute()

            assert len(result) == 1
            assert result[0].status == "PASS"
            assert "enabled" in result[0].status_extended

    def test_rotation_disabled_fails(self):
        kms_client = mock.MagicMock()

        with (
            mock.patch(
                "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_huaweicloud_provider(),
            ),
            mock.patch(
                "huaweicloud_compliance.providers.huaweicloud.services.kms.kms_key_rotation_enabled.kms_key_rotation_enabled.kms_client",
                new=kms_client,
            ),
        ):
            from huaweicloud_compliance.providers.huaweicloud.services.kms.kms_key_rotation_enabled.kms_key_rotation_enabled import (
                kms_key_rotation_enabled,
            )
            from huaweicloud_compliance.providers.huaweicloud.services.kms.kms_service import KMSKey

            key = KMSKey(
                id="key-1",
                alias="static-key",
                is_rotation_enabled=False,
                region="la-south-2",
            )
            kms_client.keys = [key]
            kms_client.audited_account = "123456789012"

            check = kms_key_rotation_enabled()
            result = check.execute()

            assert len(result) == 1
            assert result[0].status == "FAIL"
            assert "does not have rotation enabled" in result[0].status_extended

    def test_no_keys(self):
        kms_client = mock.MagicMock()

        with (
            mock.patch(
                "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_huaweicloud_provider(),
            ),
            mock.patch(
                "huaweicloud_compliance.providers.huaweicloud.services.kms.kms_key_rotation_enabled.kms_key_rotation_enabled.kms_client",
                new=kms_client,
            ),
        ):
            from huaweicloud_compliance.providers.huaweicloud.services.kms.kms_key_rotation_enabled.kms_key_rotation_enabled import (
                kms_key_rotation_enabled,
            )

            kms_client.keys = []
            kms_client.audited_account = "123456789012"

            check = kms_key_rotation_enabled()
            result = check.execute()

            assert len(result) == 0


class TestKmsKeyRotationRealAccounts:
    """Keys that cannot be rotated are skipped; unknown status is MANUAL, not FAIL."""

    def _run(self, keys, unavailable=()):
        kms_client = mock.MagicMock()
        kms_client.keys = keys
        kms_client.audited_account = "123456789012"
        kms_client.unavailable = set(unavailable)
        with mock.patch(
            "huaweicloud_compliance.providers.huaweicloud.services.kms.kms_key_rotation_enabled.kms_key_rotation_enabled.kms_client",
            new=kms_client,
        ):
            from huaweicloud_compliance.providers.huaweicloud.services.kms.kms_key_rotation_enabled.kms_key_rotation_enabled import (
                kms_key_rotation_enabled,
            )

            return kms_key_rotation_enabled().execute()

    def test_a_key_that_cannot_be_rotated_is_skipped(self):
        from huaweicloud_compliance.providers.huaweicloud.services.kms.kms_service import KMSKey

        assert self._run([KMSKey(id="k", region="r", key_spec="RSA_2048", rotation_applicable=False)]) == []

    def test_an_unknown_rotation_status_is_manual(self):
        from huaweicloud_compliance.providers.huaweicloud.services.kms.kms_service import KMSKey

        findings = self._run([KMSKey(id="k", alias="a", region="r", rotation_status_known=False)])
        assert [f.status for f in findings] == ["MANUAL"]

    def test_an_unreadable_region_is_manual(self):
        findings = self._run([], unavailable={"r1:keys"})
        assert [(f.status, f.region) for f in findings] == [("MANUAL", "r1")]
