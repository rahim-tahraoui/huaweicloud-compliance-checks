from types import SimpleNamespace
from unittest import mock

from huaweicloud_compliance.providers.huaweicloud.services.kms.kms_service import KMS, KMSKey
from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

REGION = "la-south-2"


def _provider_with_client(regional_client):
    """Return a mocked provider whose regional client is the given mock."""
    provider = set_mocked_huaweicloud_provider(region=REGION)
    provider.generate_regional_clients = mock.MagicMock(
        return_value={REGION: regional_client}
    )
    return provider


class TestKMSService:
    def test_list_keys_parses_keys(self):
        key_data = SimpleNamespace(
            key_id="key-1",
            domain_id="domain-1",
            key_alias="my-key",
            key_state="2",
        )
        regional_client = mock.MagicMock(region=REGION)
        regional_client.list_keys.return_value = SimpleNamespace(key_details=[key_data])
        regional_client.show_key_rotation_status.return_value = SimpleNamespace(
            key_rotation_enabled=True,
            rotation_interval="365",
        )

        kms = KMS(_provider_with_client(regional_client))

        assert len(kms.keys) == 1
        key = kms.keys[0]
        assert isinstance(key, KMSKey)
        assert key.id == "key-1"
        assert key.domain_id == "domain-1"
        assert key.alias == "my-key"
        assert key.state == "2"
        assert key.is_rotation_enabled is True
        assert key.rotation_period == "365"
        assert key.region == REGION

    def test_list_keys_rotation_disabled(self):
        key_data = SimpleNamespace(
            key_id="key-2",
            domain_id="domain-1",
            key_alias="",
            key_state="2",
        )
        regional_client = mock.MagicMock(region=REGION)
        regional_client.list_keys.return_value = SimpleNamespace(key_details=[key_data])
        regional_client.show_key_rotation_status.return_value = SimpleNamespace(
            key_rotation_enabled=False,
            rotation_interval="",
        )

        kms = KMS(_provider_with_client(regional_client))

        assert len(kms.keys) == 1
        key = kms.keys[0]
        assert key.state == "2"
        assert key.is_rotation_enabled is False
        assert key.rotation_period == ""

    def test_list_keys_rotation_error_swallowed(self):
        key_data = SimpleNamespace(
            key_id="key-3",
            domain_id="domain-1",
            key_alias="k3",
            key_state="2",
        )
        regional_client = mock.MagicMock(region=REGION)
        regional_client.list_keys.return_value = SimpleNamespace(key_details=[key_data])
        regional_client.show_key_rotation_status.side_effect = Exception("boom")

        kms = KMS(_provider_with_client(regional_client))

        # The key is still parsed; rotation defaults are used.
        assert len(kms.keys) == 1
        key = kms.keys[0]
        assert key.id == "key-3"
        assert key.is_rotation_enabled is False
        assert key.rotation_period == ""

    def test_list_keys_empty(self):
        regional_client = mock.MagicMock(region=REGION)
        regional_client.list_keys.return_value = SimpleNamespace(key_details=[])

        kms = KMS(_provider_with_client(regional_client))

        assert kms.keys == []

    def test_list_keys_handles_sdk_error(self):
        regional_client = mock.MagicMock(region=REGION)
        regional_client.list_keys.side_effect = Exception("boom")

        kms = KMS(_provider_with_client(regional_client))

        # Errors are logged and swallowed; no partial/garbage resources.
        assert kms.keys == []


def _key_item(key_id="key-1", **fields):
    values = dict(key_id=key_id, domain_id="domain-1", key_alias="my-key", key_state="2",
                  key_spec="AES_256", key_usage="ENCRYPT_DECRYPT", origin="kms", default_key_flag="0")
    values.update(fields)
    return SimpleNamespace(**values)


def _kms_client(keys, **overrides):
    client = mock.MagicMock(region=REGION)
    client.list_keys.return_value = SimpleNamespace(key_details=keys, truncated="false")
    client.show_key_rotation_status.return_value = SimpleNamespace(key_rotation_enabled=True, rotation_interval=90)
    client.list_grants.return_value = SimpleNamespace(grants=[], truncated="false")
    for name, value in overrides.items():
        getattr(client, name).return_value = value
    return client


class TestKMSServiceRealAccounts:
    def test_all_key_algorithms_are_requested(self):
        # key_spec defaults to AES_256 in the API; without ALL no asymmetric or SM4 key is returned
        client = _kms_client([_key_item()])

        KMS(_provider_with_client(client))

        assert client.list_keys.call_args_list[0][0][0].body.key_spec == "ALL"

    def test_key_algorithm_usage_origin_and_default_flag_are_kept(self):
        client = _kms_client([_key_item("k1", key_spec="SM4", key_usage="ENCRYPT_DECRYPT", origin="external", default_key_flag="1",
                                        scheduled_deletion_date="1795000000", key_state="4")])

        kms = KMS(_provider_with_client(client))

        key = kms.keys[0]
        assert (key.key_spec, key.origin, key.default_key, key.scheduled_deletion_date) == ("SM4", "external", True, "1795000000")

    def test_rotation_is_not_requested_for_keys_that_cannot_be_rotated(self):
        client = _kms_client([
            _key_item("sym"), _key_item("rsa", key_spec="RSA_2048"), _key_item("sign", key_usage="SIGN_VERIFY"),
            _key_item("imported", origin="external"), _key_item("default", default_key_flag="1"), _key_item("pending", key_state="4")])

        kms = KMS(_provider_with_client(client))

        asked = [c[0][0].body.key_id for c in client.show_key_rotation_status.call_args_list]
        assert asked == ["sym"]
        assert {k.id: k.rotation_applicable for k in kms.keys} == {
            "sym": True, "rsa": False, "sign": False, "imported": False, "default": False, "pending": False}

    def test_a_key_without_algorithm_information_is_still_rotation_checked(self):
        client = _kms_client([SimpleNamespace(key_id="old", domain_id="d", key_alias="a", key_state="2")])

        kms = KMS(_provider_with_client(client))

        assert kms.keys[0].rotation_applicable and kms.keys[0].is_rotation_enabled

    def test_an_unreadable_rotation_status_is_unknown_not_disabled(self):
        client = _kms_client([_key_item()])
        client.show_key_rotation_status.side_effect = Exception("denied")

        kms = KMS(_provider_with_client(client))

        assert kms.keys[0].rotation_status_known is False

    def test_grants_are_read_with_the_key_id_and_every_page(self):
        first = SimpleNamespace(grants=[SimpleNamespace(grant_id="g1", grantee_principal="u1", grantee_principal_type="user", operations=["decrypt-data"],
                                                      issuing_principal="admin", name="n")], truncated="true", next_marker="g1")
        second = SimpleNamespace(grants=[SimpleNamespace(grant_id="g2", grantee_principal="dom-2", grantee_principal_type="Domain")], truncated="false")
        client = _kms_client([_key_item()])
        client.list_grants.side_effect = [first, second]

        kms = KMS(_provider_with_client(client))

        assert [(g.grantee_principal, g.grantee_principal_type) for g in kms.keys[0].grants] == [("u1", "user"), ("dom-2", "domain")]
        requests = [c[0][0].body for c in client.list_grants.call_args_list]
        assert [(r.key_id, r.marker) for r in requests] == [("key-1", None), ("key-1", "g1")]

    def test_grants_are_not_read_for_default_or_pending_keys(self):
        client = _kms_client([_key_item("default", default_key_flag="1"), _key_item("pending", key_state="4"), _key_item("custom")])

        KMS(_provider_with_client(client))

        assert [c[0][0].body.key_id for c in client.list_grants.call_args_list] == ["custom"]

    def test_unreadable_grants_are_unknown_not_empty(self):
        client = _kms_client([_key_item()])
        client.list_grants.side_effect = Exception("denied")

        assert KMS(_provider_with_client(client)).keys[0].grants is None

    def test_a_failed_key_list_is_recorded_per_region(self):
        client = _kms_client([])
        client.list_keys.side_effect = Exception("denied")

        kms = KMS(_provider_with_client(client))

        assert kms.is_unavailable(REGION, "keys") and kms.keys == []

    def test_the_kms_audit_config_is_merged_under_the_users_config(self):
        provider = _provider_with_client(_kms_client([]))
        provider.audit_config = {"kms_trusted_account_ids": ["acct-1"], "kms_allowed_key_specs": []}

        kms = KMS(provider)

        assert kms.config_list("kms_trusted_account_ids") == ["acct-1"]
        assert kms.config_list("kms_allowed_key_specs") == ["AES_256", "RSA_3072", "RSA_4096", "EC_P384"]  # empty: default
