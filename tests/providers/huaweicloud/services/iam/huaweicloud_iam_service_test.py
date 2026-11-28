from types import SimpleNamespace
from unittest import mock

from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_service import (
    IAM,
    IAMUser,
    MFADevice,
)
from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

REGION = "la-south-2"
DOMAIN_ID = "123456789012"


def _build_client(
    password_policy=None,
    users=None,
    mfa_devices=None,
    operation_protection=True,
):
    """Build a single mock IAM client serving all four IAM fetch calls."""
    client = mock.MagicMock()

    if password_policy is None:
        password_policy = SimpleNamespace(
            minimum_password_length=8,
            maximum_password_length=32,
            minimum_password_age=1,
            password_validity_period=90,
            password_char_combination=3,
            maximum_consecutive_identical_chars=2,
            number_of_recent_passwords_disallowed=5,
            password_not_username_or_invert=True,
        )
    client.show_domain_password_policy.return_value = SimpleNamespace(
        password_policy=password_policy
    )

    if users is None:
        users = []
    client.keystone_list_users.return_value = SimpleNamespace(users=users)

    if mfa_devices is None:
        mfa_devices = []
    client.list_user_mfa_devices.return_value = SimpleNamespace(
        virtual_mfa_devices=mfa_devices
    )

    client.show_domain_protect_policy.return_value = SimpleNamespace(
        protect_policy=SimpleNamespace(operation_protection=operation_protection)
    )

    return client


def _provider_with_client(client):
    """Return a mocked global-service provider whose single client is the mock."""
    provider = set_mocked_huaweicloud_provider(region=REGION, domain_id=DOMAIN_ID)
    provider.session.client = mock.MagicMock(return_value=client)
    return provider


class TestIAMService:
    def test_parses_all_resources(self):
        users = [
            SimpleNamespace(
                id="user-1",
                name="alice",
                enabled=True,
                password_expires_at="2026-12-31T00:00:00Z",
            ),
            SimpleNamespace(
                id="user-2",
                name="bob",
                enabled=False,
                password_expires_at=None,
            ),
        ]
        mfa_devices = [
            SimpleNamespace(serial_number="mfa-serial-1", user_id="user-1"),
        ]
        client = _build_client(
            users=users,
            mfa_devices=mfa_devices,
            operation_protection=True,
        )

        iam = IAM(_provider_with_client(client))

        # Password policy
        assert iam.password_policy.minimum_password_length == 8
        assert iam.password_policy.maximum_password_length == 32
        assert iam.password_policy.minimum_password_age == 1
        assert iam.password_policy.password_validity_period == 90
        assert iam.password_policy.password_char_combination == 3
        assert iam.password_policy.maximum_consecutive_identical_chars == 2
        assert iam.password_policy.number_of_recent_passwords_disallowed == 5
        assert iam.password_policy.password_not_username_or_invert is True

        # Users
        assert len(iam.users) == 2
        assert all(isinstance(u, IAMUser) for u in iam.users)
        alice = iam.users[0]
        assert alice.id == "user-1"
        assert alice.name == "alice"
        assert alice.enabled is True
        assert alice.password_expires_at == "2026-12-31T00:00:00Z"
        bob = iam.users[1]
        assert bob.name == "bob"
        assert bob.enabled is False

        # MFA devices
        assert len(iam.mfa_devices) == 1
        assert isinstance(iam.mfa_devices[0], MFADevice)
        assert iam.mfa_devices[0].serial_number == "mfa-serial-1"
        assert iam.mfa_devices[0].user_id == "user-1"

        # Operation protection
        assert iam.operation_protection.enabled is True
        assert iam.operation_protection.account_id == DOMAIN_ID

    def test_operation_protection_disabled(self):
        client = _build_client(operation_protection=False)

        iam = IAM(_provider_with_client(client))

        assert iam.operation_protection.enabled is False

    def test_empty_users_and_mfa_devices(self):
        client = _build_client(users=[], mfa_devices=[])

        iam = IAM(_provider_with_client(client))

        assert iam.users == []
        assert iam.mfa_devices == []

    def test_list_users_sdk_error_is_swallowed(self):
        client = _build_client(
            mfa_devices=[
                SimpleNamespace(serial_number="mfa-serial-1", user_id="user-1")
            ],
            operation_protection=True,
        )
        # keystone_list_users raises; other fetches must still succeed.
        client.keystone_list_users.side_effect = Exception("boom")

        iam = IAM(_provider_with_client(client))

        # Failed fetch leaves its default empty list.
        assert iam.users == []
        # Other fetches unaffected.
        assert iam.password_policy.minimum_password_length == 8
        assert len(iam.mfa_devices) == 1
        assert iam.operation_protection.enabled is True


class TestIAMServiceRealApiCalls:
    """The requests the service sends must be ones the real Huawei Cloud API accepts."""

    def test_password_policy_request_carries_the_domain_id(self):
        # The domain id is a path parameter; without it the real call goes to a literal {domain_id} URL.
        client = _build_client()

        IAM(_provider_with_client(client))

        request = client.show_domain_password_policy.call_args[0][0]
        assert request.domain_id == DOMAIN_ID

    def test_unreadable_password_policy_is_none_not_a_policy_of_zeros(self):
        client = _build_client()
        client.show_domain_password_policy.side_effect = Exception("denied")

        iam = IAM(_provider_with_client(client))

        assert iam.password_policy is None
        assert "password_policy" in iam.unavailable

    def test_role_assignments_use_the_documented_page_size_and_all_scopes(self):
        client = _build_client()
        client.show_domain_role_assignments.return_value = SimpleNamespace(total_num=0, role_assignments=[])

        IAM(_provider_with_client(client))

        requests = [c[0][0] for c in client.show_domain_role_assignments.call_args_list]
        assert {r.scope for r in requests} == {"domain", "project", "enterprise_project"}
        assert all(r.per_page == 50 and r.page == 1 for r in requests)  # API maximum is 50

    def test_users_get_access_keys_details_and_root_flag(self):
        client = _build_client(users=[SimpleNamespace(id="u1", name="alice", enabled=True, password_expires_at=None, access_mode="default")])
        client.show_user.return_value = SimpleNamespace(user=SimpleNamespace(
            is_domain_owner=False, pwd_create_time="2026-01-01T00:00:00Z", create_time=None,
            last_login_time=None, access_mode="console"))
        client.list_permanent_access_keys.return_value = SimpleNamespace(credentials=[
            SimpleNamespace(access="AKIAEXAMPLE123456789", status="Active", create_time="2026-01-01T00:00:00Z", description="")])

        iam = IAM(_provider_with_client(client))

        user = iam.users[0]
        assert user.pwd_create_time == "2026-01-01T00:00:00Z" and user.access_mode == "console"
        assert [k.is_active for k in user.access_keys] == [True]
        assert user.access_keys[0].masked == "AKIA****6789"

    def test_failed_access_key_listing_means_unknown_not_empty(self):
        client = _build_client(users=[SimpleNamespace(id="u1", name="alice", enabled=True, password_expires_at=None, access_mode="default")])
        client.list_permanent_access_keys.side_effect = Exception("denied")

        iam = IAM(_provider_with_client(client))

        assert iam.users[0].access_keys is None

    def test_root_user_is_the_caller_when_the_caller_is_the_domain_owner(self):
        client = _build_client()
        client.show_user.return_value = SimpleNamespace(user=SimpleNamespace(is_domain_owner=True))
        client.list_permanent_access_keys.return_value = SimpleNamespace(credentials=[])
        provider = _provider_with_client(client)

        iam = IAM(provider)

        assert iam.root_user_id == provider.identity.user_id
        assert iam.root_user_source == "caller"
        assert iam.root_access_keys == []

    def test_agencies_are_read_until_a_page_adds_nothing_new(self):
        client = _build_client()
        pages = [
            SimpleNamespace(agencies=[SimpleNamespace(id="a1", name="one"), SimpleNamespace(id="a2", name="two")]),
            SimpleNamespace(agencies=[SimpleNamespace(id="a3", name="three")]),
            SimpleNamespace(agencies=[]),
        ]
        client.list_agencies.side_effect = pages

        iam = IAM(_provider_with_client(client))

        assert [a.id for a in iam.agencies] == ["a1", "a2", "a3"]  # short pages do not end the listing

    def test_an_api_that_ignores_the_page_number_cannot_loop_forever(self):
        client = _build_client()
        client.list_agencies.return_value = SimpleNamespace(agencies=[SimpleNamespace(id="a1", name="one")])

        iam = IAM(_provider_with_client(client))

        assert [a.id for a in iam.agencies] == ["a1"]
        assert client.list_agencies.call_count == 2
