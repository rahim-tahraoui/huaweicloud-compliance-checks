from unittest import mock

from huaweicloud_compliance.providers.huaweicloud.services.obs.obs_service import (
    Bucket,
    BucketPolicy,
)
from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

GET_PROVIDER = "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider"
MODULE = "huaweicloud_compliance.providers.huaweicloud.services.obs.obs_bucket_public_objects_blocked.obs_bucket_public_objects_blocked"


def _client(buckets=(), listed=True):
    client = mock.MagicMock()
    client.audited_account = "123456789012"
    client.region = "la-south-2"
    client.buckets = list(buckets)
    client.buckets_listed = listed
    return client


def _bucket(**fields):
    return Bucket(name=fields.pop("name", "logs"), region="la-south-2", **fields)


def _run(client):
    with (
        mock.patch(GET_PROVIDER, return_value=set_mocked_huaweicloud_provider()),
        mock.patch(f"{MODULE}.obs_client", new=client),
    ):
        from huaweicloud_compliance.providers.huaweicloud.services.obs.obs_bucket_public_objects_blocked.obs_bucket_public_objects_blocked import (
            obs_bucket_public_objects_blocked,
        )

        return obs_bucket_public_objects_blocked().execute()


def _statuses(*buckets, listed=True):
    return [r.status for r in _run(_client(buckets, listed))]


def test_the_bucket_list_not_read_gives_one_manual():
    result = _run(_client([], listed=False))
    assert [r.status for r in result] == ["MANUAL"]
    assert result[0].resource_id == "123456789012-obs-buckets"


def test_no_bucket_gives_no_finding():
    assert _statuses() == []



def test_acl_settings_on_pass_even_if_the_policy_ones_are_off():
    flags = {"block_public_acls": True, "ignore_public_acls": True, "block_public_policy": False, "restrict_public_buckets": False}
    assert _statuses(_bucket(public_access_block=flags)) == ["PASS"]


def test_ignore_public_acls_off_fails():
    flags = {"block_public_acls": True, "ignore_public_acls": False}
    assert _statuses(_bucket(public_access_block=flags)) == ["FAIL"]


def test_unread_configuration_is_manual():
    assert _statuses(_bucket()) == ["MANUAL"]
