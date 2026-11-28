from unittest import mock

from huaweicloud_compliance.providers.huaweicloud.services.obs.obs_service import (
    Bucket,
    BucketPolicy,
)
from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

GET_PROVIDER = "huaweicloud_compliance.providers.common.provider.Provider.get_global_provider"
MODULE = "huaweicloud_compliance.providers.huaweicloud.services.obs.obs_bucket_public_read_blocked.obs_bucket_public_read_blocked"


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
        from huaweicloud_compliance.providers.huaweicloud.services.obs.obs_bucket_public_read_blocked.obs_bucket_public_read_blocked import (
            obs_bucket_public_read_blocked,
        )

        return obs_bucket_public_read_blocked().execute()


def _statuses(*buckets, listed=True):
    return [r.status for r in _run(_client(buckets, listed))]


def test_the_bucket_list_not_read_gives_one_manual():
    result = _run(_client([], listed=False))
    assert [r.status for r in result] == ["MANUAL"]
    assert result[0].resource_id == "123456789012-obs-buckets"


def test_no_bucket_gives_no_finding():
    assert _statuses() == []



NO_POLICY = BucketPolicy(exists=False)


def test_nothing_public_passes():
    assert _statuses(_bucket(acl_public_permissions=[], policy=NO_POLICY)) == ["PASS"]


def test_acl_read_fails():
    assert _statuses(_bucket(acl_public_permissions=["READ"], policy=NO_POLICY)) == ["FAIL"]


def test_acl_write_only_is_not_public_read():
    assert _statuses(_bucket(acl_public_permissions=["WRITE"], policy=NO_POLICY)) == ["PASS"]


def test_policy_read_fails_even_when_the_acl_is_unknown():
    assert _statuses(_bucket(policy=BucketPolicy(exists=True, public_read=True))) == ["FAIL"]


def test_unknown_acl_or_policy_without_evidence_is_manual():
    assert _statuses(_bucket(policy=NO_POLICY)) == ["MANUAL"]
    assert _statuses(_bucket(acl_public_permissions=[])) == ["MANUAL"]
