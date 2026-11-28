from types import SimpleNamespace
from unittest import mock

from huaweicloud_compliance.providers.huaweicloud.services.obs.obs_service import OBS, Bucket
from tests.providers.huaweicloud.huaweicloud_fixtures import (
    set_mocked_huaweicloud_provider,
)

REGION = "la-south-2"


def _provider_with_client(service_client):
    """Return a mocked provider whose single (global) client is the given mock."""
    provider = set_mocked_huaweicloud_provider(region=REGION)
    provider.session.client = mock.MagicMock(return_value=service_client)
    return provider


def _buckets_response(*bucket_items):
    """Wrap bucket items in the nested OBS SDK response shape (.buckets.bucket)."""
    return SimpleNamespace(buckets=SimpleNamespace(bucket=list(bucket_items)))


class TestOBSService:
    def test_list_buckets_parses_buckets(self):
        bucket_items = [
            SimpleNamespace(name="public-acl", location="ap-southeast-1"),
            SimpleNamespace(name="public-policy", location="ap-southeast-2"),
            SimpleNamespace(name="private-bucket", location=None),
        ]
        service_client = mock.MagicMock(region=REGION)
        service_client.list_buckets.return_value = _buckets_response(*bucket_items)

        def public_status(request):
            # public-acl is public via the bucket public status endpoint.
            return SimpleNamespace(is_public=request.bucket_name == "public-acl")

        def policy_public_status(request):
            # public-policy is public via the bucket policy public status endpoint.
            return SimpleNamespace(is_public=request.bucket_name == "public-policy")

        service_client.get_bucket_public_status.side_effect = public_status
        service_client.get_bucket_policy_public_status.side_effect = (
            policy_public_status
        )

        obs = OBS(_provider_with_client(service_client))

        assert len(obs.buckets) == 3
        by_name = {bucket.name: bucket for bucket in obs.buckets}

        acl_public = by_name["public-acl"]
        assert isinstance(acl_public, Bucket)
        assert acl_public.region == "ap-southeast-1"
        assert acl_public.is_public is True
        assert acl_public.acl == "public"

        # Public via the policy status endpoint (bucket public status is False).
        policy_public = by_name["public-policy"]
        assert policy_public.region == "ap-southeast-2"
        assert policy_public.is_public is True
        assert policy_public.acl == "public"

        # Neither endpoint reports public; location None falls back to the region.
        private = by_name["private-bucket"]
        assert private.region == REGION
        assert private.is_public is False
        assert private.acl == "private"

    def test_list_buckets_empty(self):
        service_client = mock.MagicMock(region=REGION)
        service_client.list_buckets.return_value = _buckets_response()

        obs = OBS(_provider_with_client(service_client))

        assert obs.buckets == []

    def test_list_buckets_handles_sdk_error(self):
        service_client = mock.MagicMock(region=REGION)
        service_client.list_buckets.side_effect = Exception("boom")

        obs = OBS(_provider_with_client(service_client))

        # Errors are logged and swallowed; no partial/garbage resources.
        assert obs.buckets == []


class TestOBSServicePublicStatusKnown:
    @staticmethod
    def _obs(public_status, policy_status):
        service_client = mock.MagicMock(region=REGION)
        service_client.list_buckets.return_value = _buckets_response(
            SimpleNamespace(name="logs", location=REGION)
        )
        service_client.get_bucket_public_status.side_effect = public_status
        service_client.get_bucket_policy_public_status.side_effect = policy_status
        return OBS(_provider_with_client(service_client))

    def test_both_status_calls_working_means_known(self):
        ok = lambda request: SimpleNamespace(is_public=False)  # noqa: E731
        obs = self._obs(ok, ok)

        assert obs.buckets_listed is True
        assert obs.buckets[0].public_status_known is True

    def test_a_bucket_without_policy_is_still_known(self):
        class NoPolicy(Exception):
            status_code = 404
            error_code = "NoSuchBucketPolicy"

        def no_policy(request):
            raise NoPolicy("no policy")

        obs = self._obs(lambda request: SimpleNamespace(is_public=False), no_policy)

        assert obs.buckets[0].public_status_known is True
        assert obs.buckets[0].is_public is False

    def test_a_failed_status_call_means_unknown(self):
        class Denied(Exception):
            status_code = 403

        def denied(request):
            raise Denied("access denied")

        ok = lambda request: SimpleNamespace(is_public=False)  # noqa: E731
        assert self._obs(denied, ok).buckets[0].public_status_known is False
        assert self._obs(ok, denied).buckets[0].public_status_known is False

    def test_a_failed_bucket_list_is_not_an_empty_account(self):
        service_client = mock.MagicMock(region=REGION)
        service_client.list_buckets.side_effect = Exception("boom")

        obs = OBS(_provider_with_client(service_client))

        assert obs.buckets == [] and obs.buckets_listed is False


class TestOBSServiceBucketConfiguration:
    @staticmethod
    def _service(**answers):
        """An OBS service whose single bucket answers the configuration calls with `answers`.

        The bucket list and public status come from the management client (session.client); the
        configuration datasets come from the OBS configuration client (session.obs_config_client).
        """
        service_client = mock.MagicMock(region=REGION)
        config_client = mock.MagicMock()
        service_client.list_buckets.return_value = _buckets_response(SimpleNamespace(name="logs", location=REGION))
        service_client.get_bucket_public_status.return_value = SimpleNamespace(is_public=False)
        service_client.get_bucket_policy_public_status.return_value = SimpleNamespace(is_public=False)
        defaults = {
            "get_bucket_logging": SimpleNamespace(logging_enabled=SimpleNamespace(target_bucket="t")),
            "get_bucket_encryption": SimpleNamespace(rule=[SimpleNamespace(apply_server_side_encryption_by_default=SimpleNamespace(sse_algorithm="kms"))]),
            "get_bucket_public_access_block": SimpleNamespace(block_public_acls=True, ignore_public_acls=True, block_public_policy=True, restrict_public_buckets=True),
            "get_bucket_acl": SimpleNamespace(owner=SimpleNamespace(id="o"), grants=[SimpleNamespace(grantee=SimpleNamespace(id="o", canned=None), permission="FULL_CONTROL")]),
            "get_bucket_policy": SimpleNamespace(policy='{"Statement": []}'),
        }
        for method, answer in {**defaults, **answers}.items():
            if isinstance(answer, Exception):
                getattr(config_client, method).side_effect = answer
            else:
                getattr(config_client, method).return_value = answer
        provider = _provider_with_client(service_client)
        provider.session.obs_config_client = mock.MagicMock(return_value=config_client)
        service = OBS(provider)
        service.config_client = config_client
        return service

    def test_every_dataset_is_read(self):
        bucket = self._service().buckets[0]
        assert (bucket.logging_enabled, bucket.logging_target_bucket, bucket.encryption_algorithm) == (True, "t", "kms")
        assert all(bucket.public_access_block.values())
        assert bucket.acl_public_permissions == [] and bucket.acl_other_grants == 0
        assert bucket.policy.exists is True and bucket.policy.public_read is False

    def test_a_field_that_does_not_exist_is_unknown_not_off(self):
        service = self._service(get_bucket_logging=SimpleNamespace())
        assert service.buckets[0].logging_enabled is None and "logging:logs" in service.unavailable

    def test_a_field_that_is_none_means_not_configured(self):
        assert self._service(get_bucket_logging=SimpleNamespace(logging_enabled=None)).buckets[0].logging_enabled is False

    def test_a_404_means_not_configured(self):
        class Absent(Exception):
            status_code = 404
            error_code = "NoSuchEncryptionConfiguration"

        service = self._service(get_bucket_encryption=Absent("none"), get_bucket_policy=Absent("none"))
        assert service.buckets[0].encryption_algorithm == "" and service.buckets[0].policy.exists is False
        assert service.unavailable == set()

    def test_a_missing_bucket_404_and_other_errors_are_unknown(self):
        class NoBucket(Exception):
            status_code = 404
            error_code = "NoSuchBucket"

        class Denied(Exception):
            status_code = 403

        service = self._service(get_bucket_acl=NoBucket("gone"), get_bucket_policy=Denied("no"))
        assert {"acl:logs", "policy:logs"} <= service.unavailable
        assert service.buckets[0].acl_other_grants is None and service.buckets[0].policy is None

    def test_acl_public_grants_and_other_grants_are_told_apart(self):
        grants = [
            SimpleNamespace(grantee=SimpleNamespace(id="o", canned=None), permission="FULL_CONTROL"),
            SimpleNamespace(grantee=SimpleNamespace(id=None, canned="Everyone"), permission="read"),
            SimpleNamespace(grantee=SimpleNamespace(id="u2", canned=None), permission="WRITE"),
        ]
        bucket = self._service(get_bucket_acl=SimpleNamespace(owner=SimpleNamespace(id="o"), grants=grants)).buckets[0]
        assert bucket.acl_public_permissions == ["READ"] and bucket.acl_other_grants == 2

    def test_an_invalid_policy_text_is_unknown(self):
        service = self._service(get_bucket_policy=SimpleNamespace(policy="not json"))
        assert service.buckets[0].policy is None and "policy:logs" in service.unavailable

    def test_every_call_goes_to_the_config_client_of_the_bucket_region_with_the_bucket_name(self):
        service = self._service()
        service.provider.session.obs_config_client.assert_called_once_with(REGION)
        for method in ("get_bucket_logging", "get_bucket_encryption", "get_bucket_public_access_block", "get_bucket_acl", "get_bucket_policy"):
            getattr(service.config_client, method).assert_called_once_with("logs")

    def test_a_config_client_that_cannot_be_created_makes_every_dataset_unknown(self):
        service_client = mock.MagicMock(region=REGION)
        service_client.list_buckets.return_value = _buckets_response(SimpleNamespace(name="logs", location=REGION))
        service_client.get_bucket_public_status.return_value = SimpleNamespace(is_public=False)
        service_client.get_bucket_policy_public_status.return_value = SimpleNamespace(is_public=False)
        provider = _provider_with_client(service_client)
        provider.session.obs_config_client = mock.MagicMock(side_effect=ImportError("no obs sdk"))

        service = OBS(provider)

        assert service.unavailable == {f"{d}:logs" for d in ("logging", "encryption", "public_access_block", "acl", "policy")}
        assert service.buckets[0].logging_enabled is None and service.buckets[0].policy is None

    def test_a_throttled_call_is_retried(self, monkeypatch):
        from huaweicloud_compliance.providers.huaweicloud.services.obs import obs_service

        monkeypatch.setattr(obs_service, "THROTTLE_BACKOFF_SECONDS", 0)

        class Throttled(Exception):
            status_code = 429
            error_code = "Throttling"

        answers = iter([Throttled("slow down"), SimpleNamespace(logging_enabled=SimpleNamespace(target_bucket="t"))])

        def logging(bucket_name):
            answer = next(answers)
            if isinstance(answer, Exception):
                raise answer
            return answer

        service = self._service(get_bucket_logging=SimpleNamespace())
        service.config_client.get_bucket_logging.side_effect = logging
        bucket = service.buckets[0]
        service._read_logging(service.config_client, bucket)
        assert bucket.logging_enabled is True
