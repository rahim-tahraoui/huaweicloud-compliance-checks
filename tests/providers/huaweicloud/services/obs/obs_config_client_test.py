"""ObsConfigClient: the adapter between the official OBS SDK (esdk-obs-python) and the OBS service."""
from unittest import mock

import obs.model as sdk
import pytest

from huaweicloud_compliance.providers.huaweicloud.models import (
    HuaweiCloudCredentials,
    HuaweiCloudSession,
)
from huaweicloud_compliance.providers.huaweicloud.services.obs.obs_config_client import (
    ObsApiError,
    ObsConfigClient,
)
from huaweicloud_compliance.providers.huaweicloud.services.obs.obs_service import (
    ACL_GRANT_PATHS,
    ACL_OWNER_PATHS,
    BLOCK_PUBLIC_ACCESS_FLAGS,
    ENCRYPTION_PATHS,
    LOGGING_PATHS,
    POLICY_PATHS,
    block_public_access_paths,
)
from huaweicloud_compliance.providers.huaweicloud.services.obs.lib.obs_paths import first_valid, texts


def _client(**answers):
    """An ObsConfigClient over a fake obs.ObsClient answering `method=GetResult`."""
    sdk_client = mock.MagicMock()
    for method, result in answers.items():
        getattr(sdk_client, method).return_value = result
    return ObsConfigClient(sdk_client), sdk_client


def _ok(body):
    return sdk.GetResult(status=200, reason="OK", body=body)


def _error(status, code, message="failed"):
    return sdk.GetResult(status=status, reason=message, code=code, message=message)


class TestErrors:
    @pytest.mark.parametrize(
        "method, call",
        [
            ("getBucketLogging", "get_bucket_logging"),
            ("getBucketEncryption", "get_bucket_encryption"),
            ("getBucketPublicAccessBlock", "get_bucket_public_access_block"),
            ("getBucketAcl", "get_bucket_acl"),
            ("getBucketPolicy", "get_bucket_policy"),
        ],
    )
    def test_an_error_status_becomes_an_exception_with_status_and_code(self, method, call):
        client, sdk_client = _client(**{method: _error(404, "NoSuchBucketPolicy", "no policy")})
        with pytest.raises(ObsApiError) as error:
            getattr(client, call)("b")
        assert (error.value.status_code, error.value.error_code) == (404, "NoSuchBucketPolicy")
        getattr(sdk_client, method).assert_called_once_with("b")

    def test_an_answer_without_a_status_is_an_error_not_an_empty_answer(self):
        client, _ = _client(getBucketLogging=sdk.GetResult(body=sdk.Logging()))
        with pytest.raises(ObsApiError):
            client.get_bucket_logging("b")

    def test_connection_errors_of_the_sdk_are_not_swallowed(self):
        client, sdk_client = _client()
        sdk_client.getBucketLogging.side_effect = ConnectionError("reset")
        with pytest.raises(ConnectionError):
            client.get_bucket_logging("b")


class TestShapesReadByTheService:
    """Every answer must be readable through the field paths of obs_service.py."""

    def test_logging(self):
        client, _ = _client(getBucketLogging=_ok(sdk.Logging(targetBucket="logs", targetPrefix="p/")))
        exists, values = first_valid(client.get_bucket_logging("b"), LOGGING_PATHS)
        assert exists and texts(values) == ["logs"]

    def test_logging_off_is_configured_as_off_not_unknown(self):
        client, _ = _client(getBucketLogging=_ok(sdk.Logging()))
        exists, values = first_valid(client.get_bucket_logging("b"), LOGGING_PATHS)
        assert exists and texts(values) == []

    @pytest.mark.parametrize("algorithm", ["kms", "AES256"])
    def test_encryption(self, algorithm):
        client, _ = _client(getBucketEncryption=_ok(sdk.GetBucketEncryptionResponse(encryption=algorithm)))
        exists, values = first_valid(client.get_bucket_encryption("b"), ENCRYPTION_PATHS)
        assert exists and texts(values) == [algorithm]

    def test_an_encryption_answer_without_algorithm_is_unknown(self):
        client, _ = _client(getBucketEncryption=_ok(sdk.GetBucketEncryptionResponse()))
        exists, _ = first_valid(client.get_bucket_encryption("b"), ENCRYPTION_PATHS)
        assert exists is False

    def test_public_access_block(self):
        body = sdk.GetBPAModel(blockPublicAcls=True, ignorePublicAcls=False, blockPublicPolicy=True, restrictPublicBuckets=False)
        answer = _client(getBucketPublicAccessBlock=_ok(body))[0].get_bucket_public_access_block("b")
        got = {f: first_valid(answer, block_public_access_paths(f)) for f in BLOCK_PUBLIC_ACCESS_FLAGS}
        assert {f: v for f, (_, v) in got.items()} == {
            "block_public_acls": [True],
            "ignore_public_acls": [False],
            "block_public_policy": [True],
            "restrict_public_buckets": [False],
        }

    def test_a_public_access_block_setting_the_sdk_did_not_fill_is_unknown(self):
        body = sdk.GetBPAModel(blockPublicAcls=True)
        answer = _client(getBucketPublicAccessBlock=_ok(body))[0].get_bucket_public_access_block("b")
        assert first_valid(answer, block_public_access_paths("block_public_acls"))[0] is True
        assert first_valid(answer, block_public_access_paths("ignore_public_acls"))[0] is False

    def test_acl_owner_everyone_and_other_grantee(self):
        acl = sdk.ACL(
            owner=sdk.Owner(owner_id="owner-1"),
            grants=[
                sdk.Grant(grantee=sdk.Grantee(grantee_id="owner-1"), permission="FULL_CONTROL"),
                sdk.Grant(grantee=sdk.Grantee(group="Everyone"), permission="READ"),
                sdk.Grant(grantee=sdk.Grantee(grantee_id="other"), permission="WRITE"),
            ],
        )
        answer = _client(getBucketAcl=_ok(acl))[0].get_bucket_acl("b")
        assert texts(first_valid(answer, ACL_OWNER_PATHS)[1]) == ["owner-1"]
        _, grants = first_valid(answer, ACL_GRANT_PATHS)
        assert [(g.grantee.id, g.grantee.canned, g.permission) for g in grants] == [
            ("owner-1", None, "FULL_CONTROL"),
            (None, "Everyone", "READ"),
            ("other", None, "WRITE"),
        ]

    def test_acl_group_uri_of_s3_style_answers_is_reduced_to_the_group_name(self):
        acl = sdk.ACL(
            owner=sdk.Owner(owner_id="o"),
            grants=[sdk.Grant(grantee=sdk.Grantee(group="http://acs.amazonaws.com/groups/global/AllUsers"), permission="READ")],
        )
        _, grants = first_valid(_client(getBucketAcl=_ok(acl))[0].get_bucket_acl("b"), ACL_GRANT_PATHS)
        assert grants[0].grantee.canned == "AllUsers"

    def test_acl_without_grants_has_an_empty_grant_list(self):
        answer = _client(getBucketAcl=_ok(sdk.ACL(owner=sdk.Owner(owner_id="o"), grants=[])))[0].get_bucket_acl("b")
        assert first_valid(answer, ACL_GRANT_PATHS) == (True, [])

    def test_policy_text(self):
        client, _ = _client(getBucketPolicy=_ok(sdk.Policy(policyJSON='{"Statement": []}')))
        exists, values = first_valid(client.get_bucket_policy("b"), POLICY_PATHS)
        assert exists and values == ['{"Statement": []}']

    def test_a_policy_answer_without_text_is_unknown(self):
        client, _ = _client(getBucketPolicy=_ok(sdk.Policy()))
        assert first_valid(client.get_bucket_policy("b"), POLICY_PATHS)[0] is False


class TestSessionFactory:
    @staticmethod
    def _session(token=None):
        return HuaweiCloudSession(HuaweiCloudCredentials(ak="AK", sk="SK", security_token=token), region="ap-southeast-1")

    def test_the_client_targets_the_region_endpoint_with_the_session_credentials(self):
        with mock.patch("obs.ObsClient") as obs_client:
            result = self._session("TOKEN").obs_config_client("eu-west-101")
        kwargs = obs_client.call_args.kwargs
        assert isinstance(result, ObsConfigClient)
        assert kwargs["server"] == "https://obs.eu-west-101.myhuaweicloud.com"
        assert (kwargs["access_key_id"], kwargs["secret_access_key"], kwargs["security_token"]) == ("AK", "SK", "TOKEN")

    def test_tls_certificates_are_verified(self):
        with mock.patch("obs.ObsClient") as obs_client:
            self._session().obs_config_client()
        assert obs_client.call_args.kwargs["ssl_verify"] is True  # the SDK default is False
        assert obs_client.call_args.kwargs["server"] == "https://obs.ap-southeast-1.myhuaweicloud.com"


class TestWithTheRealSdkParser:
    """OBS XML answers parsed by the official SDK itself (no network), then read through the adapter."""

    @staticmethod
    def _parser():
        import warnings

        from obs import ObsClient

        warnings.simplefilter("ignore")
        return ObsClient(access_key_id="a", secret_access_key="b", server="https://obs.ap-southeast-1.myhuaweicloud.com").convertor

    def test_xml_answers_are_read_correctly(self):
        parse = self._parser()
        logging_on = parse.parseGetBucketLogging(
            "<BucketLoggingStatus><LoggingEnabled><TargetBucket>logs</TargetBucket><TargetPrefix>p/</TargetPrefix></LoggingEnabled></BucketLoggingStatus>"
        )
        logging_off = parse.parseGetBucketLogging("<BucketLoggingStatus/>")
        encryption = parse.parseGetBucketEncryption(
            "<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>kms</SSEAlgorithm>"
            "<KMSMasterKeyID>k</KMSMasterKeyID></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>"
        )
        block = parse.parseGetBucketPublicAccessBlock(
            "<PublicAccessBlockConfiguration><BlockPublicAcls>true</BlockPublicAcls><IgnorePublicAcls>false</IgnorePublicAcls>"
            "<BlockPublicPolicy>true</BlockPublicPolicy><RestrictPublicBuckets>false</RestrictPublicBuckets></PublicAccessBlockConfiguration>"
        )
        acl = parse.parseGetBucketAcl(
            "<AccessControlPolicy><Owner><ID>own</ID></Owner><AccessControlList>"
            "<Grant><Grantee><ID>own</ID></Grantee><Permission>FULL_CONTROL</Permission></Grant>"
            "<Grant><Grantee><Canned>Everyone</Canned></Grantee><Permission>READ</Permission></Grant>"
            "</AccessControlList></AccessControlPolicy>"
        )
        policy = parse.parseGetBucketPolicy('{"Statement": []}')
        client, _ = _client(
            getBucketLogging=_ok(logging_on),
            getBucketEncryption=_ok(encryption),
            getBucketPublicAccessBlock=_ok(block),
            getBucketAcl=_ok(acl),
            getBucketPolicy=_ok(policy),
        )
        assert texts(first_valid(client.get_bucket_logging("b"), LOGGING_PATHS)[1]) == ["logs"]
        assert texts(first_valid(client.get_bucket_encryption("b"), ENCRYPTION_PATHS)[1]) == ["kms"]
        flags = client.get_bucket_public_access_block("b")
        assert (flags.block_public_acls, flags.ignore_public_acls, flags.block_public_policy, flags.restrict_public_buckets) == (True, False, True, False)
        _, grants = first_valid(client.get_bucket_acl("b"), ACL_GRANT_PATHS)
        assert [(g.grantee.id, g.grantee.canned) for g in grants] == [("own", None), (None, "Everyone")]
        assert first_valid(client.get_bucket_policy("b"), POLICY_PATHS)[1] == ['{"Statement": []}']
        off = _client(getBucketLogging=_ok(logging_off))[0].get_bucket_logging("b")
        assert first_valid(off, LOGGING_PATHS) == (True, [])
