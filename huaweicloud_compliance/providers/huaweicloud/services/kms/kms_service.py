from typing import Any, Dict, List, Optional, Set

from huaweicloud_compliance.config.config import load_service_audit_config
from huaweicloud_compliance.lib.logger import logger
from huaweicloud_compliance.providers.huaweicloud.lib.service.service import HuaweiCloudService
from huaweicloud_compliance.providers.huaweicloud.models import HuaweiCloudBaseModel

KEY_PAGE_SIZE = "200"  # list_keys limit (a string in the SDK)
GRANT_PAGE_SIZE = "100"  # list_grants limit (a string in the SDK)
MAX_PAGES = 1000  # safety stop for a misbehaving paginated API

# Key specs that are symmetric (the only ones whose keys can be rotated).
SYMMETRIC_KEY_SPECS = ("AES_256", "SM4")
# Key states in which rotation cannot be read: 1 pending activation, 4 pending deletion,
# 5 pending import.
NO_ROTATION_STATES = ("1", "4", "5")

# Built-in defaults of the check inputs. They mirror config/audit_config/kms.yaml, so
# deleting a value (or the whole file) does not change how the checks behave.
KMS_CONFIG_DEFAULTS: Dict[str, Any] = {
    "kms_allowed_key_specs": ["AES_256", "RSA_3072", "RSA_4096", "EC_P384"],
    "kms_trusted_account_ids": [],
}


def _text(value) -> str:
    """Return value only if it is a string (SDK fields can be None or absent)."""
    return value if isinstance(value, str) else ""


def rotation_applicable(key_spec: str, key_usage: str, origin: str, default_key: bool, state: str) -> bool:
    """Whether a key can have automatic rotation.

    Only symmetric keys whose key material was created by KMS can be rotated. Imported
    keys, asymmetric keys, signing keys and default master keys cannot. A value that is
    not known (an empty string) does not rule rotation out.
    """
    if key_spec and key_spec.upper() not in SYMMETRIC_KEY_SPECS:
        return False
    if key_usage and key_usage.upper() != "ENCRYPT_DECRYPT":
        return False
    if origin and origin.lower() != "kms":
        return False
    if default_key or state in NO_ROTATION_STATES:
        return False
    return True


class KMS(HuaweiCloudService):
    """
    KMS (Key Management Service) service class for Huawei Cloud.

    This class provides methods to interact with Huawei Cloud KMS service
    to retrieve KMS keys, their algorithm, rotation status and grants.

    A dataset that cannot be read in a region is listed in ``self.unavailable``
    (as ``"<region>:<dataset>"``) so checks report MANUAL for it instead of a
    misleading PASS or FAIL.
    """

    def __init__(self, provider):
        super().__init__(__class__.__name__, provider)

        # KMS parameters live in config/audit_config/kms.yaml. Values the user passed
        # through the normal config file (--config-file) take precedence over that file.
        user_config = self.audit_config if isinstance(self.audit_config, dict) else {}
        self.audit_config = {**load_service_audit_config("huaweicloud", "kms"), **user_config}

        self.keys: List[KMSKey] = []
        self.unavailable: Set[str] = set()

        self.__threading_call__(self._list_keys)

    # ------------------------------------------------------------------ #
    # Check inputs (config/audit_config/kms.yaml)
    # ------------------------------------------------------------------ #
    def config_list(self, name: str) -> List[str]:
        config = self.audit_config if isinstance(self.audit_config, dict) else {}
        value = config.get(name, KMS_CONFIG_DEFAULTS.get(name))
        if isinstance(value, str):
            value = [value]
        if not isinstance(value, (list, tuple)):
            value = KMS_CONFIG_DEFAULTS[name]
        items = [str(item).strip() for item in value if str(item).strip()]
        # An empty list would accept nothing at all, which cannot be what was meant.
        return items or list(KMS_CONFIG_DEFAULTS[name])

    def is_unavailable(self, region: str, dataset: str) -> bool:
        return f"{region}:{dataset}" in self.unavailable

    def _fail(self, region: str, dataset: str, error: Exception) -> None:
        self.unavailable.add(f"{region}:{dataset}")
        logger.error(
            f"KMS - {region} {dataset} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
        )

    # ------------------------------------------------------------------ #
    # Keys, rotation, grants
    # ------------------------------------------------------------------ #
    def _list_keys(self, regional_client):
        """List all KMS keys across regions."""
        region = getattr(regional_client, "region", "unknown")
        logger.info(f"KMS - Listing Keys in {region}...")

        try:
            from huaweicloudsdkkms.v2 import ListKeysRequest, ListKeysRequestBody

            marker = None
            for _ in range(MAX_PAGES):
                # key_spec defaults to AES_256 in this API: without "ALL" the asymmetric
                # (RSA, EC, SM2) and SM4 keys are not returned at all.
                request = ListKeysRequest(
                    body=ListKeysRequestBody(limit=KEY_PAGE_SIZE, marker=marker, key_spec="ALL")
                )
                response = self._call_with_retries(regional_client.list_keys, request)
                if not response or not response.key_details:
                    break

                for key_data in response.key_details:
                    key_id = getattr(key_data, "key_id", None) or ""
                    key_spec = _text(getattr(key_data, "key_spec", None))
                    key_usage = _text(getattr(key_data, "key_usage", None))
                    origin = _text(getattr(key_data, "origin", None))
                    state = _text(getattr(key_data, "key_state", ""))
                    default_key = _text(getattr(key_data, "default_key_flag", None)) == "1"
                    applicable = rotation_applicable(key_spec, key_usage, origin, default_key, state)
                    is_rotation_enabled = False
                    rotation_period = ""
                    rotation_known = True

                    if applicable:
                        try:
                            from huaweicloudsdkkms.v2 import (
                                OperateKeyRequestBody,
                                ShowKeyRotationStatusRequest,
                            )

                            rotation_request = ShowKeyRotationStatusRequest(
                                body=OperateKeyRequestBody(key_id=key_id)
                            )
                            rotation_response = self._call_with_retries(
                                regional_client.show_key_rotation_status, rotation_request
                            )
                            if rotation_response:
                                is_rotation_enabled = getattr(
                                    rotation_response, "key_rotation_enabled", False
                                )
                                rotation_period = getattr(
                                    rotation_response, "rotation_interval", ""
                                )
                        except Exception as rotation_error:
                            rotation_known = False
                            logger.error(
                                f"{region} -- KMS rotation check failed for key {key_id}: {rotation_error}"
                            )

                    self.keys.append(
                        KMSKey(
                            id=key_id,
                            domain_id=getattr(key_data, "domain_id", ""),
                            alias=getattr(key_data, "key_alias", ""),
                            state=state,
                            is_rotation_enabled=is_rotation_enabled,
                            rotation_period=rotation_period,
                            region=region,
                            key_spec=key_spec,
                            key_usage=key_usage,
                            origin=origin,
                            default_key=default_key,
                            scheduled_deletion_date=_text(getattr(key_data, "scheduled_deletion_date", None)),
                            rotation_applicable=applicable,
                            rotation_status_known=rotation_known,
                        )
                    )

                if getattr(response, "truncated", "false") != "true":
                    break
                marker = getattr(response, "next_marker", None)
                if not marker:
                    break

        except Exception as error:
            self._fail(region, "keys", error)
            return

        keys = [k for k in self.keys if k.region == region and k.grants_applicable]
        self.__threading_call__(lambda key, rc=regional_client: self._load_grants(rc, key), keys)

    def _load_grants(self, regional_client, key: "KMSKey"):
        """The grants of one key (who else may use it)."""
        try:
            from huaweicloudsdkkms.v2 import ListGrantsRequest, ListGrantsRequestBody

            grants: List[KmsGrant] = []
            seen: Set[str] = set()
            marker = None
            for _ in range(MAX_PAGES):
                response = self._call_with_retries(
                    regional_client.list_grants,
                    ListGrantsRequest(
                        body=ListGrantsRequestBody(key_id=key.id, limit=GRANT_PAGE_SIZE, marker=marker)
                    ),
                )
                items = getattr(response, "grants", None) if response else None
                items = list(items) if isinstance(items, (list, tuple)) else []
                new = [g for g in items if _text(getattr(g, "grant_id", None)) not in seen]
                for item in new:
                    seen.add(_text(getattr(item, "grant_id", None)))
                    grants.append(
                        KmsGrant(
                            grant_id=_text(getattr(item, "grant_id", None)),
                            grantee_principal=_text(getattr(item, "grantee_principal", None)),
                            grantee_principal_type=_text(getattr(item, "grantee_principal_type", None)).lower(),
                            operations=[o for o in (getattr(item, "operations", None) or []) if isinstance(o, str)],
                            issuing_principal=_text(getattr(item, "issuing_principal", None)),
                            name=_text(getattr(item, "name", None)),
                        )
                    )
                if not new or getattr(response, "truncated", "false") != "true":
                    break
                marker = getattr(response, "next_marker", None)
                if not marker:
                    break
            key.grants = grants
        except Exception as error:
            logger.error(f"KMS - {key.region} grants of key {key.id} -- {error.__class__.__name__}: {error}")


class KmsGrant(HuaweiCloudBaseModel):
    """A grant: another user or account that may use a key."""

    grant_id: str = ""
    grantee_principal: str = ""
    grantee_principal_type: str = ""  # user or domain (an account)
    operations: List[str] = []
    issuing_principal: str = ""
    name: str = ""


class KMSKey(HuaweiCloudBaseModel):
    """KMS Key model."""

    id: str
    domain_id: str = ""
    alias: str = ""
    state: str = ""
    is_rotation_enabled: bool = False
    rotation_period: str = ""
    region: str = ""
    # The algorithm of the key: AES_256, SM4, RSA_2048, RSA_3072, RSA_4096, EC_P256, EC_P384, SM2.
    key_spec: str = ""
    key_usage: str = ""
    origin: str = ""  # kms (created by KMS) or external (imported)
    default_key: bool = False
    scheduled_deletion_date: str = ""
    # False for keys that cannot be rotated (asymmetric, imported, default master keys...).
    rotation_applicable: bool = True
    # False when the rotation status could not be read.
    rotation_status_known: bool = True
    # None means the grants could not be read (or were not requested).
    grants: Optional[List[KmsGrant]] = None

    @property
    def grants_applicable(self) -> bool:
        """Grants are read for custom keys that are not waiting for deletion."""
        return not self.default_key and self.state != "4"
