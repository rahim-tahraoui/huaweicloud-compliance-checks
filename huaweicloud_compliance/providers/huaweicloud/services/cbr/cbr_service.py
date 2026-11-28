import threading
import time
from typing import Any, Dict, List, Optional, Set

from huaweicloud_compliance.config.config import load_service_audit_config
from huaweicloud_compliance.lib.logger import logger
from huaweicloud_compliance.providers.huaweicloud.lib.service.service import HuaweiCloudService
from huaweicloud_compliance.providers.huaweicloud.models import HuaweiCloudBaseModel

PAGE_SIZE = 100  # ListVault: limit 1-1000
MAX_PAGES = 1000  # safety stop for a misbehaving paginated API
CONCURRENT_API_CALLS = 5
THROTTLE_RETRIES = 3
THROTTLE_BACKOFF_SECONDS = 1.0
DISK_RESOURCE_TYPE = "OS::Cinder::Volume"  # type of an EVS disk protected by a vault

# Built-in defaults of the check inputs. They mirror config/audit_config/cbr.yaml, so
# deleting a value (or the whole file) does not change how the checks behave.
CBR_CONFIG_DEFAULTS: Dict[str, Any] = {
    "cbr_backup_max_interval_hours": 24,
    "cbr_min_retention_days": 35,
}


def _optional_bool(value) -> Optional[bool]:
    return value if isinstance(value, bool) else None


def _optional_int(value) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value.strip())
    return None


class CBR(HuaweiCloudService):
    """
    CBR (Cloud Backup and Recovery) service class for Huawei Cloud.

    CBR is regional, so every region is read with its own client: all pages of the vault list
    and the backup / replication policies. For the EVS disks that a vault protects the service
    also reads whether the disk is encrypted (EVS), and for the account it reads whether
    critical operation protection (the double confirmation for deleting backups) is enabled
    (IAM).

    A dataset that could not be read is listed in ``self.unavailable`` as ``vaults:<region>``,
    ``policies:<region>``, ``disk:<disk id>`` or ``operation_protection``. Checks report MANUAL
    for it instead of a misleading PASS or FAIL.
    """

    def __init__(self, provider):
        super().__init__(__class__.__name__, provider)

        # Check inputs live in config/audit_config/cbr.yaml. Values the user passed
        # through the normal config file (--config-file) take precedence over that file.
        user_config = self.audit_config if isinstance(self.audit_config, dict) else {}
        self.audit_config = {**load_service_audit_config("huaweicloud", "cbr"), **user_config}

        self.domain_id = provider.identity.domain_id if getattr(provider, "identity", None) else ""
        self._api_slots = threading.BoundedSemaphore(CONCURRENT_API_CALLS)
        self._clients: Dict[str, Any] = {}
        self._clients_lock = threading.Lock()
        self.vaults: List[Vault] = []
        self.policies: List[BackupPolicy] = []
        self.unavailable: Set[str] = set()
        # True / False: critical operation protection of the account. None: not read.
        self.operation_protection: Optional[bool] = None

        self.__threading_call__(self._list_vaults)
        self.__threading_call__(self._list_policies)
        self._link_policies()
        self.__threading_call__(self._load_disks, [v for v in self.vaults if v.disks])
        self._load_operation_protection()

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #
    def _api(self, func, request):
        """Call the API, retrying throttled or transient failures with a short pause."""
        with self._api_slots:
            for attempt in range(THROTTLE_RETRIES + 1):
                try:
                    return func(request)
                except Exception as error:
                    if attempt >= THROTTLE_RETRIES or not self._is_retriable_error(error):
                        raise
                    time.sleep(THROTTLE_BACKOFF_SECONDS * (attempt + 1))

    def _client_of(self, service: str, region: str):
        with self._clients_lock:
            if (service, region) not in self._clients:
                self._clients[(service, region)] = self.session.client(service, region)
            return self._clients[(service, region)]

    def unreadable_regions(self) -> List[str]:
        """Regions whose vaults could not be listed."""
        return sorted(k.split(":", 1)[1] for k in self.unavailable if k.startswith("vaults:"))

    def policy_regions_unreadable(self) -> Set[str]:
        return {k.split(":", 1)[1] for k in self.unavailable if k.startswith("policies:")}

    def config_int(self, name: str, minimum: int = 1) -> int:
        """Integer input; anything that is not a number >= minimum falls back to the default."""
        config = self.audit_config if isinstance(self.audit_config, dict) else {}
        value = config.get(name, CBR_CONFIG_DEFAULTS.get(name))
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value < minimum:
            value = CBR_CONFIG_DEFAULTS[name]
        return int(value)

    def backup_policies_of(self, vault: "Vault") -> List["BackupPolicy"]:
        return [p for p in self.policies if p.region == vault.region and p.operation_type == "backup" and vault.id in p.vault_ids]

    def replication_policies_of(self, vault: "Vault") -> List["BackupPolicy"]:
        return [p for p in self.policies if p.region == vault.region and p.operation_type == "replication" and vault.id in p.vault_ids]

    # ------------------------------------------------------------------ #
    # Vaults
    # ------------------------------------------------------------------ #
    def _list_vaults(self, regional_client):
        """List all vaults in the region (every page)."""
        region = getattr(regional_client, "region", "unknown")
        logger.info(f"CBR - Listing Vaults in {region}...")

        try:
            from huaweicloudsdkcbr.v1 import ListVaultRequest

            offset, collected = 0, 0
            for _ in range(MAX_PAGES):
                request = ListVaultRequest(limit=PAGE_SIZE, offset=offset)
                response = self._api(regional_client.list_vault, request)
                page = (getattr(response, "vaults", None) or []) if response else []
                for vault_data in page:
                    self.vaults.append(self._parse_vault(vault_data, region))
                collected += len(page)
                offset += len(page)
                total = getattr(response, "count", None) if response else None
                if not page:
                    break
                if isinstance(total, int) and not isinstance(total, bool):
                    # Trust the count when the API gives it: a page can be shorter than the limit.
                    if collected >= total:
                        break
                elif len(page) < PAGE_SIZE:
                    break

        except Exception as error:
            self.unavailable.add(f"vaults:{region}")
            logger.error(f"{region} -- CBR vaults -- {error.__class__.__name__}: {error}")

    @staticmethod
    def _parse_vault(vault_data, region: str) -> "Vault":
        billing = getattr(vault_data, "billing", None)
        disks = [
            ProtectedDisk(id=getattr(r, "id", None) or "", name=getattr(r, "name", None) or "")
            for r in (getattr(vault_data, "resources", None) or [])
            if getattr(r, "type", None) == DISK_RESOURCE_TYPE and getattr(r, "id", None)
        ]
        return Vault(
            id=getattr(vault_data, "id", None) or "",
            name=getattr(vault_data, "name", None) or "",
            region=region,
            protect_type=(getattr(billing, "protect_type", None) or "") if billing else "",
            object_type=(getattr(billing, "object_type", None) or "") if billing else "",
            locked=_optional_bool(getattr(vault_data, "locked", None)),
            multi_az=_optional_bool(getattr(billing, "is_multi_az", None)) if billing else None,
            disks=disks,
        )

    # ------------------------------------------------------------------ #
    # Policies
    # ------------------------------------------------------------------ #
    def _list_policies(self, regional_client):
        """List the backup and replication policies of the region."""
        region = getattr(regional_client, "region", "unknown")
        logger.info(f"CBR - Listing Policies in {region}...")

        try:
            from huaweicloudsdkcbr.v1 import ListPoliciesRequest

            response = self._api(regional_client.list_policies, ListPoliciesRequest())
            for policy_data in (getattr(response, "policies", None) or []) if response else []:
                self.policies.append(self._parse_policy(policy_data, region))
        except Exception as error:
            self.unavailable.add(f"policies:{region}")
            logger.error(f"{region} -- CBR policies -- {error.__class__.__name__}: {error}")

    @staticmethod
    def _parse_policy(policy_data, region: str) -> "BackupPolicy":
        trigger = getattr(policy_data, "trigger", None)
        properties = getattr(trigger, "properties", None) if trigger else None
        pattern = getattr(properties, "pattern", None) if properties else None
        definition = getattr(policy_data, "operation_definition", None)
        associated = getattr(policy_data, "associated_vaults", None) or []

        def number(field):
            return _optional_int(getattr(definition, field, None)) if definition else None

        return BackupPolicy(
            id=getattr(policy_data, "id", None) or "",
            name=getattr(policy_data, "name", None) or "",
            region=region,
            enabled=_optional_bool(getattr(policy_data, "enabled", None)),
            operation_type=getattr(policy_data, "operation_type", None) or "",
            vault_ids=[getattr(a, "vault_id", None) for a in associated if getattr(a, "vault_id", None)],
            patterns=[str(p) for p in pattern] if isinstance(pattern, (list, tuple)) else [],
            retention_days=number("retention_duration_days"),
            max_backups=number("max_backups"),
            day_backups=number("day_backups"),
            week_backups=number("week_backups"),
            month_backups=number("month_backups"),
            year_backups=number("year_backups"),
            destination_region=(getattr(definition, "destination_region", None) or "") if definition else "",
        )

    def _link_policies(self):
        """Remember on each vault which policies are bound to it (for the vault level checks)."""
        for vault in self.vaults:
            vault.backup_policy_ids = [p.id for p in self.backup_policies_of(vault)]
            vault.replication_policy_ids = [p.id for p in self.replication_policies_of(vault)]

    # ------------------------------------------------------------------ #
    # Disk encryption (EVS)
    # ------------------------------------------------------------------ #
    def _load_disks(self, vault: "Vault"):
        """Read whether each EVS disk protected by the vault is encrypted."""
        try:
            client = self._client_of("evs", vault.region)
        except Exception as error:
            for disk in vault.disks:
                self.unavailable.add(f"disk:{disk.id}")
            logger.error(f"{vault.region} -- CBR EVS client -- {error.__class__.__name__}: {error}")
            return
        for disk in vault.disks:
            try:
                from huaweicloudsdkevs.v2 import ShowVolumeRequest

                response = self._api(client.show_volume, ShowVolumeRequest(volume_id=disk.id))
                volume = getattr(response, "volume", None) if response else None
                if volume is None:
                    raise ValueError("the answer has no volume")
                encrypted = _optional_bool(getattr(volume, "encrypted", None))
                metadata = getattr(volume, "metadata", None)
                if isinstance(metadata, dict) and metadata.get("__system__encrypted") == "1":
                    encrypted = True
                if encrypted is None:
                    raise ValueError("the volume has no encrypted flag")
                disk.encrypted = encrypted
            except Exception as error:
                self.unavailable.add(f"disk:{disk.id}")
                logger.error(
                    f"{vault.region} -- CBR disk {disk.id} of vault {vault.id} -- {error.__class__.__name__}: {error}"
                )

    # ------------------------------------------------------------------ #
    # Critical operation protection (IAM)
    # ------------------------------------------------------------------ #
    def _load_operation_protection(self):
        """Read whether the account enabled critical operation protection (double confirmation)."""
        logger.info("CBR - Reading the critical operation protection of the account...")
        try:
            from huaweicloudsdkiam.v3 import ShowDomainProtectPolicyRequest

            if not self.domain_id:
                raise ValueError("the account (domain) id is unknown")
            client = self._client_of("iam", self.region)
            response = self._api(client.show_domain_protect_policy, ShowDomainProtectPolicyRequest(domain_id=self.domain_id))
            policy = getattr(response, "protect_policy", None) if response else None
            enabled = _optional_bool(getattr(policy, "operation_protection", None)) if policy else None
            if enabled is None:
                raise ValueError("the answer has no operation_protection value")
            self.operation_protection = enabled
        except Exception as error:
            self.unavailable.add("operation_protection")
            logger.error(f"CBR - critical operation protection -- {error.__class__.__name__}: {error}")


class ProtectedDisk(HuaweiCloudBaseModel):
    """An EVS disk protected by a vault (encrypted None: it could not be read)."""

    id: str
    name: str = ""
    encrypted: Optional[bool] = None


class BackupPolicy(HuaweiCloudBaseModel):
    """A backup or replication policy (operation_type ``backup`` or ``replication``)."""

    id: str
    name: str = ""
    region: str = ""
    enabled: Optional[bool] = None
    operation_type: str = ""
    vault_ids: List[str] = []
    patterns: List[str] = []  # schedule rules, e.g. FREQ=DAILY;INTERVAL=1;BYHOUR=6;BYMINUTE=00
    retention_days: Optional[int] = None  # -1: not cleaned up by age
    max_backups: Optional[int] = None  # -1: not cleaned up by count
    day_backups: Optional[int] = None
    week_backups: Optional[int] = None
    month_backups: Optional[int] = None
    year_backups: Optional[int] = None
    destination_region: str = ""


class Vault(HuaweiCloudBaseModel):
    """A CBR vault. ``locked`` and ``multi_az`` are None when the API did not return them."""

    id: str
    name: str = ""
    region: str = ""
    protect_type: str = ""  # backup | replication
    object_type: str = ""  # server | disk | turbo | workspace | vmware | rds | file
    locked: Optional[bool] = None
    multi_az: Optional[bool] = None
    disks: List[ProtectedDisk] = []
    backup_policy_ids: List[str] = []
    replication_policy_ids: List[str] = []
