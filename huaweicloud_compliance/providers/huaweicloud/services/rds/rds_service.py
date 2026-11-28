import threading
import time
from typing import Any, Dict, List, Optional, Set

from huaweicloud_compliance.config.config import load_service_audit_config
from huaweicloud_compliance.lib.logger import logger
from huaweicloud_compliance.providers.huaweicloud.lib.service.service import HuaweiCloudService
from huaweicloud_compliance.providers.huaweicloud.models import HuaweiCloudBaseModel

PAGE_SIZE = 100  # ListInstances: limit 1-100
MAX_PAGES = 1000  # safety stop for a misbehaving paginated API
CONCURRENT_API_CALLS = 5  # RDS is rate limited; keep per-instance calls gentle
THROTTLE_RETRIES = 3
THROTTLE_BACKOFF_SECONDS = 1.0

# The instance detail the API may use for the SSL switch (the SDK name differs between versions).
SSL_FIELDS = ("enable_ssl", "ssl_option", "ssl_enable")

# Built-in defaults of the check inputs. They mirror config/audit_config/rds.yaml, so
# deleting a value (or the whole file) does not change how the checks behave.
RDS_CONFIG_DEFAULTS: Dict[str, Any] = {
    "rds_postgresql_authentication_timeout_max_seconds": 60,
    "rds_postgresql_secure_password_encryption": ["scram-sha-256"],
    "rds_required_tag_keys": [],
}


def _to_int(value) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _optional_bool(value) -> Optional[bool]:
    return value if isinstance(value, bool) else None


class RDS(HuaweiCloudService):
    """
    RDS (Relational Database Service) service class for Huawei Cloud.

    RDS is regional, so every region is read with its own client (all pages of the instance
    list). For each instance the service also reads what the checks need: the tags and the
    port (from the instance list), the SSL switch, the audit log policy (MySQL) and the
    parameters (PostgreSQL).

    A dataset that could not be read (for example missing RDS permissions) is listed in
    ``self.unavailable`` as ``instances:<region>``, ``auditlog:<instance id>`` or
    ``parameters:<instance id>``. Checks report MANUAL for it instead of a misleading PASS or FAIL.
    """

    def __init__(self, provider):
        super().__init__(__class__.__name__, provider)

        # Check inputs live in config/audit_config/rds.yaml. Values the user passed
        # through the normal config file (--config-file) take precedence over that file.
        user_config = self.audit_config if isinstance(self.audit_config, dict) else {}
        self.audit_config = {**load_service_audit_config("huaweicloud", "rds"), **user_config}

        self._api_slots = threading.BoundedSemaphore(CONCURRENT_API_CALLS)
        self.instances: List[RDSInstance] = []
        self.unavailable: Set[str] = set()

        self.__threading_call__(self._list_instances)
        self.__threading_call__(self._load_details, list(self.instances))

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #
    def _api(self, func, request):
        """Call the RDS API, retrying throttled or transient failures with a short pause."""
        with self._api_slots:
            for attempt in range(THROTTLE_RETRIES + 1):
                try:
                    return func(request)
                except Exception as error:
                    if attempt >= THROTTLE_RETRIES or not self._is_retriable_error(error):
                        raise
                    time.sleep(THROTTLE_BACKOFF_SECONDS * (attempt + 1))

    def unreadable_instance_regions(self) -> List[str]:
        return sorted(k.split(":", 1)[1] for k in self.unavailable if k.startswith("instances:"))

    # Check inputs ----------------------------------------------------- #
    def config_value(self, name: str):
        config = self.audit_config if isinstance(self.audit_config, dict) else {}
        return config.get(name, RDS_CONFIG_DEFAULTS.get(name))

    def config_int(self, name: str, minimum: int = 1) -> int:
        """Integer input; anything that is not a number >= minimum falls back to the default."""
        value = self.config_value(name)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value < minimum:
            value = RDS_CONFIG_DEFAULTS[name]
        return int(value)

    def config_list(self, name: str) -> List[str]:
        value = self.config_value(name)
        if isinstance(value, str):
            value = [value]
        if not isinstance(value, (list, tuple)):
            value = RDS_CONFIG_DEFAULTS[name]
        return [str(item).strip() for item in value if str(item).strip()]

    # ------------------------------------------------------------------ #
    # Instances
    # ------------------------------------------------------------------ #
    def _list_instances(self, regional_client):
        """List all RDS instances in the region (every page)."""
        region = getattr(regional_client, "region", "unknown")
        logger.info(f"RDS - Listing Instances in {region}...")

        try:
            from huaweicloudsdkrds.v3 import ListInstancesRequest

            offset, collected = 0, 0
            for _ in range(MAX_PAGES):
                request = ListInstancesRequest(offset=offset, limit=PAGE_SIZE)
                response = self._api(regional_client.list_instances, request)
                page = (getattr(response, "instances", None) or []) if response else []
                for inst_data in page:
                    self.instances.append(self._parse_instance(inst_data, region))
                collected += len(page)
                offset += len(page)
                total = getattr(response, "total_count", None) if response else None
                if not page:
                    break
                if isinstance(total, int) and not isinstance(total, bool):
                    # Trust the total when the API gives it: a page can be shorter than the limit.
                    if collected >= total:
                        break
                elif len(page) < PAGE_SIZE:
                    break

        except Exception as error:
            self.unavailable.add(f"instances:{region}")
            logger.error(
                f"{region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    @staticmethod
    def _parse_instance(inst_data, region: str) -> "RDSInstance":
        public_ips = getattr(inst_data, "public_ips", None) or []
        public_ips = [ip for ip in public_ips if ip and ip.strip()]
        public_ip = ", ".join(public_ips)

        backup_enabled = False
        backup_strategy = getattr(inst_data, "backup_strategy", None)
        if backup_strategy:
            keep_days = getattr(backup_strategy, "keep_days", 0)
            if keep_days and keep_days > 0:
                backup_enabled = True

        datastore = getattr(inst_data, "datastore", None)
        engine = getattr(datastore, "type", "") if datastore else ""
        engine_version = getattr(datastore, "version", "") if datastore else ""

        raw_tags = getattr(inst_data, "tags", None)
        tags = None  # None: the API did not return tags (unknown, not "no tags")
        if isinstance(raw_tags, (list, tuple)):
            tags = {
                str(getattr(t, "key", "")): str(getattr(t, "value", "") or "")
                for t in raw_tags
                if getattr(t, "key", None)
            }

        ssl_enabled = None
        for field in SSL_FIELDS:
            ssl_enabled = _optional_bool(getattr(inst_data, field, None))
            if ssl_enabled is not None:
                break

        return RDSInstance(
            id=getattr(inst_data, "id", None) or "",
            name=getattr(inst_data, "name", None) or "",
            status=getattr(inst_data, "status", None) or "",
            engine=engine,
            engine_version=engine_version,
            public_ip=public_ip,
            is_public=bool(public_ips),
            backup_enabled=backup_enabled,
            region=region,
            disk_encryption_id=getattr(inst_data, "disk_encryption_id", "") or "",
            port=_to_int(getattr(inst_data, "port", None)),
            ssl_enabled=ssl_enabled,
            tags=tags,
        )

    def _load_details(self, instance: "RDSInstance"):
        """Read the per-instance data the engine specific checks need."""
        client = self.__get_client__(instance.region)
        if instance.engine_key == "mysql":
            self._load_audit_policy(client, instance)
        elif instance.engine_key == "postgresql":
            self._load_parameters(client, instance)

    def _load_audit_policy(self, client, instance: "RDSInstance"):
        try:
            from huaweicloudsdkrds.v3 import ShowAuditlogPolicyRequest

            response = self._api(
                client.show_auditlog_policy, ShowAuditlogPolicyRequest(instance_id=instance.id)
            )
            keep_days = _to_int(getattr(response, "keep_days", None))
            if keep_days is None:
                raise ValueError("the audit log policy has no keep_days value")
            audit_types = getattr(response, "audit_types", None)
            instance.audit_policy = AuditPolicy(
                keep_days=keep_days,
                audit_types=[str(t) for t in audit_types] if isinstance(audit_types, (list, tuple)) else [],
            )
        except Exception as error:
            self.unavailable.add(f"auditlog:{instance.id}")
            logger.error(
                f"{instance.region} -- RDS audit policy of {instance.id} -- {error.__class__.__name__}: {error}"
            )

    def _load_parameters(self, client, instance: "RDSInstance"):
        try:
            from huaweicloudsdkrds.v3 import ShowInstanceConfigurationRequest

            response = self._api(
                client.show_instance_configuration,
                ShowInstanceConfigurationRequest(instance_id=instance.id),
            )
            items = getattr(response, "configuration_parameters", None)
            if not isinstance(items, (list, tuple)):
                raise ValueError("the answer has no configuration_parameters list")
            instance.parameters = {
                str(getattr(p, "name", "")): str(getattr(p, "value", "") if getattr(p, "value", None) is not None else "")
                for p in items
                if getattr(p, "name", None)
            }
        except Exception as error:
            self.unavailable.add(f"parameters:{instance.id}")
            logger.error(
                f"{instance.region} -- RDS parameters of {instance.id} -- {error.__class__.__name__}: {error}"
            )


class AuditPolicy(HuaweiCloudBaseModel):
    """MySQL audit log policy (keep_days 0 means that audit logging is off)."""

    keep_days: int = 0
    audit_types: List[str] = []


class RDSInstance(HuaweiCloudBaseModel):
    """RDS Instance model.

    ``ssl_enabled``, ``tags``, ``audit_policy`` and ``parameters`` are None when the data was
    not returned or could not be read (checks then report MANUAL, never a guessed verdict).
    """

    id: str
    name: str
    status: str = ""
    engine: str = ""
    engine_version: str = ""
    public_ip: str = ""
    is_public: bool = False
    backup_enabled: bool = False
    region: str = ""
    disk_encryption_id: str = ""
    port: Optional[int] = None
    ssl_enabled: Optional[bool] = None
    tags: Optional[Dict[str, str]] = None
    audit_policy: Optional[AuditPolicy] = None
    parameters: Optional[Dict[str, str]] = None

    @property
    def engine_key(self) -> str:
        """The engine in lower case without spaces: mysql, postgresql, sqlserver, mariadb..."""
        return (self.engine or "").lower().replace(" ", "")
