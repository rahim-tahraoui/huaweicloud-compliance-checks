import threading
import time
from typing import Any, Dict, List, Optional, Set

from huaweicloud_compliance.config.config import load_service_audit_config
from huaweicloud_compliance.lib.logger import logger
from huaweicloud_compliance.providers.huaweicloud.lib.service.service import HuaweiCloudService
from huaweicloud_compliance.providers.huaweicloud.models import HuaweiCloudBaseModel

PAGE_SIZE = 100
MAX_PAGES = 1000  # safety stop for a misbehaving paginated API
CONCURRENT_API_CALLS = 5
THROTTLE_RETRIES = 3
THROTTLE_BACKOFF_SECONDS = 1.0

FIREWALL_RUNNING = 2  # status of a firewall that is running
FIREWALL_DELETED = 4  # status of a firewall that was deleted (still listed for a while)
FIREWALL_STATUS = {
    -1: "waiting for payment", 0: "creating", 1: "deleting", 2: "running", 3: "upgrading", 4: "deleted",
    5: "frozen", 6: "creation failed", 7: "deletion failed", 8: "freezing failed", 9: "being stored",
    10: "storage failed", 11: "upgrade failed",
}
NORTH_SOUTH = 0  # protected object type: Internet border (EIPs)
EAST_WEST = 1  # protected object type: VPC border

# Built-in defaults of the check inputs. They mirror config/audit_config/cfw.yaml, so
# deleting a value (or the whole file) does not change how the checks behave.
CFW_CONFIG_DEFAULTS: Dict[str, Any] = {
    "cfw_required_tag_keys": [],
}


def _int(value) -> Optional[int]:
    """The value as an integer (the CFW API uses 1 / 0 for on / off); None when it is not one."""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value.strip())
    return None


class CFW(HuaweiCloudService):
    """
    CFW (Cloud Firewall) service class for Huawei Cloud.

    CFW is regional, so every region is read with its own client (all pages of the firewall
    instance list). For each firewall the service also reads what the checks need: the log
    (LTS) configuration, the alarm notification settings, the tags, what the firewall protects
    (EIPs and VPCs) and the access control rules of each protected object.

    A dataset that could not be read is listed in ``self.unavailable`` as ``firewalls:<region>``
    or ``logs:`` / ``alarms:`` / ``tags:`` / ``protection:`` ``<firewall id>`` or
    ``acl:<protected object id>``. Checks report MANUAL for it instead of a misleading PASS or FAIL.
    """

    def __init__(self, provider):
        super().__init__(__class__.__name__, provider)

        # Check inputs live in config/audit_config/cfw.yaml. Values the user passed
        # through the normal config file (--config-file) take precedence over that file.
        user_config = self.audit_config if isinstance(self.audit_config, dict) else {}
        self.audit_config = {**load_service_audit_config("huaweicloud", "cfw"), **user_config}

        self._api_slots = threading.BoundedSemaphore(CONCURRENT_API_CALLS)
        self.firewalls: List[Firewall] = []
        self.unavailable: Set[str] = set()

        self.__threading_call__(self._list_firewalls)
        self.__threading_call__(self._load_details, list(self.firewalls))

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

    def unreadable_regions(self) -> List[str]:
        return sorted(k.split(":", 1)[1] for k in self.unavailable if k.startswith("firewalls:"))

    def config_list(self, name: str) -> List[str]:
        config = self.audit_config if isinstance(self.audit_config, dict) else {}
        value = config.get(name, CFW_CONFIG_DEFAULTS.get(name))
        if isinstance(value, str):
            value = [value]
        if not isinstance(value, (list, tuple)):
            value = CFW_CONFIG_DEFAULTS[name]
        return [str(item).strip() for item in value if str(item).strip()]

    # ------------------------------------------------------------------ #
    # Firewalls
    # ------------------------------------------------------------------ #
    def _list_firewalls(self, regional_client):
        """List all firewall instances in the region (every page)."""
        region = getattr(regional_client, "region", "unknown")
        logger.info(f"CFW - Listing Firewalls in {region}...")

        try:
            from huaweicloudsdkcfw.v1 import ListFirewallDetailRequest

            offset, collected = 0, 0
            for _ in range(MAX_PAGES):
                request = ListFirewallDetailRequest(offset=offset, limit=PAGE_SIZE)
                response = self._api(regional_client.list_firewall_detail, request)
                data = getattr(response, "data", None) if response else None
                page = (getattr(data, "records", None) or []) if data else []
                for record in page:
                    firewall = self._parse_firewall(record, region)
                    if firewall.status != FIREWALL_DELETED:
                        self.firewalls.append(firewall)
                collected += len(page)
                offset += len(page)
                total = getattr(data, "total", None) if data else None
                if not page:
                    break
                if isinstance(total, int) and not isinstance(total, bool):
                    # Trust the total when the API gives it: a page can be shorter than the limit.
                    if collected >= total:
                        break
                elif len(page) < PAGE_SIZE:
                    break

        except Exception as error:
            self.unavailable.add(f"firewalls:{region}")
            logger.error(f"{region} -- CFW firewalls -- {error.__class__.__name__}: {error}")

    @staticmethod
    def _parse_firewall(record, region: str) -> "Firewall":
        objects = [
            ProtectObject(
                id=getattr(o, "object_id", None) or "",
                name=getattr(o, "object_name", None) or "",
                type=_int(getattr(o, "type", None)),
            )
            for o in (getattr(record, "protect_objects", None) or [])
            if getattr(o, "object_id", None)
        ]
        fw_id = getattr(record, "fw_instance_id", None) or getattr(record, "resource_id", None) or ""
        return Firewall(
            id=fw_id,
            name=getattr(record, "fw_instance_name", None) or getattr(record, "name", None) or "",
            region=region,
            status=_int(getattr(record, "status", None)),
            enterprise_project_id=getattr(record, "enterprise_project_id", None) or "",
            protect_objects=objects,
        )

    # ------------------------------------------------------------------ #
    # Per-firewall details
    # ------------------------------------------------------------------ #
    def _load_details(self, firewall: "Firewall"):
        client = self.__get_client__(firewall.region)
        for dataset, reader in (
            ("logs", self._read_logs),
            ("alarms", self._read_alarms),
            ("tags", self._read_tags),
            ("protection", self._read_protection),
        ):
            try:
                reader(client, firewall)
            except Exception as error:
                self.unavailable.add(f"{dataset}:{firewall.id}")
                logger.error(f"{firewall.region} -- CFW {dataset} of {firewall.id} -- {error.__class__.__name__}: {error}")
        for obj in firewall.protect_objects:
            try:
                self._read_acl_rules(client, firewall, obj)
            except Exception as error:
                self.unavailable.add(f"acl:{obj.id}")
                logger.error(f"{firewall.region} -- CFW access control rules of {obj.id} -- {error.__class__.__name__}: {error}")

    @staticmethod
    def _eps(firewall: "Firewall") -> Optional[str]:
        return firewall.enterprise_project_id or None

    def _read_logs(self, client, firewall: "Firewall"):
        from huaweicloudsdkcfw.v1 import ListLogConfigRequest

        response = self._api(
            client.list_log_config,
            ListLogConfigRequest(fw_instance_id=firewall.id, enterprise_project_id=self._eps(firewall)),
        )
        data = getattr(response, "data", None) if response else None
        lts_enable = _int(getattr(data, "lts_enable", None)) if data else None
        if lts_enable is None:
            raise ValueError("the log configuration has no lts_enable value")
        streams = [
            _int(getattr(data, field, None))
            for field in ("lts_attack_log_stream_enable", "lts_access_log_stream_enable", "lts_flow_log_stream_enable")
        ]
        firewall.log_config = LogConfig(
            enabled=lts_enable == 1,
            streams_enabled=sum(1 for s in streams if s == 1),
        )

    def _read_alarms(self, client, firewall: "Firewall"):
        from huaweicloudsdkcfw.v1 import ShowAlarmConfigRequest

        response = self._api(
            client.show_alarm_config,
            ShowAlarmConfigRequest(fw_instance_id=firewall.id, enterprise_project_id=self._eps(firewall)),
        )
        configs = getattr(response, "alarm_configs", None) if response else None
        if not isinstance(configs, (list, tuple)):
            raise ValueError("the answer has no alarm_configs list")
        firewall.alarms = [
            AlarmSetting(
                name=getattr(c, "name", None) or "",
                enabled=_int(getattr(c, "enable_status", None)) == 1,
                topic_urn=getattr(c, "topic_urn", None) or "",
            )
            for c in configs
        ]

    def _read_tags(self, client, firewall: "Firewall"):
        from huaweicloudsdkcfw.v1 import ListResourceTagsRequest

        response = self._api(
            client.list_resource_tags,
            ListResourceTagsRequest(fw_instance_id=firewall.id, enterprise_project_id=self._eps(firewall)),
        )
        tags = getattr(response, "tags", None) if response else None
        if not isinstance(tags, (list, tuple)):
            raise ValueError("the answer has no tags list")
        firewall.tags = {
            str(getattr(t, "key", "")): str(getattr(t, "value", "") or "") for t in tags if getattr(t, "key", None)
        }

    def _read_protection(self, client, firewall: "Firewall"):
        """What the firewall protects: EIPs (north-south object) and VPCs (east-west object)."""
        from huaweicloudsdkcfw.v1 import ListEipCountRequest, ListProtectedVpcsRequest

        eip_objects = [o for o in firewall.protect_objects if o.type == NORTH_SOUTH]
        vpc_objects = [o for o in firewall.protect_objects if o.type == EAST_WEST]
        eips, vpcs = 0, 0
        for obj in eip_objects:
            response = self._api(
                client.list_eip_count,
                ListEipCountRequest(object_id=obj.id, fw_instance_id=firewall.id, enterprise_project_id=self._eps(firewall)),
            )
            data = getattr(response, "data", None) if response else None
            count = _int(getattr(data, "eip_protected", None)) if data else None
            if count is None:
                raise ValueError("the answer has no eip_protected value")
            eips += count
        for obj in vpc_objects:
            response = self._api(
                client.list_protected_vpcs,
                ListProtectedVpcsRequest(object_id=obj.id, fw_instance_id=firewall.id, enterprise_project_id=self._eps(firewall)),
            )
            data = getattr(response, "data", None) if response else None
            count = _int(getattr(data, "total", None)) if data else None
            if count is None:
                raise ValueError("the answer has no VPC total")
            vpcs += count
        firewall.protected_eips = eips
        firewall.protected_vpcs = vpcs

    def _read_acl_rules(self, client, firewall: "Firewall", obj: "ProtectObject"):
        """Count the access control rules of a protected object (stops at the first enabled one)."""
        from huaweicloudsdkcfw.v1 import ListAclRulesRequest

        offset, seen, enabled = 0, 0, 0
        for _ in range(MAX_PAGES):
            response = self._api(
                client.list_acl_rules,
                ListAclRulesRequest(
                    object_id=obj.id,
                    fw_instance_id=firewall.id,
                    enterprise_project_id=self._eps(firewall),
                    limit=PAGE_SIZE,
                    offset=offset,
                ),
            )
            data = getattr(response, "data", None) if response else None
            if data is None:
                raise ValueError("the answer has no data")
            page = getattr(data, "records", None) or []
            seen += len(page)
            enabled += sum(1 for r in page if _int(getattr(r, "status", None)) == 1)
            offset += len(page)
            total = getattr(data, "total", None)
            if enabled or not page:
                break
            if isinstance(total, int) and not isinstance(total, bool):
                if seen >= total:
                    break
            elif len(page) < PAGE_SIZE:
                break
        obj.rules = seen
        obj.enabled_rules = enabled


class ProtectObject(HuaweiCloudBaseModel):
    """An object protected by a firewall: the Internet border (type 0) or the VPC border (type 1).

    ``rules`` and ``enabled_rules`` are None when the access control rules could not be read
    (``enabled_rules`` stops counting at the first enabled rule found).
    """

    id: str
    name: str = ""
    type: Optional[int] = None
    rules: Optional[int] = None
    enabled_rules: Optional[int] = None


class LogConfig(HuaweiCloudBaseModel):
    """Log (LTS) configuration: the switch and how many of the three log streams are on."""

    enabled: bool = False
    streams_enabled: int = 0


class AlarmSetting(HuaweiCloudBaseModel):
    """An alarm notification setting of the firewall."""

    name: str = ""
    enabled: bool = False
    topic_urn: str = ""


class Firewall(HuaweiCloudBaseModel):
    """A CFW firewall instance.

    ``log_config``, ``alarms``, ``tags``, ``protected_eips`` and ``protected_vpcs`` are None when they
    could not be read (checks then report MANUAL, never a guessed verdict).
    """

    id: str
    name: str = ""
    region: str = ""
    status: Optional[int] = None
    enterprise_project_id: str = ""
    protect_objects: List[ProtectObject] = []
    log_config: Optional[LogConfig] = None
    alarms: Optional[List[AlarmSetting]] = None
    tags: Optional[Dict[str, str]] = None
    protected_eips: Optional[int] = None
    protected_vpcs: Optional[int] = None
