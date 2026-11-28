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
CES_NAMESPACE = "SYS.CBH"  # Cloud Eye namespace of the bastion host
CES_INSTANCE_DIMENSIONS = ("server_id",)  # dimension that holds the CBH instance (server) id

# Built-in defaults of the check inputs. They mirror config/audit_config/cbh.yaml, so
# deleting a value (or the whole file) does not change how the checks behave.
CBH_CONFIG_DEFAULTS: Dict[str, Any] = {
    "cbh_admin_2fa_confirmed_instances": [],
}


class CBH(HuaweiCloudService):
    """
    CBH (Cloud Bastion Host) service class for Huawei Cloud.

    CBH is regional, so every region is read with its own client (all pages of the instance
    list). For the regions that have instances the service also reads the Cloud Eye (CES)
    alarm rules of the bastion host namespace (SYS.CBH).

    A dataset that could not be read is listed in ``self.unavailable`` as
    ``instances:<region>`` or ``alarms:<region>``. Checks report MANUAL for it instead of a
    misleading PASS or FAIL.
    """

    def __init__(self, provider):
        super().__init__(__class__.__name__, provider)

        # Check inputs live in config/audit_config/cbh.yaml. Values the user passed
        # through the normal config file (--config-file) take precedence over that file.
        user_config = self.audit_config if isinstance(self.audit_config, dict) else {}
        self.audit_config = {**load_service_audit_config("huaweicloud", "cbh"), **user_config}

        self._api_slots = threading.BoundedSemaphore(CONCURRENT_API_CALLS)
        self._ces_clients: Dict[str, Any] = {}
        self._ces_lock = threading.Lock()
        self.instances: List[CBHInstance] = []
        # region -> Cloud Eye alarm rules of the SYS.CBH namespace (only regions with instances)
        self.alarm_rules: Dict[str, List[AlarmRule]] = {}
        self.unavailable: Set[str] = set()

        self.__threading_call__(self._list_instances)
        self.__threading_call__(self._list_alarm_rules, sorted({i.region for i in self.instances}))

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

    def unreadable_instance_regions(self) -> List[str]:
        return sorted(k.split(":", 1)[1] for k in self.unavailable if k.startswith("instances:"))

    def config_list(self, name: str) -> List[str]:
        config = self.audit_config if isinstance(self.audit_config, dict) else {}
        value = config.get(name, CBH_CONFIG_DEFAULTS.get(name))
        if isinstance(value, str):
            value = [value]
        if not isinstance(value, (list, tuple)):
            value = CBH_CONFIG_DEFAULTS[name]
        return [str(item).strip() for item in value if str(item).strip()]

    def _ces_client(self, region: str):
        with self._ces_lock:
            if region not in self._ces_clients:
                self._ces_clients[region] = self.session.client("ces", region)
            return self._ces_clients[region]

    # ------------------------------------------------------------------ #
    # Instances
    # ------------------------------------------------------------------ #
    def _list_instances(self, regional_client):
        """List all bastion host instances in the region (every page)."""
        region = getattr(regional_client, "region", "unknown")
        logger.info(f"CBH - Listing Instances in {region}...")

        try:
            from huaweicloudsdkcbh.v2 import ListInstancesRequest

            offset, collected = 0, 0
            for _ in range(MAX_PAGES):
                # The SDK declares limit and offset of this call as strings.
                request = ListInstancesRequest(limit=str(PAGE_SIZE), offset=str(offset))
                response = self._api(regional_client.list_instances, request)
                page = (getattr(response, "instance", None) or []) if response else []
                for item in page:
                    self.instances.append(self._parse_instance(item, region))
                collected += len(page)
                offset += len(page)
                total = getattr(response, "total", None) if response else None
                if not page:
                    break
                if isinstance(total, int) and not isinstance(total, bool):
                    if collected >= total:
                        break
                elif len(page) < PAGE_SIZE:
                    break

        except Exception as error:
            self.unavailable.add(f"instances:{region}")
            logger.error(f"{region} -- CBH instances -- {error.__class__.__name__}: {error}")

    @staticmethod
    def _parse_instance(item, region: str) -> "CBHInstance":
        status_info = getattr(item, "status_info", None)
        return CBHInstance(
            id=getattr(item, "instance_id", None) or getattr(item, "server_id", None) or "",
            server_id=getattr(item, "server_id", None) or "",
            name=getattr(item, "name", None) or "",
            status=(getattr(status_info, "status", None) or "") if status_info else "",
            region=region,
        )

    # ------------------------------------------------------------------ #
    # Cloud Eye alarm rules
    # ------------------------------------------------------------------ #
    def _list_alarm_rules(self, region: str):
        """Read the enabled/disabled alarm rules of the bastion host namespace in the region."""
        logger.info(f"CBH - Listing Cloud Eye alarm rules in {region}...")
        try:
            from huaweicloudsdkces.v2 import ListAlarmRulesRequest

            client = self._ces_client(region)
            rules: List[AlarmRule] = []
            offset = 0
            for _ in range(MAX_PAGES):
                request = ListAlarmRulesRequest(namespace=CES_NAMESPACE, limit=PAGE_SIZE, offset=offset)
                response = self._api(client.list_alarm_rules, request)
                page = (getattr(response, "alarms", None) or []) if response else []
                for alarm in page:
                    rules.append(self._parse_rule(client, alarm))
                offset += len(page)
                total = getattr(response, "count", None) if response else None
                if not page:
                    break
                if isinstance(total, int) and not isinstance(total, bool):
                    if offset >= total:
                        break
                elif len(page) < PAGE_SIZE:
                    break
            self.alarm_rules[region] = rules
        except Exception as error:
            self.unavailable.add(f"alarms:{region}")
            logger.error(f"{region} -- CBH Cloud Eye alarm rules -- {error.__class__.__name__}: {error}")

    def _parse_rule(self, client, alarm) -> "AlarmRule":
        resource_ids: Set[str] = set()
        has_group = False
        for resource in getattr(alarm, "resources", None) or []:
            if getattr(resource, "resource_group_id", None):
                has_group = True
            for dimension in getattr(resource, "dimensions", None) or []:
                if getattr(dimension, "name", None) in CES_INSTANCE_DIMENSIONS and getattr(dimension, "value", None):
                    resource_ids.add(dimension.value)

        enabled = getattr(alarm, "enabled", None)
        rule = AlarmRule(
            id=getattr(alarm, "alarm_id", None) or "",
            name=getattr(alarm, "name", None) or "",
            enabled=enabled if isinstance(enabled, bool) else None,
            all_resources=(getattr(alarm, "resource_level", None) or "") == "product",
            resource_ids=sorted(resource_ids),
        )
        if has_group and rule.enabled is not False and not rule.all_resources:
            # The members of a resource group are not in the rule: ask Cloud Eye for them.
            try:
                rule.resource_ids = sorted(set(rule.resource_ids) | self._rule_resources(client, rule.id))
            except Exception as error:
                rule.resources_unknown = True
                logger.error(f"CBH - Cloud Eye resources of alarm rule {rule.id} -- {error.__class__.__name__}: {error}")
        return rule

    def _rule_resources(self, client, alarm_id: str) -> Set[str]:
        from huaweicloudsdkces.v2 import ListAlarmRuleResourcesRequest

        found: Set[str] = set()
        offset = 0
        for _ in range(MAX_PAGES):
            request = ListAlarmRuleResourcesRequest(alarm_id=alarm_id, limit=PAGE_SIZE, offset=offset)
            response = self._api(client.list_alarm_rule_resources, request)
            page = (getattr(response, "resources", None) or []) if response else []
            for dimensions in page:
                for dimension in dimensions or []:
                    if getattr(dimension, "name", None) in CES_INSTANCE_DIMENSIONS and getattr(dimension, "value", None):
                        found.add(dimension.value)
            offset += len(page)
            total = getattr(response, "count", None) if response else None
            if not page:
                break
            if isinstance(total, int) and not isinstance(total, bool):
                if offset >= total:
                    break
            elif len(page) < PAGE_SIZE:
                break
        return found

    def monitoring_state(self, instance: "CBHInstance") -> Optional[bool]:
        """True: an enabled Cloud Eye alarm rule covers the instance. False: none does.
        None: it cannot be told (the alarm rules could not be read, or a rule's resources are unknown)."""
        if f"alarms:{instance.region}" in self.unavailable or instance.region not in self.alarm_rules:
            return None
        unknown = False
        for rule in self.alarm_rules[instance.region]:
            if rule.enabled is False:
                continue
            if rule.enabled is None:
                unknown = True
                continue
            if rule.all_resources or {instance.server_id, instance.id} & set(rule.resource_ids):
                return True
            if rule.resources_unknown:
                unknown = True
        return None if unknown else False


class AlarmRule(HuaweiCloudBaseModel):
    """A Cloud Eye alarm rule of the CBH namespace (enabled None: the API did not say)."""

    id: str = ""
    name: str = ""
    enabled: Optional[bool] = None
    all_resources: bool = False  # the rule covers every bastion host (resource level "product")
    resource_ids: List[str] = []  # server ids the rule covers (directly or through a group)
    resources_unknown: bool = False  # the members of a resource group could not be read


class CBHInstance(HuaweiCloudBaseModel):
    """Bastion host instance."""

    id: str
    server_id: str = ""
    name: str = ""
    status: str = ""
    region: str = ""
