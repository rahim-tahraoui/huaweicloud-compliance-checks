import ipaddress
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from huaweicloud_compliance.config.config import load_service_audit_config
from huaweicloud_compliance.lib.logger import logger
from huaweicloud_compliance.lib.scan_filters.scan_filters import is_resource_filtered
from huaweicloud_compliance.providers.huaweicloud.lib.service.service import HuaweiCloudService
from huaweicloud_compliance.providers.huaweicloud.models import HuaweiCloudBaseModel

PAGE_SIZE = 500  # per-page limit used for the list calls below
MAX_PAGES = 1000  # safety stop for a misbehaving paginated API

# Built-in defaults of the check inputs. They mirror config/audit_config/vpc.yaml, so
# deleting a value (or the whole file) does not change how the checks behave.
VPC_CONFIG_DEFAULTS: Dict[str, Any] = {
    "vpc_flow_log_traffic_types": ["all"],
    "vpc_acl_restricted_ports": [21, 22, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 6379, 27017],
    "vpc_peering_min_route_prefix_length": 16,
    "vpc_peering_allowed_tenant_ids": [],
    "vpc_required_security_group_tags": [],
}


class VPC(HuaweiCloudService):
    """
    VPC (Virtual Private Cloud) service class for Huawei Cloud.

    This class provides methods to interact with Huawei Cloud VPC service
    to retrieve VPCs, security groups, and their rules.
    """

    def __init__(self, provider):
        super().__init__(__class__.__name__, provider, global_service=False)

        # VPC parameters live in config/audit_config/vpc.yaml. Values the user passed
        # through the normal config file (--config-file) take precedence over that file.
        user_config = self.audit_config if isinstance(self.audit_config, dict) else {}
        self.audit_config = {**load_service_audit_config("huaweicloud", "vpc"), **user_config}

        self.vpcs = {}
        self.security_groups = {}
        self.subnets: Dict[str, Subnet] = {}
        self.flow_logs: List[FlowLog] = []
        self.acl_groups: Dict[str, NetworkAclGroup] = {}
        self.acl_policies: Dict[str, NetworkAclPolicy] = {}
        self.acl_rules: Dict[str, NetworkAclRule] = {}
        self.peerings: Dict[str, VpcPeering] = {}
        self.peering_routes: List[PeeringRoute] = []
        # security group id -> {tag key: tag value}
        self.security_group_tags: Dict[str, Dict[str, str]] = {}
        # "<region>:<dataset>" for every dataset that could not be read
        self.unavailable: Set[str] = set()

        self.__threading_call__(self._list_vpcs)
        self.__threading_call__(self._list_security_groups)
        self.__threading_call__(self._list_subnets)
        self.__threading_call__(self._list_flow_logs)
        self.__threading_call__(self._list_network_acls)
        self.__threading_call__(self._list_vpc_peerings)
        self.__threading_call__(self._list_peering_routes)
        self.__threading_call__(self._list_security_group_tags)

    # ------------------------------------------------------------------ #
    # Check inputs (config/audit_config/vpc.yaml)
    # ------------------------------------------------------------------ #
    def config_value(self, name: str):
        config = self.audit_config if isinstance(self.audit_config, dict) else {}
        return config.get(name, VPC_CONFIG_DEFAULTS.get(name))

    def config_int(self, name: str, minimum: int = 0, maximum: Optional[int] = None) -> int:
        """Integer input; anything outside minimum..maximum falls back to the default."""
        value = self.config_value(name)
        bad = isinstance(value, bool) or not isinstance(value, (int, float)) or value < minimum
        if not bad and maximum is not None and value > maximum:
            bad = True
        return int(VPC_CONFIG_DEFAULTS[name] if bad else value)

    def config_list(self, name: str) -> list:
        value = self.config_value(name)
        if isinstance(value, (str, int)) and not isinstance(value, bool):
            value = [value]
        if not isinstance(value, (list, tuple)):
            value = VPC_CONFIG_DEFAULTS[name]
        return [item for item in value if str(item).strip()]

    def config_rules(self, name: str) -> List[Dict[str, Any]]:
        """List-of-mappings input. Entries that are not mappings are ignored."""
        value = self.config_value(name)
        if not isinstance(value, (list, tuple)):
            return []
        return [rule for rule in value if isinstance(rule, dict)]

    def is_unavailable(self, region: str, dataset: str) -> bool:
        return f"{region}:{dataset}" in self.unavailable

    def _fail(self, region: str, dataset: str, error: Exception) -> None:
        self.unavailable.add(f"{region}:{dataset}")
        logger.error(
            f"VPC - {region} {dataset} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
        )

    def _collect(
        self, call: Callable, build_request: Callable[[Optional[str]], Any], items_attr: str
    ) -> list:
        """Collect every item of a marker-paged list API.

        Paging continues with the id of the last item as the marker and stops when a page
        adds nothing new (which also protects against an API that ignores the marker).
        """
        collected: list = []
        seen: Set[str] = set()
        marker: Optional[str] = None
        for _ in range(MAX_PAGES):
            response = self._call_with_retries(call, build_request(marker))
            items = getattr(response, items_attr, None) if response else None
            items = list(items) if isinstance(items, (list, tuple)) else []
            new = []
            for item in items:
                key = _text(getattr(item, "id", None)) or str(id(item))
                if key not in seen:
                    seen.add(key)
                    new.append(item)
            collected.extend(new)
            if not new:
                break
            marker = _text(getattr(new[-1], "id", None)) or None
            if not marker:
                break
        return collected

    def _list_vpcs(self, regional_client):
        """List all VPCs in the region."""
        region = getattr(regional_client, "region", "unknown")
        logger.info(f"VPC - Listing VPCs in {region}...")

        try:
            from huaweicloudsdkvpc.v2 import ListVpcsRequest

            request = ListVpcsRequest()
            response = self._call_with_retries(regional_client.list_vpcs, request)

            if response and response.vpcs:
                for vpc_data in response.vpcs:
                    if not self.audit_resources or is_resource_filtered(
                        vpc_data.id, self.audit_resources
                    ):
                        vpc_id = vpc_data.id
                        # The SDK returns attributes explicitly set to None, so
                        # `getattr(..., default)` alone is not enough; coerce
                        # None to the field default with `or`.
                        self.vpcs[vpc_id] = VPCs(
                            id=vpc_id,
                            name=getattr(vpc_data, "name", None) or vpc_id,
                            region=region,
                            cidr=getattr(vpc_data, "cidr", None) or "",
                            status=getattr(vpc_data, "status", None) or "",
                            description=getattr(vpc_data, "description", None) or "",
                            created_at=getattr(vpc_data, "created_at", None),
                        )

        except Exception as error:
            logger.error(
                f"{region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _list_security_groups(self, regional_client):
        """List all security groups and their rules in the region."""
        region = getattr(regional_client, "region", "unknown")
        logger.info(f"VPC - Listing Security Groups in {region}...")

        try:
            from huaweicloudsdkvpc.v2 import ListSecurityGroupsRequest

            request = ListSecurityGroupsRequest()
            response = self._call_with_retries(
                regional_client.list_security_groups, request
            )

            if response and response.security_groups:
                for sg_data in response.security_groups:
                    if not self.audit_resources or is_resource_filtered(
                        sg_data.id, self.audit_resources
                    ):
                        sg_id = sg_data.id
                        rules = []
                        if (
                            hasattr(sg_data, "security_group_rules")
                            and sg_data.security_group_rules
                        ):
                            for rule_data in sg_data.security_group_rules:
                                # The SDK sets optional fields (protocol,
                                # remote_ip_prefix, description, ...) to None;
                                # coerce to the field default with `or`.
                                rules.append(
                                    SecurityGroupRule(
                                        id=getattr(rule_data, "id", None) or "",
                                        direction=getattr(rule_data, "direction", None)
                                        or "",
                                        action=getattr(rule_data, "action", None)
                                        or "allow",
                                        protocol=getattr(rule_data, "protocol", None)
                                        or "",
                                        ethertype=getattr(rule_data, "ethertype", None)
                                        or "",
                                        port_range_min=getattr(
                                            rule_data, "port_range_min", None
                                        ),
                                        port_range_max=getattr(
                                            rule_data, "port_range_max", None
                                        ),
                                        remote_ip_prefix=getattr(
                                            rule_data, "remote_ip_prefix", None
                                        )
                                        or "",
                                        remote_group_id=getattr(
                                            rule_data, "remote_group_id", None
                                        )
                                        or "",
                                        remote_address_group_id=getattr(
                                            rule_data,
                                            "remote_address_group_id",
                                            None,
                                        )
                                        or "",
                                        description=getattr(
                                            rule_data, "description", None
                                        )
                                        or "",
                                    )
                                )

                        self.security_groups[sg_id] = SecurityGroups(
                            id=sg_id,
                            name=getattr(sg_data, "name", None) or sg_id,
                            region=region,
                            vpc_id=getattr(sg_data, "vpc_id", None) or "",
                            description=getattr(sg_data, "description", None) or "",
                            rules=rules,
                        )

        except Exception as error:
            logger.error(
                f"{region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    # ------------------------------------------------------------------ #
    # Subnets, flow logs
    # ------------------------------------------------------------------ #
    def _list_subnets(self, regional_client):
        """List subnets (needed to see which subnets a flow log covers)."""
        region = getattr(regional_client, "region", "unknown")
        logger.info(f"VPC - Listing Subnets in {region}...")
        try:
            from huaweicloudsdkvpc.v2 import ListSubnetsRequest

            for item in self._collect(
                regional_client.list_subnets,
                lambda marker: ListSubnetsRequest(limit=PAGE_SIZE, marker=marker),
                "subnets",
            ):
                subnet_id = _text(item.id)
                self.subnets[subnet_id] = Subnet(
                    id=subnet_id,
                    name=_text(getattr(item, "name", None)) or subnet_id,
                    region=region,
                    vpc_id=_text(getattr(item, "vpc_id", None)),
                    cidr=_text(getattr(item, "cidr", None)),
                    neutron_network_id=_text(getattr(item, "neutron_network_id", None)),
                )
        except Exception as error:
            self._fail(region, "subnets", error)

    def _list_flow_logs(self, regional_client):
        """List VPC flow logs."""
        region = getattr(regional_client, "region", "unknown")
        logger.info(f"VPC - Listing Flow Logs in {region}...")
        try:
            from huaweicloudsdkvpc.v2 import ListFlowLogsRequest

            for item in self._collect(
                regional_client.list_flow_logs,
                # the flow log limit is a string in the SDK
                lambda marker: ListFlowLogsRequest(limit=str(PAGE_SIZE), marker=marker),
                "flow_logs",
            ):
                self.flow_logs.append(
                    FlowLog(
                        id=_text(item.id),
                        name=_text(getattr(item, "name", None)) or _text(item.id),
                        region=region,
                        resource_type=_text(getattr(item, "resource_type", None)).lower(),
                        resource_id=_text(getattr(item, "resource_id", None)),
                        traffic_type=_text(getattr(item, "traffic_type", None)).lower(),
                        status=_text(getattr(item, "status", None)).upper(),
                        admin_state=getattr(item, "admin_state", None) is True,
                        log_group_id=_text(getattr(item, "log_group_id", None)),
                        log_topic_id=_text(getattr(item, "log_topic_id", None)),
                    )
                )
        except Exception as error:
            self._fail(region, "flow_logs", error)

    # ------------------------------------------------------------------ #
    # Network ACLs (the Neutron "firewall" API)
    # ------------------------------------------------------------------ #
    def _list_network_acls(self, regional_client):
        """List network ACL groups, their policies and rules."""
        region = getattr(regional_client, "region", "unknown")
        logger.info(f"VPC - Listing Network ACLs in {region}...")
        try:
            from huaweicloudsdkvpc.v2 import (
                NeutronListFirewallGroupsRequest,
                NeutronListFirewallPoliciesRequest,
                NeutronListFirewallRulesRequest,
            )

            for item in self._collect(
                regional_client.neutron_list_firewall_groups,
                lambda marker: NeutronListFirewallGroupsRequest(limit=PAGE_SIZE, marker=marker),
                "firewall_groups",
            ):
                self.acl_groups[_text(item.id)] = NetworkAclGroup(
                    id=_text(item.id),
                    name=_text(getattr(item, "name", None)) or _text(item.id),
                    region=region,
                    admin_state_up=getattr(item, "admin_state_up", None) is True,
                    status=_text(getattr(item, "status", None)),
                    ingress_policy_id=_text(getattr(item, "ingress_firewall_policy_id", None)),
                    egress_policy_id=_text(getattr(item, "egress_firewall_policy_id", None)),
                    port_ids=[p for p in (getattr(item, "ports", None) or []) if isinstance(p, str)],
                )
            for item in self._collect(
                regional_client.neutron_list_firewall_policies,
                lambda marker: NeutronListFirewallPoliciesRequest(limit=PAGE_SIZE, marker=marker),
                "firewall_policies",
            ):
                self.acl_policies[_text(item.id)] = NetworkAclPolicy(
                    id=_text(item.id),
                    name=_text(getattr(item, "name", None)) or _text(item.id),
                    rule_ids=[r for r in (getattr(item, "firewall_rules", None) or []) if isinstance(r, str)],
                )
            for item in self._collect(
                regional_client.neutron_list_firewall_rules,
                lambda marker: NeutronListFirewallRulesRequest(limit=PAGE_SIZE, marker=marker),
                "firewall_rules",
            ):
                self.acl_rules[_text(item.id)] = NetworkAclRule(
                    id=_text(item.id),
                    name=_text(getattr(item, "name", None)) or _text(item.id),
                    action=_text(getattr(item, "action", None)).lower(),
                    protocol=_text(getattr(item, "protocol", None)).lower(),
                    ip_version=getattr(item, "ip_version", None) if isinstance(getattr(item, "ip_version", None), int) else 4,
                    enabled=getattr(item, "enabled", None) is not False,
                    source_ip_address=_text(getattr(item, "source_ip_address", None)),
                    destination_port=_text(getattr(item, "destination_port", None)),
                )
        except Exception as error:
            self._fail(region, "network_acls", error)

    # ------------------------------------------------------------------ #
    # VPC peering connections and the routes that use them
    # ------------------------------------------------------------------ #
    def _list_vpc_peerings(self, regional_client):
        """List VPC peering connections."""
        region = getattr(regional_client, "region", "unknown")
        logger.info(f"VPC - Listing VPC Peerings in {region}...")
        try:
            from huaweicloudsdkvpc.v2 import ListVpcPeeringsRequest

            for item in self._collect(
                regional_client.list_vpc_peerings,
                lambda marker: ListVpcPeeringsRequest(limit=PAGE_SIZE, marker=marker),
                "peerings",
            ):
                requester = getattr(item, "request_vpc_info", None)
                accepter = getattr(item, "accept_vpc_info", None)
                self.peerings[_text(item.id)] = VpcPeering(
                    id=_text(item.id),
                    name=_text(getattr(item, "name", None)) or _text(item.id),
                    region=region,
                    status=_text(getattr(item, "status", None)).upper(),
                    request_vpc_id=_text(getattr(requester, "vpc_id", None)),
                    request_tenant_id=_text(getattr(requester, "tenant_id", None)),
                    accept_vpc_id=_text(getattr(accepter, "vpc_id", None)),
                    accept_tenant_id=_text(getattr(accepter, "tenant_id", None)),
                )
        except Exception as error:
            self._fail(region, "vpc_peerings", error)

    def _list_peering_routes(self, regional_client):
        """Routes whose next hop is a peering connection (route tables and VPC routes)."""
        region = getattr(regional_client, "region", "unknown")
        logger.info(f"VPC - Listing Peering Routes in {region}...")
        seen: Set[Tuple[str, str, str]] = set()
        try:
            from huaweicloudsdkvpc.v2 import ListRouteTablesRequest, ShowRouteTableRequest

            tables = self._collect(
                regional_client.list_route_tables,
                lambda marker: ListRouteTablesRequest(limit=PAGE_SIZE, marker=marker),
                "routetables",
            )
            for listed in tables:
                # The list call does not return routes; every table is read in full.
                response = self._call_with_retries(
                    regional_client.show_route_table, ShowRouteTableRequest(routetable_id=_text(listed.id))
                )
                table = getattr(response, "routetable", None) if response else None
                for route in getattr(table, "routes", None) or []:
                    if _text(getattr(route, "type", None)).lower() != "peering":
                        continue
                    self._add_peering_route(
                        seen, region, _text(getattr(table, "vpc_id", None)) or _text(getattr(listed, "vpc_id", None)),
                        _text(getattr(route, "destination", None)), _text(getattr(route, "nexthop", None)),
                        f"route table {_text(getattr(table, 'name', None)) or _text(listed.id)}",
                    )
        except Exception as error:
            self._fail(region, "peering_routes", error)
            return
        try:
            from huaweicloudsdkvpc.v2 import ListVpcRoutesRequest

            for route in self._collect(
                regional_client.list_vpc_routes,
                lambda marker: ListVpcRoutesRequest(limit=PAGE_SIZE, marker=marker, type="peering"),
                "routes",
            ):
                self._add_peering_route(
                    seen, region, _text(getattr(route, "vpc_id", None)),
                    _text(getattr(route, "destination", None)), _text(getattr(route, "nexthop", None)),
                    "VPC route",
                )
        except Exception as error:
            self._fail(region, "peering_routes", error)

    def _add_peering_route(self, seen, region, vpc_id, destination, peering_id, source):
        key = (vpc_id, destination, peering_id)
        if destination and peering_id and key not in seen:
            seen.add(key)
            self.peering_routes.append(
                PeeringRoute(
                    region=region, vpc_id=vpc_id, destination=destination,
                    peering_id=peering_id, source=source,
                )
            )

    # ------------------------------------------------------------------ #
    # Security group tags
    # ------------------------------------------------------------------ #
    def _list_security_group_tags(self, regional_client):
        """Tags of every security group (one filter call, 500 groups per page)."""
        region = getattr(regional_client, "region", "unknown")
        logger.info(f"VPC - Listing Security Group Tags in {region}...")
        try:
            from huaweicloudsdkvpc.v2 import (
                ListSecurityGroupsByTagsRequest,
                ListSecurityGroupsByTagsRequestBody,
            )

            offset = 0
            for _ in range(MAX_PAGES):
                body = ListSecurityGroupsByTagsRequestBody(
                    action="filter", limit=PAGE_SIZE, offset=offset, tags=[]
                )
                response = self._call_with_retries(
                    regional_client.list_security_groups_by_tags,
                    ListSecurityGroupsByTagsRequest(body=body),
                )
                resources = getattr(response, "resources", None) if response else None
                resources = list(resources) if isinstance(resources, (list, tuple)) else []
                for resource in resources:
                    tags = {
                        _text(getattr(t, "key", None)): _text(getattr(t, "value", None))
                        for t in (getattr(resource, "tags", None) or [])
                        if _text(getattr(t, "key", None))
                    }
                    self.security_group_tags[_text(resource.resource_id)] = tags
                offset += len(resources)
                total = getattr(response, "total_count", None) if response else None
                if not resources or (isinstance(total, int) and offset >= total):
                    break
        except Exception as error:
            self._fail(region, "security_group_tags", error)


def _text(value) -> str:
    """Return value only if it is a string (SDK fields can be None or absent)."""
    return value if isinstance(value, str) else ""


class VPCs(HuaweiCloudBaseModel):
    """VPC model."""

    id: str
    name: str
    region: str
    cidr: str
    status: str = ""
    description: str = ""
    created_at: Optional[str] = None


class SecurityGroupRule(HuaweiCloudBaseModel):
    """Security Group Rule model."""

    id: str
    direction: str
    action: str = "allow"
    protocol: str
    ethertype: str
    port_range_min: Optional[int] = None
    port_range_max: Optional[int] = None
    remote_ip_prefix: str = ""
    remote_group_id: str = ""
    remote_address_group_id: str = ""
    description: str = ""


class SecurityGroups(HuaweiCloudBaseModel):
    """Security Group model."""

    id: str
    name: str
    region: str
    vpc_id: str = ""
    description: str = ""
    rules: List[SecurityGroupRule] = []


# Names Huawei Cloud uses for the auto-created default security group. It is
# "default" on China/International and "Sys-default" on Europe.
DEFAULT_SECURITY_GROUP_NAMES = ("default", "Sys-default")

# Ports flagged as sensitive when open from the internet.
SENSITIVE_PORTS = frozenset({22, 3389, 3306, 6379, 27017})


def rule_source_is_open(rule: SecurityGroupRule) -> bool:
    """True when a rule allows traffic from any source.

    Huawei Cloud represents "any source" in two ways: an explicit ``0.0.0.0/0``
    (or ``::/0``) in ``remote_ip_prefix``, or leaving both ``remote_ip_prefix``
    and both group identifiers empty. Rules that reference a security group or
    address group are NOT open even when ``remote_ip_prefix`` is empty.
    """
    if rule.remote_ip_prefix in ("0.0.0.0/0", "::/0"):
        return True
    return (
        not rule.remote_ip_prefix
        and not rule.remote_group_id
        and not rule.remote_address_group_id
    )


def rule_covers_all_ports(rule: SecurityGroupRule) -> bool:
    """True when a rule effectively opens every TCP/UDP port.

    Huawei encodes "all ports" as both port_range_min and port_range_max being
    None. A range that spans the full 1-65535 window is equivalent.
    """
    if rule.port_range_min is None and rule.port_range_max is None:
        return True
    return rule.port_range_min == 1 and rule.port_range_max == 65535


def rule_covers_port(rule: SecurityGroupRule, port: int) -> bool:
    """True when the port is inside the rule's port range (all-ports included)."""
    if rule_covers_all_ports(rule):
        return True
    if rule.port_range_min is None:
        return False
    upper = (
        rule.port_range_max if rule.port_range_max is not None else rule.port_range_min
    )
    return rule.port_range_min <= port <= upper


# --------------------------------------------------------------------------- #
# Models and logic used by the flow log, network ACL, peering and tag checks
# --------------------------------------------------------------------------- #
class Subnet(HuaweiCloudBaseModel):
    """Subnet model (only what the flow log check needs)."""

    id: str
    name: str
    region: str
    vpc_id: str = ""
    cidr: str = ""
    neutron_network_id: str = ""


class FlowLog(HuaweiCloudBaseModel):
    """VPC flow log model."""

    id: str
    name: str
    region: str
    resource_type: str = ""  # vpc, network (a subnet) or port
    resource_id: str = ""
    traffic_type: str = ""  # all, accept or reject
    status: str = ""  # ACTIVE, DOWN or ERROR
    admin_state: bool = False
    log_group_id: str = ""
    log_topic_id: str = ""

    @property
    def is_enabled(self) -> bool:
        """Switched on (admin state) and working (status ACTIVE)."""
        return self.admin_state and self.status == "ACTIVE"


class NetworkAclRule(HuaweiCloudBaseModel):
    """Network ACL rule model."""

    id: str
    name: str
    action: str = ""  # allow or deny
    protocol: str = ""  # tcp, udp, icmp..., empty means any protocol
    ip_version: int = 4
    enabled: bool = True
    source_ip_address: str = ""  # empty means any address
    destination_port: str = ""  # empty means all ports

    @property
    def source_is_open(self) -> bool:
        """Applies to every source address (empty, 0.0.0.0/0 or ::/0)."""
        source = self.source_ip_address.strip()
        if not source:
            return True
        try:
            return ipaddress.ip_network(source, strict=False).prefixlen == 0
        except ValueError:
            return False

    def matches_tcp_port(self, port: int) -> bool:
        """The rule covers TCP traffic to this destination port."""
        if self.protocol not in ("", "any", "tcp", "6"):
            return False
        if self.protocol in ("", "any"):
            return True
        ranges = parse_port_ranges(self.destination_port)
        return ranges is None or any(low <= port <= high for low, high in ranges)


class NetworkAclPolicy(HuaweiCloudBaseModel):
    """Network ACL policy: an ordered list of rule ids."""

    id: str
    name: str
    rule_ids: List[str] = []


class NetworkAclGroup(HuaweiCloudBaseModel):
    """Network ACL (firewall group) model."""

    id: str
    name: str
    region: str
    admin_state_up: bool = False
    status: str = ""
    ingress_policy_id: str = ""
    egress_policy_id: str = ""
    port_ids: List[str] = []

    @property
    def is_in_use(self) -> bool:
        """Switched on and bound to at least one subnet."""
        return self.admin_state_up and bool(self.port_ids)


class VpcPeering(HuaweiCloudBaseModel):
    """VPC peering connection model."""

    id: str
    name: str
    region: str
    status: str = ""
    request_vpc_id: str = ""
    request_tenant_id: str = ""
    accept_vpc_id: str = ""
    accept_tenant_id: str = ""

    @property
    def is_cross_tenant(self) -> bool:
        return bool(
            self.request_tenant_id
            and self.accept_tenant_id
            and self.request_tenant_id != self.accept_tenant_id
        )


class PeeringRoute(HuaweiCloudBaseModel):
    """A route whose next hop is a peering connection."""

    region: str
    vpc_id: str = ""
    destination: str
    peering_id: str
    source: str = ""


def parse_port_ranges(spec: str) -> Optional[List[Tuple[int, int]]]:
    """Parse "22", "20-25" or "22,3389". An empty spec means all ports (returns None)."""
    spec = (spec or "").strip()
    if not spec:
        return None
    ranges: List[Tuple[int, int]] = []
    for part in spec.replace(";", ",").split(","):
        part = part.strip().replace(":", "-")
        if not part:
            continue
        low, _, high = part.partition("-")
        try:
            ranges.append((int(low), int(high) if high else int(low)))
        except ValueError:
            continue
    return ranges


def expand_ports(values: list) -> List[int]:
    """Turn a list of ports and "start-end" ranges into sorted port numbers (1-65535)."""
    ports: Set[int] = set()
    for value in values:
        for low, high in parse_port_ranges(str(value)) or []:
            ports.update(range(max(low, 1), min(high, 65535) + 1))
    return sorted(ports)


def acl_exposed_ports(
    client: "VPC", group: NetworkAclGroup, ports: List[int]
) -> Dict[int, NetworkAclRule]:
    """Ports that an inbound network ACL allows from every source address.

    The ACL's inbound rules are read in order and the first enabled rule that covers the
    port and applies to every source decides: ALLOW exposes the port, DENY protects it. A
    rule that applies only to some sources does not decide for traffic from everywhere, and
    a port that no rule decides is denied (network ACLs deny by default).
    """
    policy = client.acl_policies.get(group.ingress_policy_id)
    if policy is None:
        return {}
    rules = [client.acl_rules[r] for r in policy.rule_ids if r in client.acl_rules]
    exposed: Dict[int, NetworkAclRule] = {}
    for port in ports:
        for rule in rules:
            if not rule.enabled or not rule.source_is_open or not rule.matches_tcp_port(port):
                continue
            if rule.action == "allow":
                exposed[port] = rule
            break
    return exposed


def route_is_broad(destination: str, min_prefix_length: int) -> bool:
    """A default route, or an IPv4 route less specific than min_prefix_length."""
    try:
        network = ipaddress.ip_network(destination.strip(), strict=False)
    except ValueError:
        return False
    if network.prefixlen == 0:
        return True
    return network.version == 4 and network.prefixlen < min_prefix_length
