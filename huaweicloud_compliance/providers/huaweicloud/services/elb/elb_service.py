from typing import Any, Callable, Dict, List, Optional

from huaweicloud_compliance.config.config import load_service_audit_config
from huaweicloud_compliance.lib.logger import logger
from huaweicloud_compliance.providers.huaweicloud.lib.service.service import HuaweiCloudService
from huaweicloud_compliance.providers.huaweicloud.models import HuaweiCloudBaseModel

PAGE_SIZE = 100


class ELB(HuaweiCloudService):
    """
    ELB (Elastic Load Balancer) service class for Huawei Cloud (ELB v3 API).

    Retrieves load balancers, listeners, L7 policies, security policies,
    certificates, pools, pool members and health monitors once per region so
    that checks can join them in memory.
    """

    def __init__(self, provider):
        super().__init__(__class__.__name__, provider)

        # ELB parameters live in config/audit_config/elb.yaml. Values the user passed
        # through the normal config file (--config-file) take precedence over that file.
        user_config = self.audit_config if isinstance(self.audit_config, dict) else {}
        self.audit_config = {**load_service_audit_config("huaweicloud", "elb"), **user_config}

        self.load_balancers: List[LoadBalancer] = []
        self.listeners: List[Listener] = []
        self.certificates: List[Certificate] = []
        self.pools: List[Pool] = []
        self.members: List[Member] = []
        self.health_monitors: List[HealthMonitor] = []
        # Custom security policies, keyed by policy id -> list of TLS protocols
        self.security_policies: Dict[str, List[str]] = {}
        # Listener ids that have an L7 policy redirecting to another listener,
        # mapped to the target listener id(s).
        self._redirects: Dict[str, List[str]] = {}
        # Listener ids that have at least one enabled L7 policy of any action
        # (redirect to pool/listener/URL, fixed response). Such a listener
        # handles traffic without a default pool.
        self._policy_listener_ids: set = set()

        self.__threading_call__(self._list_load_balancers)
        self.__threading_call__(self._list_security_policies)
        self.__threading_call__(self._list_l7_policies)
        self.__threading_call__(self._list_listeners)
        self.__threading_call__(self._list_certificates)
        self.__threading_call__(self._list_health_monitors)
        self.__threading_call__(self._list_pools)
        # Members are fetched per pool, so pools must be loaded first.
        self.__threading_call__(self._list_members)
        self._resolve_redirects()

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #
    def _paginate(
        self,
        regional_client,
        method_name: str,
        request_factory: Callable[[Optional[str]], Any],
        items_attr: str,
    ) -> List[Any]:
        """Collect all items of a marker/limit paginated ELB v3 list call."""
        items: List[Any] = []
        marker: Optional[str] = None
        seen_markers = set()

        while True:
            response = self._call_with_retries(
                getattr(regional_client, method_name), request_factory(marker)
            )
            page = getattr(response, items_attr, None) if response else None
            if not isinstance(page, (list, tuple)) or not page:
                break
            items.extend(page)

            page_info = getattr(response, "page_info", None)
            next_marker = getattr(page_info, "next_marker", None)
            if (
                not isinstance(next_marker, str)
                or not next_marker
                or next_marker in seen_markers
            ):
                break
            seen_markers.add(next_marker)
            marker = next_marker

        return items

    @staticmethod
    def _ref_ids(refs) -> List[str]:
        """Extract ids from a list of SDK reference objects (e.g. MemberRef)."""
        if not isinstance(refs, (list, tuple)):
            return []
        return [ref_id for ref_id in (getattr(r, "id", None) for r in refs) if ref_id]

    @staticmethod
    def _str(value) -> str:
        """Return value only if it is a string (SDK fields can be None or absent)."""
        return value if isinstance(value, str) else ""

    @staticmethod
    def _log_error(region: str, error: Exception) -> None:
        logger.error(
            f"{region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
        )

    # ------------------------------------------------------------------ #
    # Load balancers
    # ------------------------------------------------------------------ #
    def _list_load_balancers(self, regional_client):
        """List all ELB load balancers in the region."""
        region = getattr(regional_client, "region", "unknown")
        logger.info(f"ELB - Listing Load Balancers in {region}...")

        try:
            from huaweicloudsdkelb.v3 import ListLoadBalancersRequest

            for lb_data in self._paginate(
                regional_client,
                "list_load_balancers",
                lambda marker: ListLoadBalancersRequest(limit=PAGE_SIZE, marker=marker),
                "loadbalancers",
            ):
                vip_address = getattr(lb_data, "vip_address", "") or ""

                # Public exposure is indicated by bound public IPs
                # (publicips) or EIPs (eips) on the load balancer.
                public_ip = ""
                for public_ip_info in getattr(lb_data, "publicips", None) or []:
                    address = getattr(public_ip_info, "publicip_address", "")
                    if address:
                        public_ip = address
                        break
                if not public_ip:
                    for eip_info in getattr(lb_data, "eips", None) or []:
                        address = getattr(eip_info, "eip_address", "")
                        if address:
                            public_ip = address
                            break
                if not public_ip:
                    for geip_info in getattr(lb_data, "global_eips", None) or []:
                        address = getattr(geip_info, "global_eip_address", "")
                        if address:
                            public_ip = address
                            break

                self.load_balancers.append(
                    LoadBalancer(
                        id=getattr(lb_data, "id", None) or "",
                        name=getattr(lb_data, "name", None) or "",
                        vip_address=vip_address,
                        public_ip=public_ip,
                        is_public=bool(public_ip),
                        vpc_id=getattr(lb_data, "vpc_id", None) or "",
                        deletion_protection_enable=bool(
                            getattr(lb_data, "deletion_protection_enable", False)
                        ),
                        operating_status=getattr(lb_data, "operating_status", None)
                        or "",
                        provisioning_status=getattr(
                            lb_data, "provisioning_status", None
                        )
                        or "",
                        availability_zones=[
                            az
                            for az in (
                                getattr(lb_data, "availability_zone_list", None) or []
                            )
                            if isinstance(az, str) and az
                        ],
                        waf_failure_action=self._str(
                            getattr(lb_data, "waf_failure_action", None)
                        ),
                        log_group_id=getattr(lb_data, "log_group_id", None) or "",
                        log_topic_id=getattr(lb_data, "log_topic_id", None) or "",
                        listener_ids=self._ref_ids(getattr(lb_data, "listeners", None)),
                        region=region,
                    )
                )

        except Exception as error:
            self._log_error(region, error)

    # ------------------------------------------------------------------ #
    # Security policies / L7 policies / listeners
    # ------------------------------------------------------------------ #
    def _list_security_policies(self, regional_client):
        """List custom TLS security policies (they override tls_ciphers_policy)."""
        region = getattr(regional_client, "region", "unknown")
        logger.info(f"ELB - Listing Security Policies in {region}...")

        try:
            from huaweicloudsdkelb.v3 import ListSecurityPoliciesRequest

            for policy in self._paginate(
                regional_client,
                "list_security_policies",
                lambda marker: ListSecurityPoliciesRequest(
                    limit=PAGE_SIZE, marker=marker
                ),
                "security_policies",
            ):
                policy_id = getattr(policy, "id", None)
                if policy_id:
                    self.security_policies[policy_id] = list(
                        getattr(policy, "protocols", None) or []
                    )
        except Exception as error:
            self._log_error(region, error)

    def _list_l7_policies(self, regional_client):
        """List L7 policies to detect HTTP -> HTTPS listener redirects."""
        region = getattr(regional_client, "region", "unknown")
        logger.info(f"ELB - Listing L7 Policies in {region}...")

        try:
            from huaweicloudsdkelb.v3 import ListL7PoliciesRequest

            for policy in self._paginate(
                regional_client,
                "list_l7_policies",
                lambda marker: ListL7PoliciesRequest(limit=PAGE_SIZE, marker=marker),
                "l7policies",
            ):
                if getattr(policy, "admin_state_up", True) is False:
                    continue
                source = getattr(policy, "listener_id", None)
                if source:
                    self._policy_listener_ids.add(source)
                if getattr(policy, "action", None) != "REDIRECT_TO_LISTENER":
                    continue
                target = getattr(policy, "redirect_listener_id", None)
                if source and target:
                    self._redirects.setdefault(source, []).append(target)
        except Exception as error:
            self._log_error(region, error)

    def _list_listeners(self, regional_client):
        """List all ELB listeners in the region."""
        region = getattr(regional_client, "region", "unknown")
        logger.info(f"ELB - Listing Listeners in {region}...")

        try:
            from huaweicloudsdkelb.v3 import ListListenersRequest

            for data in self._paginate(
                regional_client,
                "list_listeners",
                lambda marker: ListListenersRequest(limit=PAGE_SIZE, marker=marker),
                "listeners",
            ):
                sni_refs = getattr(data, "sni_container_refs", None)
                ipgroup = getattr(data, "ipgroup", None)
                self.listeners.append(
                    Listener(
                        id=getattr(data, "id", None) or "",
                        name=getattr(data, "name", None) or "",
                        protocol=getattr(data, "protocol", None) or "",
                        protocol_port=getattr(data, "protocol_port", None),
                        loadbalancer_ids=self._ref_ids(
                            getattr(data, "loadbalancers", None)
                        ),
                        default_pool_id=getattr(data, "default_pool_id", None) or "",
                        ipgroup_id=self._str(getattr(ipgroup, "ipgroup_id", None)),
                        ipgroup_enabled=getattr(ipgroup, "enable_ipgroup", None) is True,
                        ipgroup_type=self._str(getattr(ipgroup, "type", None)),
                        tls_ciphers_policy=getattr(data, "tls_ciphers_policy", None)
                        or "",
                        security_policy_id=getattr(data, "security_policy_id", None)
                        or "",
                        default_tls_container_ref=getattr(
                            data, "default_tls_container_ref", None
                        )
                        or "",
                        sni_container_refs=[
                            ref
                            for ref in (sni_refs if isinstance(sni_refs, list) else [])
                            if ref
                        ],
                        region=region,
                    )
                )
        except Exception as error:
            self._log_error(region, error)

    def _resolve_redirects(self):
        """Mark listeners that redirect to an HTTPS listener or have an L7 policy."""
        https_ids = {l.id for l in self.listeners if l.protocol in ("HTTPS", "TLS")}
        for listener in self.listeners:
            targets = self._redirects.get(listener.id, [])
            listener.redirects_to_https = any(t in https_ids for t in targets)
            listener.has_l7_policy = listener.id in self._policy_listener_ids

    # ------------------------------------------------------------------ #
    # Certificates
    # ------------------------------------------------------------------ #
    def _list_certificates(self, regional_client):
        """List ELB certificates (server and client CA)."""
        region = getattr(regional_client, "region", "unknown")
        logger.info(f"ELB - Listing Certificates in {region}...")

        try:
            from huaweicloudsdkelb.v3 import ListCertificatesRequest

            for data in self._paginate(
                regional_client,
                "list_certificates",
                lambda marker: ListCertificatesRequest(limit=PAGE_SIZE, marker=marker),
                "certificates",
            ):
                self.certificates.append(
                    Certificate(
                        id=getattr(data, "id", None) or "",
                        name=getattr(data, "name", None) or "",
                        type=getattr(data, "type", None) or "",
                        expire_time=getattr(data, "expire_time", None) or "",
                        source=self._str(getattr(data, "source", None)),
                        scm_certificate_id=self._str(
                            getattr(data, "scm_certificate_id", None)
                        ),
                        region=region,
                    )
                )
        except Exception as error:
            self._log_error(region, error)

    # ------------------------------------------------------------------ #
    # Health monitors, pools, members
    # ------------------------------------------------------------------ #
    def _list_health_monitors(self, regional_client):
        """List all ELB health monitors in the region."""
        region = getattr(regional_client, "region", "unknown")
        logger.info(f"ELB - Listing Health Monitors in {region}...")

        try:
            from huaweicloudsdkelb.v3 import ListHealthMonitorsRequest

            for data in self._paginate(
                regional_client,
                "list_health_monitors",
                lambda marker: ListHealthMonitorsRequest(
                    limit=PAGE_SIZE, marker=marker
                ),
                "healthmonitors",
            ):
                self.health_monitors.append(
                    HealthMonitor(
                        id=getattr(data, "id", None) or "",
                        name=getattr(data, "name", None) or "",
                        admin_state_up=getattr(data, "admin_state_up", True) is not False,
                        pool_ids=self._ref_ids(getattr(data, "pools", None)),
                        region=region,
                    )
                )
        except Exception as error:
            self._log_error(region, error)

    def _list_pools(self, regional_client):
        """List all ELB backend pools in the region."""
        region = getattr(regional_client, "region", "unknown")
        logger.info(f"ELB - Listing Pools in {region}...")

        try:
            from huaweicloudsdkelb.v3 import ListPoolsRequest

            for data in self._paginate(
                regional_client,
                "list_pools",
                lambda marker: ListPoolsRequest(limit=PAGE_SIZE, marker=marker),
                "pools",
            ):
                az_affinity = getattr(data, "az_affinity", None)
                connection_drain = getattr(data, "connection_drain", None)
                drain_enabled = getattr(connection_drain, "enable", None)
                drain_timeout = getattr(connection_drain, "timeout", None)
                self.pools.append(
                    Pool(
                        id=getattr(data, "id", None) or "",
                        name=getattr(data, "name", None) or "",
                        protocol=self._str(getattr(data, "protocol", None)),
                        az_affinity_enabled=getattr(az_affinity, "enable", None) is True,
                        az_fallback_strategy=self._str(
                            getattr(az_affinity, "az_unhealthy_fallback_strategy", None)
                        ),
                        connection_drain_enabled=(
                            drain_enabled if isinstance(drain_enabled, bool) else None
                        ),
                        connection_drain_timeout=(
                            drain_timeout if isinstance(drain_timeout, int) else None
                        ),
                        healthmonitor_id=getattr(data, "healthmonitor_id", None) or "",
                        member_ids=self._ref_ids(getattr(data, "members", None)),
                        region=region,
                    )
                )
        except Exception as error:
            self._log_error(region, error)

    def _list_members(self, regional_client):
        """List members of every pool (one call per pool that has members)."""
        region = getattr(regional_client, "region", "unknown")
        logger.info(f"ELB - Listing Pool Members in {region}...")

        try:
            from huaweicloudsdkelb.v3 import ListMembersRequest
        except Exception as error:
            self._log_error(region, error)
            return

        for pool in [p for p in self.pools if p.region == region and p.member_ids]:
            try:
                for data in self._paginate(
                    regional_client,
                    "list_members",
                    lambda marker, pool_id=pool.id: ListMembersRequest(
                        pool_id=pool_id, limit=PAGE_SIZE, marker=marker
                    ),
                    "members",
                ):
                    self.members.append(
                        Member(
                            id=getattr(data, "id", None) or "",
                            name=getattr(data, "name", None) or "",
                            pool_id=pool.id,
                            address=getattr(data, "address", None) or "",
                            protocol_port=getattr(data, "protocol_port", None),
                            operating_status=getattr(data, "operating_status", None)
                            or "",
                            region=region,
                        )
                    )
            except Exception as error:
                self._log_error(region, error)


class LoadBalancer(HuaweiCloudBaseModel):
    """ELB Load Balancer model."""

    id: str
    name: str
    vip_address: str = ""
    public_ip: str = ""
    is_public: bool = False
    vpc_id: str = ""
    deletion_protection_enable: bool = False
    operating_status: str = ""
    provisioning_status: str = ""
    log_group_id: str = ""
    log_topic_id: str = ""
    listener_ids: List[str] = []
    availability_zones: List[str] = []
    waf_failure_action: str = ""
    region: str = ""


class Listener(HuaweiCloudBaseModel):
    """ELB Listener model."""

    id: str
    name: str = ""
    protocol: str = ""
    protocol_port: Optional[int] = None
    loadbalancer_ids: List[str] = []
    default_pool_id: str = ""
    has_l7_policy: bool = False
    ipgroup_id: str = ""
    ipgroup_enabled: bool = False
    ipgroup_type: str = ""  # "white" or "black"
    tls_ciphers_policy: str = ""
    security_policy_id: str = ""
    default_tls_container_ref: str = ""
    sni_container_refs: List[str] = []
    redirects_to_https: bool = False
    region: str = ""


class Certificate(HuaweiCloudBaseModel):
    """ELB Certificate model."""

    id: str
    name: str = ""
    type: str = ""
    expire_time: str = ""
    source: str = ""  # "scm" when the certificate is managed in CCM
    scm_certificate_id: str = ""
    region: str = ""


class HealthMonitor(HuaweiCloudBaseModel):
    """ELB Health Monitor model."""

    id: str
    name: str = ""
    admin_state_up: bool = True
    pool_ids: List[str] = []
    region: str = ""


class Pool(HuaweiCloudBaseModel):
    """ELB backend Pool model."""

    id: str
    name: str = ""
    healthmonitor_id: str = ""
    member_ids: List[str] = []
    protocol: str = ""
    az_affinity_enabled: bool = False
    az_fallback_strategy: str = ""
    connection_drain_enabled: Optional[bool] = None  # None: the API did not return it
    connection_drain_timeout: Optional[int] = None
    region: str = ""


class Member(HuaweiCloudBaseModel):
    """ELB Pool Member model."""

    id: str
    name: str = ""
    pool_id: str = ""
    address: str = ""
    protocol_port: Optional[int] = None
    operating_status: str = ""
    region: str = ""
