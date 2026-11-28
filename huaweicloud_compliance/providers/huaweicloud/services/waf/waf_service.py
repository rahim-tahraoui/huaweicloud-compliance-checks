import ipaddress
import re
from typing import Any, Callable, Dict, List, Optional, Set

from huaweicloud_compliance.config.config import load_service_audit_config
from huaweicloud_compliance.lib.logger import logger
from huaweicloud_compliance.providers.huaweicloud.lib.service.service import HuaweiCloudService
from huaweicloud_compliance.providers.huaweicloud.models import HuaweiCloudBaseModel

PAGE_SIZE = 100  # WAF list calls accept 1-100 per page
MAX_PAGES = 1000  # safety stop for a misbehaving paginated API
ALL_PROJECTS = "all_granted_eps"  # lets list calls return every enterprise project

# Rule types and the API call that lists them. Each maps to the policy switch of the same name.
RULE_TYPES = ("cc", "custom", "whiteblackip", "geoip", "antileakage", "privacy")
RULE_LIST_CALLS = {
    "cc": ("list_cc_rules", "ListCcRulesRequest"),
    "custom": ("list_custom_rules", "ListCustomRulesRequest"),
    "whiteblackip": ("list_whiteblackip_rule", "ListWhiteblackipRuleRequest"),
    "geoip": ("list_geoip_rule", "ListGeoipRuleRequest"),
    "antileakage": ("list_antileakage_rules", "ListAntileakageRulesRequest"),
    "privacy": ("list_privacy_rule", "ListPrivacyRuleRequest"),
}

# Built-in defaults of the check inputs. They mirror config/audit_config/waf.yaml, so
# deleting a value (or the whole file) does not change how the checks behave.
WAF_CONFIG_DEFAULTS: Dict[str, Any] = {
    "waf_evaluate_unbound_policies": False,
    "waf_lts_required_streams": ["access", "attack"],
    "waf_require_domain_access": True,
    "waf_required_rule_types": list(RULE_TYPES),
    "waf_min_rule_types_configured": 1,
    "waf_cc_accept_log_only": False,
    "waf_alarm_notice_classes": [],
    "waf_min_tls_version": "1.2",
    "waf_origin_require_waf_ips_allowed": True,
}


def _text(value) -> str:
    """Return value only if it is a string (SDK fields can be None or absent)."""
    return value if isinstance(value, str) else ""


def _int(value, default: int = 0) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else default


def _list(value) -> list:
    return list(value) if isinstance(value, (list, tuple)) else []


def parse_tls_version(value) -> Optional[float]:
    """Read a TLS version such as "TLS v1.2", "TLSv1.2" or 1.2 as the number 1.2."""
    match = re.search(r"(\d+(?:\.\d+)?)", str(value)) if value is not None else None
    return float(match.group(1)) if match else None


class WAF(HuaweiCloudService):
    """
    WAF (Web Application Firewall) service class for Huawei Cloud.

    Collects, for every region, the dedicated WAF instances, the protected domains
    (cloud mode and dedicated mode) with their TLS and certificate settings, the
    protection policies with the rules of each rule type, the full-logging (LTS)
    configuration, the alarm notifications, the certificates and the WAF
    back-to-origin IP addresses.

    A dataset that cannot be read in a region is listed in ``self.unavailable``
    (as ``"<region>:<dataset>"``) so checks report MANUAL for it instead of a
    misleading PASS or FAIL.
    """

    def __init__(self, provider):
        super().__init__(__class__.__name__, provider)

        # WAF parameters live in config/audit_config/waf.yaml. Values the user passed
        # through the normal config file (--config-file) take precedence over that file.
        user_config = self.audit_config if isinstance(self.audit_config, dict) else {}
        self.audit_config = {**load_service_audit_config("huaweicloud", "waf"), **user_config}

        self.instances: List[WAFInstance] = []
        self.hosts: Dict[str, WafHost] = {}
        self.policies: Dict[str, WafPolicy] = {}
        # policy id -> rule type -> summary of the rules of that type
        self.rule_summaries: Dict[str, Dict[str, RuleSummary]] = {}
        # "<region>:<enterprise project id>" -> full logging (LTS) configuration
        self.lts_configs: Dict[str, LtsConfig] = {}
        self.notice_configs: List[NoticeConfig] = []
        self.certificates: Dict[str, WafCertificate] = {}
        self.source_ips: Dict[str, List[str]] = {}  # region -> WAF back-to-origin IPs
        self.unavailable: Set[str] = set()

        self.__threading_call__(self._list_instances)
        self.__threading_call__(self._load_region)

    # ------------------------------------------------------------------ #
    # Check inputs (config/audit_config/waf.yaml)
    # ------------------------------------------------------------------ #
    def config_value(self, name: str):
        config = self.audit_config if isinstance(self.audit_config, dict) else {}
        return config.get(name, WAF_CONFIG_DEFAULTS.get(name))

    def config_bool(self, name: str) -> bool:
        value = self.config_value(name)
        return value if isinstance(value, bool) else bool(WAF_CONFIG_DEFAULTS[name])

    def config_int(self, name: str, minimum: int, maximum: int) -> int:
        value = self.config_value(name)
        ok = isinstance(value, (int, float)) and not isinstance(value, bool) and minimum <= value <= maximum
        return int(value if ok else WAF_CONFIG_DEFAULTS[name])

    def config_list(self, name: str) -> List[str]:
        value = self.config_value(name)
        if isinstance(value, str):
            value = [value]
        if not isinstance(value, (list, tuple)):
            value = WAF_CONFIG_DEFAULTS[name]
        return [str(item).strip() for item in value if str(item).strip()]

    def config_tls_version(self) -> float:
        parsed = parse_tls_version(self.config_value("waf_min_tls_version"))
        return parsed if parsed in (1.0, 1.1, 1.2, 1.3) else float(WAF_CONFIG_DEFAULTS["waf_min_tls_version"])

    def is_unavailable(self, region: str, dataset: str) -> bool:
        return f"{region}:{dataset}" in self.unavailable

    def _fail(self, region: str, dataset: str, error: Exception) -> None:
        self.unavailable.add(f"{region}:{dataset}")
        logger.error(
            f"WAF - {region} {dataset} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
        )

    def _collect_pages(
        self, call: Callable, build_request: Callable[[int], Any], items_attr: str
    ) -> list:
        """Collect every item of a page/pagesize API.

        Paging stops when a page adds nothing new (which also protects against an API that
        ignores the page number) or when the reported total has been reached.
        """
        collected: list = []
        seen: Set[str] = set()
        for page in range(1, MAX_PAGES + 1):
            response = self._call_with_retries(call, build_request(page))
            items = _list(getattr(response, items_attr, None)) if response else []
            new = []
            for item in items:
                key = _text(getattr(item, "id", None)) or str(id(item))
                if key not in seen:
                    seen.add(key)
                    new.append(item)
            collected.extend(new)
            total = getattr(response, "total", None) if response else None
            if not new or (isinstance(total, int) and len(collected) >= total):
                break
        return collected

    # ------------------------------------------------------------------ #
    # Dedicated instances (unchanged)
    # ------------------------------------------------------------------ #
    def _list_instances(self, regional_client):
        """List all WAF dedicated instances across regions."""
        region = getattr(regional_client, "region", "unknown")
        logger.info(f"WAF - Listing Instances in {region}...")

        try:
            from huaweicloudsdkwaf.v1 import ListInstanceRequest

            request = ListInstanceRequest()
            response = self._call_with_retries(regional_client.list_instance, request)

            if response and response.items:
                for inst_data in response.items:
                    name = (
                        getattr(inst_data, "instancename", "")
                        or getattr(inst_data, "instance_name", "")
                        or ""
                    )
                    self.instances.append(
                        WAFInstance(
                            id=getattr(inst_data, "id", "") or "",
                            name=name,
                            status=getattr(inst_data, "status", 0) or 0,
                            region=region,
                        )
                    )

        except Exception as error:
            logger.error(
                f"{region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    # ------------------------------------------------------------------ #
    # Everything else, region by region (later datasets need the earlier ones)
    # ------------------------------------------------------------------ #
    def _load_region(self, regional_client):
        region = getattr(regional_client, "region", "unknown")
        self._list_hosts(regional_client, region)
        self._list_policies(regional_client, region)
        self._list_rules(regional_client, region)
        self._get_lts_configs(regional_client, region)
        self._list_notice_configs(regional_client, region)
        self._list_certificates(regional_client, region)
        self._get_source_ips(regional_client, region)

    def _list_hosts(self, regional_client, region: str):
        """Domains protected in cloud mode and in dedicated mode, with their details."""
        logger.info(f"WAF - Listing Domains in {region}...")
        try:
            from huaweicloudsdkwaf.v1 import ListHostRequest, ListPremiumHostRequest

            listed = [
                ("cloud", item)
                for item in self._collect_pages(
                    regional_client.list_host,
                    lambda page: ListHostRequest(
                        enterprise_project_id=ALL_PROJECTS, page=page, pagesize=PAGE_SIZE),
                    "items",
                )
            ] + [
                ("premium", item)
                for item in self._collect_pages(
                    regional_client.list_premium_host,
                    lambda page: ListPremiumHostRequest(
                        enterprise_project_id=ALL_PROJECTS, page=str(page), pagesize=str(PAGE_SIZE)),
                    "items",
                )
            ]
        except Exception as error:
            self._fail(region, "hosts", error)
            return
        for mode, item in listed:
            host_id = _text(getattr(item, "id", None)) or _text(getattr(item, "hostid", None))
            if not host_id:
                continue
            self.hosts[host_id] = WafHost(
                id=host_id,
                hostname=_text(getattr(item, "hostname", None)) or host_id,
                region=region,
                mode=mode,
                policy_id=_text(getattr(item, "policyid", None)),
                protect_status=_int(getattr(item, "protect_status", None), 0),
                access_status=_int(getattr(item, "access_status", None), 0),
                enterprise_project_id=_text(getattr(item, "enterprise_project_id", None)) or "0",
                origins=[
                    WafOrigin(
                        address=_text(getattr(s, "address", None)),
                        port=_int(getattr(s, "port", None), 0),
                        front_protocol=_text(getattr(s, "front_protocol", None)).upper(),
                        back_protocol=_text(getattr(s, "back_protocol", None)).upper(),
                    )
                    for s in _list(getattr(item, "server", None))
                ],
            )
        hosts = [h for h in self.hosts.values() if h.region == region]
        self.__threading_call__(lambda h, rc=regional_client: self._load_host_details(rc, h), hosts)

    def _load_host_details(self, regional_client, host: "WafHost"):
        """TLS version, protocol and certificate of one domain (the list does not return them)."""
        try:
            if host.mode == "cloud":
                from huaweicloudsdkwaf.v1 import ShowHostRequest

                response = self._call_with_retries(
                    regional_client.show_host,
                    ShowHostRequest(instance_id=host.id, enterprise_project_id=host.enterprise_project_id),
                )
            else:
                from huaweicloudsdkwaf.v1 import ShowPremiumHostRequest

                response = self._call_with_retries(
                    regional_client.show_premium_host,
                    ShowPremiumHostRequest(host_id=host.id, enterprise_project_id=host.enterprise_project_id),
                )
            if response is None:
                return
            host.protocol = _text(getattr(response, "protocol", None)).upper()
            host.tls = _text(getattr(response, "tls", None))
            host.certificate_id = _text(getattr(response, "certificateid", None))
            if not host.origins:
                host.origins = [
                    WafOrigin(
                        address=_text(getattr(s, "address", None)),
                        port=_int(getattr(s, "port", None), 0),
                        front_protocol=_text(getattr(s, "front_protocol", None)).upper(),
                        back_protocol=_text(getattr(s, "back_protocol", None)).upper(),
                    )
                    for s in _list(getattr(response, "server", None))
                ]
            host.details_loaded = True
        except Exception as error:
            logger.error(f"WAF - {host.region} domain {host.id} details -- {error.__class__.__name__}: {error}")

    def _list_policies(self, regional_client, region: str):
        """Protection policies and the domains bound to them."""
        logger.info(f"WAF - Listing Policies in {region}...")
        try:
            from huaweicloudsdkwaf.v1 import ListPolicyRequest

            for item in self._collect_pages(
                regional_client.list_policy,
                lambda page: ListPolicyRequest(
                    enterprise_project_id=ALL_PROJECTS, page=page, pagesize=PAGE_SIZE),
                "items",
            ):
                options = getattr(item, "options", None)
                action = getattr(item, "action", None)
                bound = {h for h in _list(getattr(item, "hosts", None)) if isinstance(h, str)}
                bound |= {
                    _text(getattr(b, "id", None)) for b in _list(getattr(item, "bind_host", None))
                    if _text(getattr(b, "id", None))
                }
                self.policies[_text(item.id)] = WafPolicy(
                    id=_text(item.id),
                    name=_text(getattr(item, "name", None)) or _text(item.id),
                    region=region,
                    level=_int(getattr(item, "level", None), 0),
                    action_category=_text(getattr(action, "category", None)).lower(),
                    options={
                        key: getattr(options, key, None) is True
                        for key in (
                            "webattack", "cc", "custom", "whiteblackip", "geoip", "antileakage",
                            "privacy", "antitamper", "anticrawler",
                        )
                    },
                    bound_host_ids=sorted(bound),
                )
        except Exception as error:
            self._fail(region, "policies", error)

    def _list_rules(self, regional_client, region: str):
        """How many rules of each type every policy has, and how many are enabled."""
        policies = [p for p in self.policies.values() if p.region == region]
        if not policies:
            return
        logger.info(f"WAF - Listing Protection Rules in {region}...")
        for policy in policies:
            summaries: Dict[str, RuleSummary] = {}
            try:
                import huaweicloudsdkwaf.v1 as waf_sdk

                for rule_type, (method, request_name) in RULE_LIST_CALLS.items():
                    request_class = getattr(waf_sdk, request_name)
                    items = self._collect_pages(
                        getattr(regional_client, method),
                        lambda page, rc=request_class: rc(
                            enterprise_project_id=ALL_PROJECTS, policy_id=policy.id,
                            page=page, pagesize=PAGE_SIZE),
                        "items",
                    )
                    enabled = [i for i in items if getattr(i, "status", None) == 1]
                    non_log = [
                        i for i in enabled
                        if _text(getattr(getattr(i, "action", None), "category", None)).lower() != "log"
                    ]
                    summaries[rule_type] = RuleSummary(
                        total=len(items), enabled=len(enabled), enabled_not_log_only=len(non_log))
            except Exception as error:
                self._fail(region, "rules", error)
                return
            self.rule_summaries[policy.id] = summaries

    def _get_lts_configs(self, regional_client, region: str):
        """Full logging (LTS) of every enterprise project that has domains."""
        projects = sorted({h.enterprise_project_id for h in self.hosts.values() if h.region == region})
        if not projects:
            return
        logger.info(f"WAF - Getting LTS Configuration in {region}...")
        try:
            from huaweicloudsdkwaf.v1 import ShowLtsInfoConfigRequest

            for project in projects:
                response = self._call_with_retries(
                    regional_client.show_lts_info_config,
                    ShowLtsInfoConfigRequest(enterprise_project_id=project),
                )
                ids = getattr(response, "lts_id_info", None)
                self.lts_configs[f"{region}:{project}"] = LtsConfig(
                    region=region,
                    enterprise_project_id=project,
                    enabled=getattr(response, "enabled", None) is True,
                    group_id=_text(getattr(ids, "lts_group_id", None)),
                    access_stream_id=_text(getattr(ids, "lts_access_stream_id", None)),
                    attack_stream_id=_text(getattr(ids, "lts_attack_stream_id", None)),
                )
        except Exception as error:
            self._fail(region, "lts", error)

    def _list_notice_configs(self, regional_client, region: str):
        """Alarm notifications."""
        logger.info(f"WAF - Listing Alarm Notifications in {region}...")
        try:
            from huaweicloudsdkwaf.v1 import ListNoticeConfigsRequest

            response = self._call_with_retries(
                regional_client.list_notice_configs,
                ListNoticeConfigsRequest(enterprise_project_id=ALL_PROJECTS),
            )
            for item in _list(getattr(response, "items", None)) if response else []:
                self.notice_configs.append(
                    NoticeConfig(
                        id=_text(getattr(item, "id", None)),
                        name=_text(getattr(item, "name", None)),
                        region=region,
                        enabled=getattr(item, "enabled", None) is True,
                        topic_urn=_text(getattr(item, "topic_urn", None)),
                        notice_class=_text(getattr(item, "notice_class", None)),
                        threat=[t for t in _list(getattr(item, "threat", None)) if isinstance(t, str)],
                    )
                )
        except Exception as error:
            self._fail(region, "notice_configs", error)

    def _list_certificates(self, regional_client, region: str):
        """Certificates uploaded to WAF and certificates managed in CCM (formerly SCM).

        The certificate list has no field for the source. ``query_scm`` decides whether
        CCM certificates are part of the answer, so a certificate that only appears when
        ``query_scm`` is true is managed in CCM. ``host`` selects certificates by whether
        a domain uses them, so both values are read and combined.
        """
        logger.info(f"WAF - Listing Certificates in {region}...")
        try:
            from huaweicloudsdkwaf.v1 import ListCertificatesRequest

            def read(query_scm: bool) -> Dict[str, Any]:
                found: Dict[str, Any] = {}
                for bound in (True, False):
                    for item in self._collect_pages(
                        regional_client.list_certificates,
                        lambda page, b=bound, q=query_scm: ListCertificatesRequest(
                            enterprise_project_id=ALL_PROJECTS, page=page, pagesize=PAGE_SIZE,
                            host=b, query_scm=q),
                        "items",
                    ):
                        found[_text(item.id)] = item
                return found

            waf_only = read(False)
            with_ccm = read(True)
            for cert_id, item in with_ccm.items():
                self.certificates[cert_id] = WafCertificate(
                    id=cert_id,
                    name=_text(getattr(item, "name", None)),
                    region=region,
                    expire_time=_int(getattr(item, "expire_time", None), 0),
                    managed_in_ccm=cert_id not in waf_only,
                )
            for cert_id, item in waf_only.items():
                self.certificates.setdefault(
                    cert_id,
                    WafCertificate(
                        id=cert_id, name=_text(getattr(item, "name", None)), region=region,
                        expire_time=_int(getattr(item, "expire_time", None), 0), managed_in_ccm=False),
                )
        except Exception as error:
            self._fail(region, "certificates", error)

    def _get_source_ips(self, regional_client, region: str):
        """The IP addresses WAF uses to reach the origin servers."""
        logger.info(f"WAF - Getting Back-to-Origin IPs in {region}...")
        try:
            from huaweicloudsdkwaf.v1 import ShowSourceIpRequest

            response = self._call_with_retries(regional_client.show_source_ip, ShowSourceIpRequest())
            ips: List[str] = []
            for item in _list(getattr(response, "source_ip", None)) if response else []:
                ips.extend(i.strip() for i in _list(getattr(item, "ips", None)) if isinstance(i, str) and i.strip())
            self.source_ips[region] = sorted(set(ips))
        except Exception as error:
            self._fail(region, "source_ips", error)

    # ------------------------------------------------------------------ #
    # Lookups used by the checks
    # ------------------------------------------------------------------ #
    def policy_is_evaluated(self, policy: "WafPolicy") -> bool:
        """Unused policies are skipped unless waf_evaluate_unbound_policies is true.

        A policy is in use when it lists a domain, or when a domain names it as its policy.
        """
        in_use = bool(policy.bound_host_ids) or any(h.policy_id == policy.id for h in self.hosts.values())
        return in_use or self.config_bool("waf_evaluate_unbound_policies")

    def regions_with_waf(self) -> List[str]:
        """Regions where WAF is in use (domains, policies or dedicated instances exist)."""
        regions = {h.region for h in self.hosts.values()} | {p.region for p in self.policies.values()}
        regions |= {i.region for i in self.instances}
        return sorted(regions)


# --------------------------------------------------------------------------- #
# Models
# --------------------------------------------------------------------------- #
class WAFInstance(HuaweiCloudBaseModel):
    """WAF Instance model."""

    id: str
    name: str
    status: int = 0
    region: str = ""


class WafOrigin(HuaweiCloudBaseModel):
    """An origin server of a protected domain."""

    address: str = ""
    port: int = 0
    front_protocol: str = ""  # protocol the client uses (HTTP or HTTPS)
    back_protocol: str = ""  # protocol WAF uses towards the origin


class WafHost(HuaweiCloudBaseModel):
    """A domain protected by WAF (cloud mode or dedicated mode)."""

    id: str
    hostname: str
    region: str
    mode: str = "cloud"  # cloud or premium (dedicated)
    policy_id: str = ""
    protect_status: int = 0  # 1 protecting, 0 paused, -1 bypass
    access_status: int = 0  # 1 connected to WAF, 0 not connected
    enterprise_project_id: str = "0"
    origins: List[WafOrigin] = []
    protocol: str = ""
    tls: str = ""
    certificate_id: str = ""
    details_loaded: bool = False

    @property
    def serves_https(self) -> bool:
        return "HTTPS" in self.protocol or any(o.front_protocol == "HTTPS" for o in self.origins)


class WafPolicy(HuaweiCloudBaseModel):
    """A protection policy."""

    id: str
    name: str
    region: str
    level: int = 0
    action_category: str = ""  # block or log (basic web protection)
    options: Dict[str, bool] = {}
    bound_host_ids: List[str] = []


class RuleSummary(HuaweiCloudBaseModel):
    """Rules of one type in one policy."""

    total: int = 0
    enabled: int = 0
    enabled_not_log_only: int = 0


class LtsConfig(HuaweiCloudBaseModel):
    """Full logging to Log Tank Service of one enterprise project."""

    region: str
    enterprise_project_id: str = "0"
    enabled: bool = False
    group_id: str = ""
    access_stream_id: str = ""
    attack_stream_id: str = ""


class NoticeConfig(HuaweiCloudBaseModel):
    """An alarm notification."""

    id: str = ""
    name: str = ""
    region: str = ""
    enabled: bool = False
    topic_urn: str = ""
    notice_class: str = ""
    threat: List[str] = []


class WafCertificate(HuaweiCloudBaseModel):
    """A certificate WAF can use."""

    id: str
    name: str = ""
    region: str = ""
    expire_time: int = 0
    managed_in_ccm: bool = False


def ip_in_networks(address: str, networks: List[str]) -> bool:
    """True when the IP address (or network) falls inside any of the networks."""
    try:
        target = ipaddress.ip_network(address.strip(), strict=False)
    except ValueError:
        return False
    for network in networks:
        try:
            net = ipaddress.ip_network(network.strip(), strict=False)
        except ValueError:
            continue
        if target.version == net.version and target.subnet_of(net):
            return True
    return False
