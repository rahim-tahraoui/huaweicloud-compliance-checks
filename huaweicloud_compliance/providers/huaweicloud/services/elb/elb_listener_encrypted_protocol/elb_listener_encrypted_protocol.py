from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_client import elb_client

DEFAULT_PROTOCOLS = ("HTTPS", "TERMINATED_HTTPS", "TLS", "QUIC")
CONFIG_PROTOCOLS = "elb_listener_encrypted_protocols"


class elb_listener_encrypted_protocol(Check):
    """Check if ELB listeners use an encrypted protocol.

    HTTP listeners that redirect to an HTTPS listener also pass. The protocols
    accepted as encrypted can be changed with `elb_listener_encrypted_protocols`
    in the audit config.
    """

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []

        configured = (elb_client.audit_config or {}).get(CONFIG_PROTOCOLS)
        if isinstance(configured, (list, tuple, set)) and configured and all(isinstance(p, str) and p for p in configured):
            allowed = {p.upper() for p in configured}
        else:
            allowed = set(DEFAULT_PROTOCOLS)

        for listener in elb_client.listeners:
            # Listeners of gateway load balancers (protocol IP) forward raw traffic.
            if listener.protocol == "IP":
                continue
            report = CheckReportHuaweiCloud(metadata=self.metadata(), resource=listener)
            report.region = listener.region
            report.resource_id = listener.id
            report.resource_arn = f"huaweicloud:elb:{listener.region}:{elb_client.audited_account}:listener/{listener.id}"
            label = f"ELB listener {listener.name} ({listener.id}) on port {listener.protocol_port}"
            protocol = listener.protocol.upper()
            if protocol in allowed:
                report.status = "PASS"
                report.status_extended = f"{label} uses the encrypted protocol {protocol}."
            elif listener.redirects_to_https:
                report.status = "PASS"
                report.status_extended = f"{label} uses {protocol} but redirects to an HTTPS listener."
            else:
                report.status = "FAIL"
                report.status_extended = f"{label} uses {protocol or 'an unknown protocol'}, which is not encrypted."
            findings.append(report)

        return findings
