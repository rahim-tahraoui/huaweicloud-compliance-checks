"""Shared helpers of the WAF checks (kept out of check discovery by the ``lib`` folder)."""

from typing import Any, Callable, Dict, List, Optional, Tuple

from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.waf.waf_service import (
    WAF,
    RuleSummary,
    WafPolicy,
)


def waf_arn(client: WAF, region: str, resource_type: str, resource_id: str) -> str:
    return f"huaweicloud:waf:{region}:{client.audited_account}:{resource_type}/{resource_id}"


def new_report(
    check: Check, client: WAF, resource: Any, region: str, resource_id: str,
    resource_type: str, name: str = "",
) -> CheckReportHuaweiCloud:
    """Create a finding with region, id, name and ARN filled in (status is set by the caller)."""
    report = CheckReportHuaweiCloud(metadata=check.metadata(), resource=resource)
    report.region = region
    report.resource_id = resource_id
    report.resource_name = name or resource_id
    report.resource_arn = waf_arn(client, region, resource_type, resource_id)
    return report


def manual(report: CheckReportHuaweiCloud, message: str) -> CheckReportHuaweiCloud:
    report.status = "MANUAL"
    report.status_extended = message
    return report


def unavailable_regions(client: WAF, dataset: str) -> List[str]:
    """Regions in which the dataset could not be read."""
    return sorted(k.split(":", 1)[0] for k in client.unavailable if k.endswith(f":{dataset}"))


def manual_for_regions(
    check: Check, client: WAF, dataset: str, resource_type: str, what: str
) -> List[CheckReportHuaweiCloud]:
    """One MANUAL finding for every region where the dataset could not be read."""
    return [
        manual(
            new_report(check, client, {"unavailable": dataset}, region,
                       f"{client.audited_account}-{region}-{dataset.replace('_', '-')}", resource_type),
            f"{what} could not be evaluated in {region} because the data could not be read "
            "from the API. Check the IAM permissions of the scanning credentials and review manually.",
        )
        for region in unavailable_regions(client, dataset)
    ]


def names_text(items, limit: int = 5) -> str:
    items = sorted(set(items))
    shown = ", ".join(items[:limit])
    return shown + (f" and {len(items) - limit} more" if len(items) > limit else "")


Verdict = Tuple[str, str]  # (status, text)


def evaluate_policies(
    check: Check,
    client: WAF,
    what: str,
    needs_rules: bool,
    judge: Callable[[WafPolicy, Dict[str, RuleSummary]], Verdict],
) -> List[CheckReportHuaweiCloud]:
    """One finding per evaluated policy.

    Unused policies are skipped unless waf_evaluate_unbound_policies is true. When the
    policies (or, if needed, their rules) of a region cannot be read, that region gets one
    MANUAL finding and its policies are not judged.
    """
    findings = manual_for_regions(check, client, "policies", "policy", what)
    unreadable = set(unavailable_regions(client, "policies"))
    if needs_rules:
        findings += manual_for_regions(check, client, "rules", "policy", what)
        unreadable |= set(unavailable_regions(client, "rules"))
    for policy in sorted(client.policies.values(), key=lambda p: (p.region, p.name)):
        if policy.region in unreadable or not client.policy_is_evaluated(policy):
            continue
        report = new_report(check, client, policy, policy.region, policy.id, "policy", policy.name)
        status, text = judge(policy, client.rule_summaries.get(policy.id, {}))
        report.status, report.status_extended = status, text
        findings.append(report)
    return findings


def enabled_rules(summaries: Dict[str, RuleSummary], rule_type: str) -> int:
    summary: Optional[RuleSummary] = summaries.get(rule_type)
    return summary.enabled if summary else 0
