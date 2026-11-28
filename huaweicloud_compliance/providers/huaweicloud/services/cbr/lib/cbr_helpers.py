"""Shared helpers of the CBR checks (kept out of check discovery by the ``lib`` folder)."""

import math
from typing import Dict, List, Optional, Set, Tuple

from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.cbr.cbr_service import (
    CBR,
    BackupPolicy,
    Vault,
)

WEEKDAYS = ("MO", "TU", "WE", "TH", "FR", "SA", "SU")
HOURS_PER_WEEK = 168


# --------------------------------------------------------------------------- #
# Reports
# --------------------------------------------------------------------------- #
def vault_label(vault: Vault) -> str:
    return f"CBR vault {vault.name or vault.id} ({vault.id})"


def policy_label(policy: BackupPolicy) -> str:
    return f"CBR policy {policy.name or policy.id} ({policy.id})"


def vault_report(check: Check, client: CBR, vault: Vault) -> CheckReportHuaweiCloud:
    """A finding for one vault (status is set by the caller)."""
    report = CheckReportHuaweiCloud(metadata=check.metadata(), resource=vault)
    report.region = vault.region
    report.resource_id = vault.id
    report.resource_name = vault.name or vault.id
    report.resource_arn = f"huaweicloud:cbr:{vault.region}:{client.audited_account}:vault/{vault.id}"
    return report


def policy_report(check: Check, client: CBR, policy: BackupPolicy) -> CheckReportHuaweiCloud:
    """A finding for one policy (status is set by the caller)."""
    report = CheckReportHuaweiCloud(metadata=check.metadata(), resource=policy)
    report.region = policy.region
    report.resource_id = policy.id
    report.resource_name = policy.name or policy.id
    report.resource_arn = f"huaweicloud:cbr:{policy.region}:{client.audited_account}:policy/{policy.id}"
    return report


def set_result(report: CheckReportHuaweiCloud, result: Tuple[str, str]) -> CheckReportHuaweiCloud:
    report.status, report.status_extended = result
    return report


def sorted_vaults(client: CBR, include_replication_targets: bool = True) -> List[Vault]:
    """The vaults in a stable order. Replication target vaults (protect type ``replication``)
    only receive copies and are not backed up by a policy of their own."""
    return sorted(
        (v for v in client.vaults if include_replication_targets or v.protect_type != "replication"),
        key=lambda v: (v.region, v.name, v.id),
    )


def sorted_backup_policies(client: CBR) -> List[BackupPolicy]:
    """The backup policies that can run (a policy that is switched off is skipped here: the vault
    level check cbr_vault_backup_policy_enabled reports it)."""
    return sorted(
        (p for p in client.policies if p.operation_type == "backup" and p.enabled is not False),
        key=lambda p: (p.region, p.name, p.id),
    )


def _gap_report(check: Check, client: CBR, regions: List[str], what: str, kind: str) -> List[CheckReportHuaweiCloud]:
    if not regions:
        return []
    report = CheckReportHuaweiCloud(metadata=check.metadata(), resource={"unavailable": regions})
    report.region = regions[0]
    report.resource_id = f"{client.audited_account}-cbr-{kind}"
    report.resource_name = report.resource_id
    report.resource_arn = f"HUAWEICLOUD::CBR::{client.audited_account}:{kind}"
    report.status = "MANUAL"
    report.status_extended = (
        f"CBR {what} could not be listed in {', '.join(regions)}, so they were not evaluated. "
        "Check the CBR permissions of the scanning credentials and review these regions manually."
    )
    return [report]


def vault_gap_findings(check: Check, client: CBR) -> List[CheckReportHuaweiCloud]:
    """One MANUAL finding when the vaults of some regions could not be listed (a partial scan must
    not look clean)."""
    return _gap_report(check, client, client.unreadable_regions(), "vaults", "vaults")


def policy_gap_findings(check: Check, client: CBR) -> List[CheckReportHuaweiCloud]:
    """One MANUAL finding when the policies of some regions could not be listed."""
    return _gap_report(check, client, sorted(client.policy_regions_unreadable()), "policies", "policies")


# --------------------------------------------------------------------------- #
# Backup schedule (RRULE subset used by CBR: FREQ=DAILY|WEEKLY, INTERVAL, BYDAY, BYHOUR, BYMINUTE)
# --------------------------------------------------------------------------- #
def _parts(rule: str) -> Dict[str, str]:
    result = {}
    for part in (rule or "").split(";"):
        if "=" in part:
            key, value = part.split("=", 1)
            result[key.strip().upper()] = value.strip()
    return result


def _hours(parts: Dict[str, str]) -> Optional[List[int]]:
    raw = parts.get("BYHOUR")
    if not raw:
        return [0]
    try:
        hours = sorted({int(h) for h in raw.split(",")})
    except ValueError:
        return None
    return hours if hours and all(0 <= h <= 23 for h in hours) else None


def _interval(parts: Dict[str, str]) -> Optional[int]:
    raw = parts.get("INTERVAL", "1")
    return int(raw) if raw.isdigit() and int(raw) >= 1 else None


def _points(rule: str) -> Optional[Tuple[int, List[int]]]:
    """(cycle length in hours, run times in hours inside one cycle) of one schedule rule,
    or None when the rule is not a DAILY / WEEKLY rule this module understands."""
    parts = _parts(rule)
    freq = parts.get("FREQ", "").upper()
    hours, interval = _hours(parts), _interval(parts)
    if hours is None or interval is None:
        return None
    if freq == "DAILY":
        return 24 * interval, hours
    if freq == "WEEKLY":
        tokens = [d.strip().upper() for d in parts.get("BYDAY", "").split(",") if d.strip()]
        if any(t not in WEEKDAYS for t in tokens):
            return None
        days = sorted({WEEKDAYS.index(t) for t in tokens}) or [0]
        return HOURS_PER_WEEK * interval, [d * 24 + h for d in days for h in hours]
    return None


def _max_gap(cycle: int, points: List[int]) -> float:
    points = sorted(set(points))
    gaps = [b - a for a, b in zip(points, points[1:])]
    gaps.append(points[0] + cycle - points[-1])
    return float(max(gaps))


def max_gap_hours(patterns: List[str]) -> Optional[float]:
    """The longest time between two scheduled backups, in hours (None: the schedule cannot be told).

    One rule gives its exact longest gap. Several rules are merged exactly when every rule repeats
    within a week; otherwise the smallest longest gap of a single rule is used, which is an upper
    bound for the merged schedule.
    """
    parsed = [_points(r) for r in patterns or []]
    if not parsed or any(p is None for p in parsed):
        return None
    if len(parsed) == 1:
        return _max_gap(*parsed[0])
    if all(HOURS_PER_WEEK % cycle == 0 for cycle, _ in parsed):
        merged: Set[int] = set()
        for cycle, points in parsed:
            for start in range(0, HOURS_PER_WEEK, cycle):
                merged.update(start + p for p in points)
        return _max_gap(HOURS_PER_WEEK, sorted(merged))
    return min(_max_gap(c, p) for c, p in parsed)


# --------------------------------------------------------------------------- #
# Retention
# --------------------------------------------------------------------------- #
def retention_days(policy: BackupPolicy) -> Optional[float]:
    """How long a backup of the policy is kept, in days. ``math.inf`` when it is never cleaned up;
    None when it cannot be told (cleaning by count needs a readable schedule).

    A backup is removed by the first limit it reaches, so the shortest applicable limit counts.
    """
    limits: List[float] = []
    by_age = policy.retention_days is not None and policy.retention_days != -1
    by_count = policy.max_backups is not None and policy.max_backups != -1
    layered = [
        (policy.day_backups or 0),
        (policy.week_backups or 0) * 7,
        (policy.month_backups or 0) * 30,
        (policy.year_backups or 0) * 365,
    ]
    if by_age:
        limits.append(float(policy.retention_days))
    if by_count:
        gap = max_gap_hours(policy.patterns)
        if gap is None:
            return None
        limits.append(policy.max_backups * gap / 24.0)
    if max(layered) > 0:
        limits.append(float(max(layered)))
    return min(limits) if limits else math.inf


def describe_days(days: float) -> str:
    return "forever" if math.isinf(days) else f"{days:g} day(s)"
