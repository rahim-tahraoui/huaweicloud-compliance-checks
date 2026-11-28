"""Shared helpers of the OBS checks (kept out of check discovery by the ``lib`` folder)."""

from typing import List, Tuple

from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.obs.obs_service import OBS, Bucket

Result = Tuple[str, str]


def label(bucket: Bucket) -> str:
    return f"OBS bucket {bucket.name}"


def unknown(bucket: Bucket, what: str) -> Result:
    return "MANUAL", (
        f"The {what} of {label(bucket)} could not be read. Check the OBS permissions of the "
        "scanning credentials and review it manually."
    )


def bucket_report(check: Check, client: OBS, bucket: Bucket, result: Result) -> CheckReportHuaweiCloud:
    """A finding for one bucket with the given (status, text)."""
    report = CheckReportHuaweiCloud(metadata=check.metadata(), resource=bucket)
    report.region = bucket.region
    report.resource_id = bucket.name
    report.resource_name = bucket.name
    report.resource_arn = f"huaweicloud:obs:{bucket.region}:{client.audited_account}:bucket/{bucket.name}"
    report.status, report.status_extended = result
    return report


def gap_findings(check: Check, client: OBS) -> List[CheckReportHuaweiCloud]:
    """One MANUAL finding when the bucket list could not be read (not the same as no buckets)."""
    if client.buckets_listed:
        return []
    report = CheckReportHuaweiCloud(metadata=check.metadata(), resource={"unavailable": ["buckets"]})
    report.region = client.region
    report.resource_id = f"{client.audited_account}-obs-buckets"
    report.resource_name = report.resource_id
    report.resource_arn = f"HUAWEICLOUD::OBS::{client.audited_account}:buckets"
    report.status = "MANUAL"
    report.status_extended = (
        "OBS buckets could not be listed, so they were not evaluated. Check the OBS permissions "
        "of the scanning credentials and review the buckets manually."
    )
    return [report]


def evaluate_buckets(check: Check, client: OBS, evaluate) -> List[CheckReportHuaweiCloud]:
    """One finding per bucket (in a stable order) from evaluate(bucket) -> (status, text)."""
    findings = [
        bucket_report(check, client, bucket, evaluate(bucket))
        for bucket in sorted(client.buckets, key=lambda b: (b.region, b.name))
    ]
    findings.extend(gap_findings(check, client))
    return findings
