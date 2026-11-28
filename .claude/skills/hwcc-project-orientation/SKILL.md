---
name: hwcc-project-orientation
description: Orient yourself in the Huawei Cloud Compliance Checks repository (a Prowler-derived, read-only Huawei Cloud security scanner). Use at the start of any task, or when asked where something lives, how a scan flows from CLI to finding, or what a check, service, client or metadata file is.
---

# Project orientation

## Mental model
`CLI (__main__.py)` -> loads check metadata -> imports each selected check -> the check imports `<svc>_client` ->
the client is a singleton `<Svc>(Provider.get_global_provider())` that calls the Huawei SDK in `__init__` and keeps plain
Python objects -> the check loops over those objects and returns `CheckReportHuaweiCloud` findings -> outputs (csv, json-ocsf, html, sarif, CIS table).

## Where things live
| Need | Path |
|---|---|
| CLI entry, flow | `huaweicloud_compliance/__main__.py`, `lib/cli/parser.py` |
| Check base class, metadata model, report class | `huaweicloud_compliance/lib/check/models.py` |
| Check discovery | `lib/check/checks_loader.py`, `lib/check/utils.py` |
| Provider, credentials, regions, SDK mapping | `providers/huaweicloud/huaweicloud_provider.py`, `providers/huaweicloud/config.py` |
| Base service (threads, retries, regional clients) | `providers/huaweicloud/lib/service/service.py` |
| One service | `providers/huaweicloud/services/<svc>/` |
| Check inputs | `huaweicloud_compliance/config/audit_config/<svc>.yaml` |
| CIS framework mapping | `huaweicloud_compliance/compliance/huaweicloud/cis_1.0_huaweicloud.json` |
| Unit tests / offline fixtures | `tests/`, `local_test/` |

## Services: regional vs global
Global (`global_service=True`): `iam`, `obs`. All others are regional: one SDK client per enabled region, read through
`self.__threading_call__(self._list_x)`. Reference implementation to copy from: `services/rds/` (regional, paginated, retries,
`unavailable` set, MANUAL handling) and `services/iam/` (global).

## Conventions
- Findings: `status` in PASS/FAIL/MANUAL, `status_extended` is a full human sentence naming the resource.
- `resource_arn` format: `huaweicloud:<svc>:<region>:<account_id>:<type>/<id>`.
- Baseline rule ids (`HC.<SVC>.<NNN>`) are written in the check's metadata `Notes`.
- Tunable input -> `config/audit_config/<svc>.yaml` AND a defaults dict in the service module.

## Next
Run `python scripts/ai_selfcheck.py verify` to see the baseline, then load `hwcc-add-check`, `hwcc-add-service` or `hwcc-write-tests`.
