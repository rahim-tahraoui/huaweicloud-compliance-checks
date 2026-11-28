---
name: hwcc-write-tests
description: Write and run tests for Huawei Cloud compliance checks and services - mocked unit tests under tests/ and offline fixture-based tests under local_test/ (JSON data, expected_<svc>_results.json, failure injection). Use when adding tests for a new or changed check, or when a test fails and must be understood.
---

# Writing tests

Two layers; a new check needs both.

## 1. Unit test (mocked service object) - `tests/providers/huaweicloud/services/<svc>/<check_id>/<check_id>_test.py`
- Provider: `from tests.providers.huaweicloud.huaweicloud_fixtures import set_mocked_huaweicloud_provider`.
- Patch `Provider.get_global_provider` and `<check module>.<svc>_client` with a `MagicMock`; import the check INSIDE the `with` block
  (the client module builds a service at import time).
- Set `client.<collection> = [Model(...)]` and `client.audited_account = "123456789012"`; assert `len(result)`, `status`, and a stable
  fragment of `status_extended`.
- Always cover: no resources, PASS, FAIL, and MANUAL (unreadable) when the check can return it.
- Reference: `tests/providers/huaweicloud/services/rds/rds_backup_enabled/`.

## 2. Offline fixture test - `local_test/`
- Add resources to `local_data/<svc>_local_data.json`. Field names must equal the SDK model attributes (unknown fields are rejected).
- Record the hand-worked expected status for every resource in `expected_<svc>_results.json` (`{check_id: {resource_id: "PASS|FAIL|MANUAL"}}`).
  A resource missing from a check's entry is expected to be skipped (no finding).
- Scenarios that need different data or failures (permission denied, pagination) are VARIANTS inside `test_<svc>_checks_local_data.py`;
  failures are injected with `LocalApiError("access denied", 403, "APIGW.0301")`.
- Time is frozen (`LOCAL_NOW`, 2026-11-08) so certificate/expiry results never drift.

## Run
```bash
python scripts/ai_selfcheck.py test --service <svc>
python -m pytest tests/providers/huaweicloud/services/<svc>/<check_id> -q -p no:cacheprovider
python -m pytest local_test/test_<svc>_checks_local_data.py -q -k <check_id>
```

## Rules
- Expected results are computed by hand from the rule, NOT copied from the tool's current output (that would hide bugs).
- Do not weaken or delete an existing test to make it pass; if the rule legitimately changed, update the expectation and say why.
- Tests must not touch the network or need credentials, and must not contain real account data.
