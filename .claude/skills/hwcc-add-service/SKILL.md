---
name: hwcc-add-service
description: Add support for a new Huawei Cloud service (new SDK, service class, client singleton, SDK mapping, dependency pin, audit config, tests, offline local cloud) to this compliance scanner. Use when asked to cover a service that is not among the 14 existing ones.
---

# Add a service

Use `services/rds/` (regional) or `services/iam/` (global) as the model. Plan first; list the checks you intend to build and the API calls they need.

## Steps
1. **SDK**: find the package `huaweicloudsdk<svc>`. Add it to `dependencies` in `pyproject.toml` pinned to the SAME version family as the
   others (core is 3.1.223; others 3.1.204/3.1.223), then run `uv lock` (or tell the human to). Ensure `huaweicloudsdkcore` stays compatible.
2. **Register** in `huaweicloud_compliance/providers/huaweicloud/config.py`: `HUAWEICLOUD_SERVICE_SDK_MAPPING["<svc>"] = "huaweicloudsdk<svc>"`;
   if the service is global add it to `HUAWEICLOUD_GLOBAL_SERVICES` and `HUAWEICLOUD_SERVICE_ENDPOINTS`. Read `generate_regional_clients`
   in `huaweicloud_provider.py` to confirm how clients are built.
3. **Folder** `services/<svc>/` with `__init__.py`, `<svc>_service.py`, `<svc>_client.py`.
4. **Service class** `class Svc(HuaweiCloudService)`: `super().__init__(__class__.__name__, provider[, global_service=True])`; keep
   `self.unavailable: set[str]` for datasets that could not be read (`"<dataset>:<region>"`); list ALL pages (page size constant, safety
   `MAX_PAGES`); wrap API calls in a retry helper using `self._is_retriable_error`; use `self.__threading_call__(self._list_x)` for regions and
   a bounded semaphore if the API rate-limits. Parse SDK objects into small pydantic models extending `HuaweiCloudBaseModel`
   (defensive: optional fields, `None` = unknown). Import the SDK lazily inside methods (as rds does).
5. **Client**: `<svc>_client = Svc(Provider.get_global_provider())` (exactly like `rds_client.py`).
6. **Checks**: skill `hwcc-add-check`. Each check id starts with `<svc>_`.
7. **Audit config** (only if thresholds exist): `config/audit_config/<svc>.yaml` + defaults dict + loader line
   `self.audit_config = {**load_service_audit_config("huaweicloud", "<svc>"), **user_config}`.
8. **Tests**: `tests/providers/huaweicloud/services/<svc>/huaweicloud_<svc>_service_test.py` (service parsing, pagination, error -> `unavailable`)
   plus per-check tests. **Offline**: `local_test/<svc>_local_cloud.py`, `run_<svc>_local_scan.py`, `test_<svc>_checks_local_data.py`,
   `local_data/<svc>_local_data.json`, `expected_<svc>_results.json` (copy the cbr/cfw files: they build on `regional_local_cloud.py`).
9. **Docs**: README services table, CHANGELOG entry; update the count in AGENTS.md (services/checks) after `--list-checks`.
10. **Verify**: `python scripts/ai_selfcheck.py verify` and `huaweicloud-compliance --list-services` shows the new service.

## Pitfalls
- A region without the service has no endpoint: skip that region, do not fail the scan.
- Permission denied is a normal outcome: record it in `unavailable`, log at error level without secrets, and let checks answer MANUAL.
- Never perform write calls (Create/Update/Delete/Set...). Only List/Show/Get.
