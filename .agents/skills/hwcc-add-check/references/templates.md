# Templates for a new check (replace `svc`, `thing`, `Svc`)

## `services/svc/svc_thing_enabled/svc_thing_enabled.py`
```python
from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.svc.svc_client import svc_client


class svc_thing_enabled(Check):
    """Check that every Svc resource has <thing> enabled."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []
        for item in svc_client.items:
            report = CheckReportHuaweiCloud(metadata=self.metadata(), resource=item)
            report.region = item.region
            report.resource_id = item.id
            report.resource_name = item.name or item.id
            report.resource_arn = f"huaweicloud:svc:{item.region}:{svc_client.audited_account}:item/{item.id}"

            if item.thing_enabled is None:          # could not be read -> never guess
                report.status = "MANUAL"
                report.status_extended = f"The <thing> setting of Svc item {item.name} ({item.id}) could not be read. Review it manually."
            elif item.thing_enabled:
                report.status = "PASS"
                report.status_extended = f"Svc item {item.name} ({item.id}) has <thing> enabled."
            else:
                report.status = "FAIL"
                report.status_extended = f"Svc item {item.name} ({item.id}) does not have <thing> enabled."
            findings.append(report)
        return findings
```
If the service lists regions that failed (`svc_client.unavailable`), append one MANUAL "gap" finding (see `rds/lib/rds_helpers.py: gap_findings`).

## `services/svc/svc_thing_enabled/svc_thing_enabled.metadata.json`
```json
{
  "Provider": "huaweicloud",
  "CheckID": "svc_thing_enabled",
  "CheckTitle": "Svc items have <thing> enabled",
  "CheckType": [],
  "ServiceName": "svc",
  "SubServiceName": "",
  "ResourceIdTemplate": "",
  "Severity": "medium",
  "ResourceType": "NotDefined",
  "ResourceGroup": "security",
  "Description": "Ensure that **Svc items** have **<thing>** enabled.",
  "Risk": "Without **<thing>**, <concrete consequence>.",
  "RelatedUrl": "",
  "AdditionalURLs": ["https://support.huaweicloud.com/intl/en-us/..."],
  "Remediation": {
    "Code": {
      "CLI": "",
      "NativeIaC": "",
      "Other": "1. Log on to the **Huawei Cloud console**.\n2. Open **Svc**.\n3. Enable **<thing>**.\n4. Click **Save**.",
      "Terraform": ""
    },
    "Recommendation": { "Text": "Enable <thing> on all Svc items.", "Url": "" }
  },
  "Categories": ["logging"],
  "DependsOn": [],
  "RelatedTo": [],
  "Notes": "Huawei baseline rule HC.SVC.001. A setting that cannot be read (missing permissions) reports MANUAL."
}
```
(The description starts with "Ensure" and that is fine; only `CheckTitle` may not.)

## Unit test `tests/providers/huaweicloud/services/svc/svc_thing_enabled/svc_thing_enabled_test.py`
```python
from types import SimpleNamespace
from unittest import mock

from tests.providers.huaweicloud.huaweicloud_fixtures import set_mocked_huaweicloud_provider

PATH = "huaweicloud_compliance.providers.huaweicloud.services.svc.svc_thing_enabled.svc_thing_enabled"


class TestSvcThingEnabled:
    def _run(self, items):
        svc_client = mock.MagicMock()
        with (
            mock.patch("huaweicloud_compliance.providers.common.provider.Provider.get_global_provider",
                       return_value=set_mocked_huaweicloud_provider()),
            mock.patch(f"{PATH}.svc_client", new=svc_client),
        ):
            from huaweicloud_compliance.providers.huaweicloud.services.svc.svc_thing_enabled.svc_thing_enabled import svc_thing_enabled
            svc_client.items = items
            svc_client.audited_account = "123456789012"
            return svc_thing_enabled().execute()

    def test_no_items(self):
        assert self._run([]) == []

    def test_enabled_passes(self):
        item = SimpleNamespace(id="i-1", name="ok", region="ap-southeast-1", thing_enabled=True)
        result = self._run([item])
        assert len(result) == 1 and result[0].status == "PASS"

    def test_disabled_fails(self):
        item = SimpleNamespace(id="i-2", name="bad", region="ap-southeast-1", thing_enabled=False)
        result = self._run([item])
        assert result[0].status == "FAIL"
        assert "does not have" in result[0].status_extended

    def test_unreadable_is_manual(self):
        item = SimpleNamespace(id="i-3", name="unknown", region="ap-southeast-1", thing_enabled=None)
        assert self._run([item])[0].status == "MANUAL"
```
(`from types import SimpleNamespace` at the top. In real tests prefer the service's pydantic model, e.g. `RDSInstance(...)`.)

Mirror `tests/providers/huaweicloud/services/rds/rds_backup_enabled/` exactly for the import order (import the check inside the `with` block).
