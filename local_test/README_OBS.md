# OBS offline local tests

From the repository root:

```powershell
python -m local_test.run_obs_local_scan
python -m local_test.run_obs_local_scan --status FAIL
python -m local_test.run_obs_local_scan --check obs_bucket_logging_enabled
pytest local_test/test_obs_checks_local_data.py -v
```

These tests use `local_data/obs_local_data.json` and do not contact Huawei Cloud.

## How the local OBS cloud works

The bucket list and the two "public status" calls come from the management SDK
(`huaweicloudsdkobs`). The bucket configuration (logging, encryption, block public access, ACL,
policy) is read with Huawei's official OBS SDK (`esdk-obs-python`, package `obs`), because the
management SDK has no operation for logging, encryption or policy and its block public access
answer carries no settings. The local cloud plays both SDKs with their real model classes, so
the real `ObsConfigClient` adapter (`services/obs/obs_config_client.py`) is exercised too.

`test_the_sdk_can_represent_every_obs_answer` fails when an upgraded `esdk-obs-python` no longer
has a method or field the adapter reads.
