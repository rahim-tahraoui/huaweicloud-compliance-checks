# RDS offline tests

Run `pytest local_test/test_rds_checks_local_data.py -v` for fixture-based tests.
Run `python -m local_test.run_rds_local_scan` to print all findings.
These tests use local SDK model objects and mocked service clients; they do not call Huawei Cloud.

## CBH, CBR and CFW

    python -m local_test.run_cbh_local_scan   # also run_cbr_local_scan, run_cfw_local_scan
    pytest local_test/test_cbh_checks_local_data.py local_test/test_cbr_checks_local_data.py local_test/test_cfw_checks_local_data.py -v

The data files in `local_data/` use the field names of the SDK models (unknown fields are rejected);
`expected_<service>_results.json` holds the hand-worked expected status of every resource.
See `CBH_CBR_CFW_INTEGRATION.md` in the repository root.
