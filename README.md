# Huawei Cloud Compliance Checks

[![CI](https://github.com/rahim-tahraoui/huaweicloud-compliance-checks/actions/workflows/ci.yml/badge.svg)](https://github.com/rahim-tahraoui/huaweicloud-compliance-checks/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%20|%203.11%20|%203.12%20|%203.13-blue)
![License](https://img.shields.io/badge/license-Apache--2.0-green)

A **read-only** security and compliance scanner for **Huawei Cloud**. It reads your configuration through the official
Huawei SDKs and reports one PASS / FAIL / MANUAL finding per resource, with severity, risk and remediation steps.
Derived from [Prowler](https://github.com/prowler-cloud/prowler) (Apache-2.0, see [NOTICE](NOTICE)).

## Coverage

| Service | Checks | Service | Checks | Service | Checks |
|---|---:|---|---:|---|---:|
| IAM | 30 | ELB | 24 | WAF | 13 |
| RDS | 11 | OBS | 9 | CBR | 8 |
| VPC | 8 | CFW | 5 | ECS | 4 |
| KMS | 4 | CBH | 2 | CTS / EVS / SMN | 1 each |

**121 checks, 14 services**, mapped to the **CIS Huawei Cloud Foundations Benchmark 1.0** (`--compliance cis_1.0_huaweicloud`).
Outputs: CSV, JSON-OCSF, HTML, SARIF.

Design promise: if the tool cannot read a setting (missing permission, API gap, unsupported region) it reports **MANUAL**,
never a guessed PASS or FAIL, and a partially unreadable region always produces a visible MANUAL finding.

## Install

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e .
```
Requires Python 3.10 - 3.13.

## Run a scan

Use an IAM user or agency with **read-only** permissions.

```bash
export HUAWEICLOUD_ACCESS_KEY_ID=<access_key>
export HUAWEICLOUD_SECRET_ACCESS_KEY=<secret_key>
export HUAWEICLOUD_DOMAIN_ID=<domain_id>

huaweicloud-compliance --list-checks
huaweicloud-compliance --service rds obs --region ap-southeast-1
huaweicloud-compliance --compliance cis_1.0_huaweicloud --output-formats html csv
```
Exit code `3` means at least one FAIL was found (`-z` disables it). Reports are written to `./output` (git-ignored).
More: [OBS_INTEGRATION.md](OBS_INTEGRATION.md), [CBH_CBR_CFW_INTEGRATION.md](CBH_CBR_CFW_INTEGRATION.md), `huaweicloud-compliance --help`.

## Try it offline (no credentials, no network)

```bash
pip install pytest freezegun mock pytest-env pytest-xdist
python -m local_test.run_rds_local_scan --status FAIL
python scripts/ai_selfcheck.py scan cbr
```
Offline runners exist for cbh, cbr, cfw, elb, iam, kms, obs, rds, vpc and waf. Fixtures are in `local_test/local_data/`.

## Tests

```bash
python scripts/ai_selfcheck.py verify        # environment + structure lint + skills + full tests
pytest tests local_test -q
```
Three tests fail on the current baseline (see [Known issues](#known-issues)); `verify` tells them apart from new failures.

## Working with AI coding assistants

The repository ships instructions and skills that **Claude, Gemini CLI and OpenAI Codex** (and other agents) understand:

| File | Read by |
|---|---|
| `AGENTS.md` | OpenAI Codex, Gemini CLI, Cursor and most agents (the shared contract) |
| `CLAUDE.md` / `GEMINI.md` | Claude Code / Gemini CLI (both import `AGENTS.md`) |
| `.agents/skills/*/SKILL.md` | Codex and Gemini CLI skills (source of truth) |
| `.claude/skills/*/SKILL.md` | Claude Code skills (synced copy: `python scripts/ai_selfcheck.py sync`) |
| `scripts/ai_selfcheck.py` | the offline self-run toolkit any agent (or human) can execute |

Skills: project orientation, self-verify, offline scan, live scan, add check, add service, write tests, config and compliance.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: [SECURITY.md](SECURITY.md).

## Known issues

- `tests/core/cli_smoke_test.py::test_all_check_metadata_loads` asserts 72 checks; there are 121.
- Two CTS tests expect `config/audit_config/cts.yaml` and `CTS_CONFIG_DEFAULTS`, which do not exist yet.

## License

Apache License 2.0 - see [LICENSE](LICENSE) and [NOTICE](NOTICE).
