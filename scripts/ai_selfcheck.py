#!/usr/bin/env python3
"""Self-run toolkit for AI coding agents (Claude, Gemini, OpenAI Codex) and humans.

Everything here runs OFFLINE: no Huawei Cloud credentials, no network access.
Standard library only, so it works before the project is installed.

    python scripts/ai_selfcheck.py doctor                 # environment ready?
    python scripts/ai_selfcheck.py lint [--service rds]   # structure of every check
    python scripts/ai_selfcheck.py skills                 # SKILL.md files valid?
    python scripts/ai_selfcheck.py sync [--check]         # .agents/skills -> .claude/skills
    python scripts/ai_selfcheck.py test --service rds     # tests of one service
    python scripts/ai_selfcheck.py test --all             # full suite, regression-aware
    python scripts/ai_selfcheck.py scan rds [--status FAIL] [--check <check_id>]
    python scripts/ai_selfcheck.py verify                 # doctor + lint + skills + sync + test --all

Add --json (before the sub-command) for machine-readable output.
Exit code: 0 = OK, 1 = problems found, 2 = bad usage / environment.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "huaweicloud_compliance"
SERVICES = PKG / "providers" / "huaweicloud" / "services"
TESTS_SERVICES = ROOT / "tests" / "providers" / "huaweicloud" / "services"
LOCAL_TEST = ROOT / "local_test"
CIS_FILE = PKG / "compliance" / "huaweicloud" / "cis_1.0_huaweicloud.json"
KNOWN_FAILURES = ROOT / "scripts" / "ai_known_failures.txt"
SKILLS_SRC = ROOT / ".agents" / "skills"
SKILLS_MIRRORS = [ROOT / ".claude" / "skills"]  # .gemini/skills is optional: Gemini reads .agents/skills
CREDENTIAL_VARS = ("HUAWEICLOUD_ACCESS_KEY_ID", "HUAWEICLOUD_SECRET_ACCESS_KEY", "HUAWEICLOUD_DOMAIN_ID")
SKIP_DIRS = {"lib", "__pycache__"}

JSON_MODE = False
RESULTS: list[dict] = []


# --------------------------------------------------------------------------- #
# small helpers
# --------------------------------------------------------------------------- #
def say(msg: str = "") -> None:
    if not JSON_MODE:
        print(msg)


def record(section: str, level: str, msg: str) -> None:
    """level: ok | warn | error"""
    RESULTS.append({"section": section, "level": level, "message": msg})
    tag = {"ok": "[ OK ]", "warn": "[WARN]", "error": "[FAIL]"}[level]
    say(f"{tag} {section}: {msg}")


def has_module(name: str) -> bool:
    return importlib.util.find_spec(name) is not None


def service_dirs(only: str | None = None) -> list[Path]:
    dirs = sorted(d for d in SERVICES.iterdir() if d.is_dir() and d.name not in SKIP_DIRS)
    return [d for d in dirs if not only or d.name == only]


def check_dirs(service_dir: Path) -> list[Path]:
    return sorted(d for d in service_dir.iterdir() if d.is_dir() and d.name not in SKIP_DIRS)


def run(cmd: list[str], capture: bool = True) -> subprocess.CompletedProcess:
    env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1")
    return subprocess.run(cmd, cwd=ROOT, env=env, text=True, encoding="utf-8", errors="replace",
                          capture_output=capture)


# --------------------------------------------------------------------------- #
# doctor
# --------------------------------------------------------------------------- #
def cmd_doctor(_: argparse.Namespace) -> int:
    bad = 0
    v = sys.version_info
    if (3, 10) <= (v.major, v.minor) <= (3, 13):
        record("doctor", "ok", f"Python {v.major}.{v.minor}.{v.micro} (supported: 3.10-3.13)")
    else:
        record("doctor", "error", f"Python {v.major}.{v.minor} is outside the supported range 3.10-3.13")
        bad += 1
    if (ROOT / "pyproject.toml").is_file() and PKG.is_dir():
        record("doctor", "ok", f"repository root: {ROOT}")
    else:
        record("doctor", "error", "run this script from inside the repository (pyproject.toml not found)")
        return 2
    if has_module("huaweicloud_compliance"):
        record("doctor", "ok", "package huaweicloud_compliance is importable")
    else:
        record("doctor", "error", "package not installed. Fix: python -m venv .venv ; activate it ; pip install -e .")
        bad += 1
    for mod in ("pytest", "freezegun", "mock"):
        if has_module(mod):
            record("doctor", "ok", f"test dependency '{mod}' available")
        else:
            record("doctor", "error", f"missing test dependency '{mod}'. Fix: pip install pytest freezegun mock")
            bad += 1
    if has_module("xdist"):
        record("doctor", "ok", "pytest-xdist available (full test runs are parallel)")
    else:
        record("doctor", "warn", "pytest-xdist missing: full test run is slower. Optional: pip install pytest-xdist")
    if shutil.which("huaweicloud-compliance"):
        record("doctor", "ok", "CLI 'huaweicloud-compliance' is on PATH")
    else:
        record("doctor", "warn", "CLI not on PATH (venv not activated?). 'python -m huaweicloud_compliance' also works")
    present = [n for n in CREDENTIAL_VARS if os.environ.get(n)]  # names only, NEVER values
    if present:
        record("doctor", "warn", f"credential variables are set ({', '.join(present)}). Offline tools do not need them; "
                                 "a live scan would call the real cloud")
    else:
        record("doctor", "ok", "no cloud credentials set: offline mode (this is what AI agents should use)")
    return 1 if bad else 0


# --------------------------------------------------------------------------- #
# lint: structure of services and checks
# --------------------------------------------------------------------------- #
def load_strict_metadata(path: Path):
    """Validate with the project's own pydantic model when the package is importable."""
    if not has_module("huaweicloud_compliance"):
        return None, "package not installed (strict metadata validation skipped)"
    sys.path.insert(0, str(ROOT))
    try:
        from huaweicloud_compliance.lib.check.models import CheckMetadata  # type: ignore
        return CheckMetadata.parse_file(path), None
    except Exception as exc:  # pydantic ValidationError and friends
        return None, str(exc).replace("\n", " | ")[:400]


def cmd_lint(args: argparse.Namespace) -> int:
    errors = warns = checked = 0
    all_check_ids: set[str] = set()
    strict_skipped = False

    for sdir in service_dirs(args.service):
        svc = sdir.name
        for needed in ("__init__.py", f"{svc}_client.py", f"{svc}_service.py"):
            if not (sdir / needed).is_file():
                record("lint", "error", f"{svc}: missing {needed}")
                errors += 1
        expected_file = LOCAL_TEST / f"expected_{svc}_results.json"
        expected_ids: set[str] = set()
        if expected_file.is_file():
            data = json.loads(expected_file.read_text(encoding="utf-8"))
            expected_ids = {k for k in data if not k.startswith("_")}
        found_ids: set[str] = set()

        for cdir in check_dirs(sdir):
            cid = cdir.name
            checked += 1
            found_ids.add(cid)
            all_check_ids.add(cid)
            py, meta, init = cdir / f"{cid}.py", cdir / f"{cid}.metadata.json", cdir / "__init__.py"
            for f in (py, meta, init):
                if not f.is_file():
                    record("lint", "error", f"{svc}/{cid}: missing {f.name}")
                    errors += 1
            if not cid.startswith(svc + "_"):
                record("lint", "error", f"{svc}/{cid}: check id must start with '{svc}_'")
                errors += 1
            if py.is_file():
                src = py.read_text(encoding="utf-8")
                if not re.search(rf"^class {re.escape(cid)}\(Check\)\s*:", src, re.M):
                    record("lint", "error", f"{svc}/{cid}: class name must equal the check id and extend Check")
                    errors += 1
                if "def execute(self)" not in src:
                    record("lint", "error", f"{svc}/{cid}: missing 'def execute(self)'")
                    errors += 1
            if meta.is_file():
                try:
                    raw = json.loads(meta.read_text(encoding="utf-8"))
                except json.JSONDecodeError as exc:
                    record("lint", "error", f"{svc}/{cid}: metadata is not valid JSON ({exc})")
                    errors += 1
                    continue
                if raw.get("CheckID") != cid or raw.get("ServiceName") != svc or raw.get("Provider") != "huaweicloud":
                    record("lint", "error", f"{svc}/{cid}: metadata CheckID/ServiceName/Provider do not match the folder")
                    errors += 1
                parsed, problem = load_strict_metadata(meta)
                if parsed is None and problem and "skipped" in problem:
                    strict_skipped = True
                elif parsed is None:
                    record("lint", "error", f"{svc}/{cid}: metadata rejected by CheckMetadata: {problem}")
                    errors += 1
            has_unit = (TESTS_SERVICES / svc / cid).is_dir()
            if not has_unit and cid not in expected_ids:
                record("lint", "warn", f"{svc}/{cid}: no unit test folder and not in expected_{svc}_results.json")
                warns += 1

        if expected_file.is_file():
            for ghost in sorted(expected_ids - found_ids):
                record("lint", "error", f"{svc}: expected_{svc}_results.json lists unknown check '{ghost}'")
                errors += 1
            for missing in sorted(found_ids - expected_ids):
                record("lint", "warn", f"{svc}/{missing}: check has no entry in expected_{svc}_results.json")
                warns += 1

    if not args.service and CIS_FILE.is_file():
        cis = json.loads(CIS_FILE.read_text(encoding="utf-8"))
        for req in cis.get("Requirements", []):
            for cid in req.get("Checks", []):
                if cid not in all_check_ids:
                    record("lint", "error", f"CIS requirement {req.get('Id')} references unknown check '{cid}'")
                    errors += 1

    if strict_skipped:
        record("lint", "warn", "strict metadata validation skipped (package not installed)")
        warns += 1
    record("lint", "ok" if not errors else "error",
           f"{checked} checks inspected: {errors} error(s), {warns} warning(s)")
    return 1 if errors else 0


# --------------------------------------------------------------------------- #
# skills: SKILL.md validity (Agent Skills open standard) + mirror sync
# --------------------------------------------------------------------------- #
FRONT = re.compile(r"\A---\r?\n(.*?)\r?\n---\r?\n", re.S)


def parse_frontmatter(text: str) -> dict:
    m = FRONT.match(text)
    out: dict = {}
    if not m:
        return out
    key = None
    for line in m.group(1).splitlines():
        if re.match(r"^[A-Za-z_-]+:", line):
            key, _, val = line.partition(":")
            out[key.strip()] = val.strip().strip(">-|").strip().strip('"').strip("'")
        elif key and line.strip():
            out[key] = (out[key] + " " + line.strip()).strip()
    return out


def cmd_skills(_: argparse.Namespace) -> int:
    errors = 0
    if not SKILLS_SRC.is_dir():
        record("skills", "error", f"{SKILLS_SRC} not found")
        return 1
    count = 0
    for sdir in sorted(d for d in SKILLS_SRC.iterdir() if d.is_dir()):
        count += 1
        md = sdir / "SKILL.md"
        if not md.is_file():
            record("skills", "error", f"{sdir.name}: SKILL.md missing")
            errors += 1
            continue
        fm = parse_frontmatter(md.read_text(encoding="utf-8"))
        name, desc = fm.get("name", ""), fm.get("description", "")
        if name != sdir.name:
            record("skills", "error", f"{sdir.name}: frontmatter name '{name}' must equal the folder name")
            errors += 1
        if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", name or "") or len(name) > 64:
            record("skills", "error", f"{sdir.name}: name must be lowercase letters/digits/hyphens, max 64 chars")
            errors += 1
        if not desc or len(desc) > 1024:
            record("skills", "error", f"{sdir.name}: description must be 1-1024 chars (got {len(desc)})")
            errors += 1
        for ref in re.findall(r"`((?:references|scripts)/[^`\s]+)`", md.read_text(encoding="utf-8")):
            if not (sdir / ref).exists() and not (ROOT / ref).exists():
                record("skills", "error", f"{sdir.name}: referenced file '{ref}' does not exist")
                errors += 1
    record("skills", "ok" if not errors else "error", f"{count} skill(s) inspected, {errors} error(s)")
    return 1 if errors else 0


def tree_hashes(base: Path) -> dict[str, str]:
    return {
        str(p.relative_to(base)).replace("\\", "/"): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(base.rglob("*")) if p.is_file() and "__pycache__" not in p.parts
    }


def cmd_sync(args: argparse.Namespace) -> int:
    """.agents/skills is the single source of truth. Mirrors are plain copies (symlinks break on Windows)."""
    src = tree_hashes(SKILLS_SRC)
    bad = 0
    for mirror in SKILLS_MIRRORS:
        dst = tree_hashes(mirror) if mirror.is_dir() else {}
        if src == dst:
            record("sync", "ok", f"{mirror.relative_to(ROOT)} is identical to .agents/skills")
            continue
        if args.check:
            diff = sorted(set(src) ^ set(dst) | {k for k in src.keys() & dst.keys() if src[k] != dst[k]})
            record("sync", "error", f"{mirror.relative_to(ROOT)} is out of date ({len(diff)} file(s) differ). "
                                    "Fix: python scripts/ai_selfcheck.py sync")
            bad += 1
        else:
            if mirror.exists():
                shutil.rmtree(mirror)
            shutil.copytree(SKILLS_SRC, mirror, ignore=shutil.ignore_patterns("__pycache__"))
            record("sync", "ok", f"copied .agents/skills -> {mirror.relative_to(ROOT)}")
    return 1 if bad else 0


# --------------------------------------------------------------------------- #
# test / scan
# --------------------------------------------------------------------------- #
def known_failures() -> set[str]:
    if not KNOWN_FAILURES.is_file():
        return set()
    return {ln.strip() for ln in KNOWN_FAILURES.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.startswith("#")}


def run_pytest(paths: list[str], parallel: bool) -> tuple[int, list[str], str]:
    cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-rf", *paths]
    if parallel and has_module("xdist"):
        cmd += ["-n", "auto"]
    proc = run(cmd)
    out = (proc.stdout or "") + (proc.stderr or "")
    failed = sorted({ln[len("FAILED "):].split(" - ")[0].strip() for ln in out.splitlines() if ln.startswith("FAILED ")})
    summary = next((ln for ln in reversed(out.splitlines()) if re.search(r"\d+ (passed|failed)", ln)), "")
    return proc.returncode, failed, summary.strip(" =")


def cmd_test(args: argparse.Namespace) -> int:
    if not has_module("pytest"):
        record("test", "error", "pytest is not installed. Fix: pip install pytest freezegun mock")
        return 2
    if args.service:
        paths = []
        if (TESTS_SERVICES / args.service).is_dir():
            paths.append(f"tests/providers/huaweicloud/services/{args.service}")
        local = LOCAL_TEST / f"test_{args.service}_checks_local_data.py"
        if local.is_file():
            paths.append(f"local_test/test_{args.service}_checks_local_data.py")
        if not paths:
            record("test", "error", f"no tests found for service '{args.service}'")
            return 1
    else:
        paths = ["tests", "local_test"]
    code, failed, summary = run_pytest(paths, parallel=not args.service)
    base = known_failures()
    new = [f for f in failed if f not in base]
    old = [f for f in failed if f in base]
    for f in old:
        record("test", "warn", f"known pre-existing failure (not caused by you): {f}")
    for f in new:
        record("test", "error", f"NEW failure: {f}")
    if code not in (0, 1) and not failed:
        record("test", "error", f"pytest aborted (exit {code}): {summary or 'see pytest output'}")
        return 1
    record("test", "ok" if not new else "error", f"{summary} | new failures: {len(new)}, known: {len(old)}")
    return 1 if new else 0


def cmd_scan(args: argparse.Namespace) -> int:
    runner = f"local_test.run_{args.service}_local_scan"
    if not (LOCAL_TEST / f"run_{args.service}_local_scan.py").is_file():
        have = sorted(p.name[4:-14] for p in LOCAL_TEST.glob("run_*_local_scan.py"))
        record("scan", "error", f"no offline scan runner for '{args.service}'. Available: {', '.join(have)}. "
                                f"Use: python scripts/ai_selfcheck.py test --service {args.service}")
        return 1
    cmd = [sys.executable, "-m", runner]
    if args.status:
        cmd += ["--status", args.status]
    if args.check:
        cmd += ["--check", *args.check]
    proc = run(cmd)
    if proc.returncode != 0:
        record("scan", "error", (proc.stderr or proc.stdout).strip()[-600:])
        return 1
    if JSON_MODE:
        RESULTS.append({"section": "scan", "level": "ok", "message": "offline scan finished",
                        "output": proc.stdout})
    else:
        print(proc.stdout.rstrip())
    return 0


# --------------------------------------------------------------------------- #
# verify = everything
# --------------------------------------------------------------------------- #
def cmd_verify(args: argparse.Namespace) -> int:
    codes = [
        cmd_doctor(args),
        cmd_lint(argparse.Namespace(service=None)),
        cmd_skills(args),
        cmd_sync(argparse.Namespace(check=True)),
    ]
    if codes[0] == 0:  # no point running tests in a broken environment
        codes.append(cmd_test(argparse.Namespace(service=None)))
    else:
        record("verify", "error", "environment not ready; tests skipped")
    ok = all(c == 0 for c in codes)
    record("verify", "ok" if ok else "error", "ALL GOOD" if ok else "problems found, see [FAIL] lines above")
    return 0 if ok else 1


def main() -> int:
    global JSON_MODE
    ap = argparse.ArgumentParser(description="Offline self-check toolkit for AI agents.")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("doctor").set_defaults(fn=cmd_doctor)
    p = sub.add_parser("lint"); p.add_argument("--service"); p.set_defaults(fn=cmd_lint)
    sub.add_parser("skills").set_defaults(fn=cmd_skills)
    p = sub.add_parser("sync"); p.add_argument("--check", action="store_true"); p.set_defaults(fn=cmd_sync)
    p = sub.add_parser("test"); p.add_argument("--service"); p.add_argument("--all", action="store_true")
    p.set_defaults(fn=cmd_test)
    p = sub.add_parser("scan"); p.add_argument("service"); p.add_argument("--status", choices=["PASS", "FAIL", "MANUAL"])
    p.add_argument("--check", nargs="*"); p.set_defaults(fn=cmd_scan)
    sub.add_parser("verify").set_defaults(fn=cmd_verify)
    args = ap.parse_args()
    JSON_MODE = args.json
    code = args.fn(args)
    if JSON_MODE:
        print(json.dumps({"exit_code": code, "results": RESULTS}, indent=2))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
