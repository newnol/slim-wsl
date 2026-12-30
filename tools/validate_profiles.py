#!/usr/bin/env python3
"""Validate community .profile files before they reach users.

Checks performed:
  1. Format: filename rules, package name syntax (matches Rust validation)
  2. Existence: each package exists in Debian repos (via sources.debian.org API)
  3. Vulnerabilities: scan packages against OSV.dev for known CVEs
  4. Overrides: warn when a community profile shadows a built-in profile

Usage:
  python3 tools/validate_profiles.py [--dir community/profiles] [--skip-cve] [--skip-existence]

Exit codes:
  0  All checks passed
  1  Format errors (invalid names, syntax)
  2  Packages not found in Debian repos
  3  Known vulnerabilities detected (CVEs)
  4  Built-in profile override (warning, configurable as error)

Environment:
  SLIM_CI_FAIL_ON_OVERRIDE=1  Treat built-in overrides as errors (exit 4)
  SLIM_CI_FAIL_ON_CVE=1       Treat any CVE as error (default: only CRITICAL/HIGH fail)
"""

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

# --- Built-in profile names (must match profiles.rs BUILTIN_PROFILES) ---
BUILTIN_PROFILES = {"dev", "ai", "python", "node", "git", "rust", "go"}

# --- Validation rules (must match discovery.rs) ---
NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,30}$")
PKG_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9+.-]{0,254}$")

# --- OSV.dev severity ordering ---
SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
FAIL_SEVERITIES = {"CRITICAL", "HIGH"}


def eprint(*args):
    print(*args, file=sys.stderr)


def parse_profile(path: Path) -> tuple[str, list[str], list[str]]:
    """Parse a .profile file. Returns (name, packages, errors)."""
    errors = []
    name = path.stem

    if not NAME_RE.match(name):
        errors.append(f"invalid profile name {name!r}: must be lowercase, start with a-z, max 31 chars, only [a-z0-9_-]")

    packages = []
    try:
        content = path.read_text(encoding="utf-8")
    except Exception as e:
        errors.append(f"cannot read file: {e}")
        return name, packages, errors

    for lineno, line in enumerate(content.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # Strip inline comments
        pkg = line.split("#", 1)[0].strip()
        if not pkg:
            continue
        if not PKG_RE.match(pkg):
            errors.append(f"line {lineno}: invalid package name {pkg!r}")
            continue
        if pkg not in packages:
            packages.append(pkg)

    if not packages and not errors:
        errors.append("no packages listed")

    return name, packages, errors


def check_package_exists(pkg: str, cache: dict) -> bool:
    """Check if a package exists in Debian via sources.debian.org API."""
    if pkg in cache:
        return cache[pkg]

    url = f"https://sources.debian.org/api/src/{pkg}/"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "slim-ci/1.0"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read())
            exists = bool(data.get("package"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            exists = False
        else:
            eprint(f"  warning: HTTP {e.code} checking {pkg}, assuming exists")
            exists = True  # Don't fail on API errors
    except Exception as e:
        eprint(f"  warning: {e} checking {pkg}, assuming exists")
        exists = True  # Don't fail on network errors

    cache[pkg] = exists
    time.sleep(0.2)  # Rate limit: be nice to the API
    return exists


def check_package_cves(pkg: str, cache: dict) -> list[dict]:
    """Query OSV.dev for known vulnerabilities in a Debian package."""
    if pkg in cache:
        return cache[pkg]

    url = "https://api.osv.dev/v1/query"
    body = json.dumps({
        "package": {"name": pkg, "ecosystem": "Debian"},
    }).encode()

    vulns = []
    try:
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json", "User-Agent": "slim-ci/1.0"},
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read())
            for v in data.get("vulns", []):
                # Extract severity
                severity = "UNKNOWN"
                for s in v.get("severity", []):
                    if s.get("type") == "CVSS_V3":
                        score = s.get("score", "")
                        # Parse CVSS vector to estimate severity
                        if "CRITICAL" in score.upper() or any(
                            c in score for c in ["9.", "10."]
                        ):
                            severity = "CRITICAL"
                        elif "HIGH" in score.upper() or any(
                            c in score for c in ["7.", "8."]
                        ):
                            severity = "HIGH"
                        elif "MEDIUM" in score.upper() or any(
                            c in score for c in ["4.", "5.", "6."]
                        ):
                            severity = "MEDIUM"
                        else:
                            severity = "LOW"
                # Also check database_specific severity
                db_sev = v.get("database_specific", {}).get("severity", "")
                if db_sev.upper() in SEVERITY_ORDER:
                    severity = db_sev.upper()

                vulns.append({
                    "id": v.get("id", "unknown"),
                    "summary": v.get("summary", "No summary"),
                    "severity": severity,
                    "aliases": v.get("aliases", []),
                })
    except urllib.error.HTTPError as e:
        eprint(f"  warning: OSV HTTP {e.code} for {pkg}")
    except Exception as e:
        eprint(f"  warning: OSV error for {pkg}: {e}")

    cache[pkg] = vulns
    time.sleep(0.3)  # Rate limit for OSV
    return vulns


def main():
    parser = argparse.ArgumentParser(description="Validate slim community profiles")
    parser.add_argument("--dir", default="community/profiles", help="Directory containing .profile files")
    parser.add_argument("--skip-cve", action="store_true", help="Skip CVE scanning")
    parser.add_argument("--skip-existence", action="store_true", help="Skip package existence check")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    args = parser.parse_args()

    profile_dir = Path(args.dir)
    if not profile_dir.is_dir():
        eprint(f"error: directory not found: {profile_dir}")
        sys.exit(1)

    fail_on_override = os.environ.get("SLIM_CI_FAIL_ON_OVERRIDE", "") == "1"
    fail_on_any_cve = os.environ.get("SLIM_CI_FAIL_ON_CVE", "") == "1"

    profile_files = sorted(profile_dir.glob("*.profile"))
    if not profile_files:
        print(f"No .profile files found in {profile_dir}")
        sys.exit(0)

    print(f"Validating {len(profile_files)} profile(s) in {profile_dir}\n")

    # --- Phase 1: Format validation ---
    print("=== Phase 1: Format validation ===")
    format_errors = []
    all_profiles = {}  # name -> (packages, path)

    for pf in profile_files:
        name, packages, errors = parse_profile(pf)
        if errors:
            for e in errors:
                format_errors.append(f"  {pf.name}: {e}")
        else:
            all_profiles[name] = (packages, pf)
            if args.verbose:
                print(f"  OK {name}: {len(packages)} packages")

    if format_errors:
        print("\n".join(format_errors))
        eprint(f"\nFAIL: {len(format_errors)} format error(s)")
        sys.exit(1)
    print(f"  All {len(all_profiles)} profiles pass format checks\n")

    # --- Phase 2: Override detection ---
    print("=== Phase 2: Built-in override detection ===")
    overrides = []
    for name in all_profiles:
        if name in BUILTIN_PROFILES:
            overrides.append(name)
            print(f"  WARNING: {name!r} overrides a built-in profile")

    if overrides:
        if fail_on_override:
            eprint(f"\nFAIL: {len(overrides)} built-in override(s) not allowed in CI")
            sys.exit(4)
        else:
            print(f"  {len(overrides)} override(s) detected (warning only, set SLIM_CI_FAIL_ON_OVERRIDE=1 to block)\n")
    else:
        print(f"  No built-in overrides\n")

    # --- Phase 3: Package existence ---
    all_packages = set()
    for packages, _ in all_profiles.values():
        all_packages.update(packages)

    missing_packages = []
    if not args.skip_existence:
        print(f"=== Phase 3: Package existence ({len(all_packages)} unique packages) ===")
        existence_cache = {}
        for pkg in sorted(all_packages):
            if not check_package_exists(pkg, existence_cache):
                missing_packages.append(pkg)
                print(f"  NOT FOUND: {pkg}")
            elif args.verbose:
                print(f"  OK: {pkg}")

        if missing_packages:
            eprint(f"\nFAIL: {len(missing_packages)} package(s) not found in Debian repos")
            sys.exit(2)
        print(f"  All {len(all_packages)} packages exist in Debian\n")
    else:
        print("=== Phase 3: Skipped (--skip-existence) ===\n")

    # --- Phase 4: CVE scanning ---
    if not args.skip_cve:
        print(f"=== Phase 4: CVE scanning via OSV.dev ({len(all_packages)} packages) ===")
        cve_cache = {}
        all_vulns = {}  # pkg -> [vulns]
        critical_vulns = []

        for pkg in sorted(all_packages):
            vulns = check_package_cves(pkg, cve_cache)
            if vulns:
                all_vulns[pkg] = vulns
                for v in vulns:
                    sev = v["severity"]
                    aliases = ", ".join(v["aliases"][:3]) if v["aliases"] else v["id"]
                    tag = ""
                    if sev in FAIL_SEVERITIES or (fail_on_any_cve and sev != "UNKNOWN"):
                        tag = "  <<< BLOCKING"
                        critical_vulns.append((pkg, v))
                    print(f"  {pkg}: {v['id']} [{sev}] {v['summary'][:80]}{tag}")

        if critical_vulns:
            eprint(f"\nFAIL: {len(critical_vulns)} CRITICAL/HIGH vulnerability(ies) detected")
            for pkg, v in critical_vulns:
                eprint(f"  {pkg}: {v['id']} [{v['severity']}] {v['summary']}")
            sys.exit(3)

        total_vulns = sum(len(v) for v in all_vulns.values())
        if total_vulns > 0:
            print(f"  {total_vulns} known vulnerability(ies) found (none CRITICAL/HIGH)\n")
        else:
            print(f"  No known vulnerabilities\n")
    else:
        print("=== Phase 4: Skipped (--skip-cve) ===\n")

    # --- Summary ---
    print("=== Summary ===")
    print(f"  Profiles: {len(all_profiles)}")
    print(f"  Packages: {len(all_packages)} unique")
    print(f"  Overrides: {len(overrides)}")
    if not args.skip_existence:
        print(f"  Missing packages: {len(missing_packages)}")
    if not args.skip_cve:
        total = sum(len(v) for v in all_vulns.values()) if all_vulns else 0
        print(f"  Known CVEs: {total}")
    print("\nPASS: All checks passed")
    sys.exit(0)


if __name__ == "__main__":
    main()
