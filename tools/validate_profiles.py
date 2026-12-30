#!/usr/bin/env python3
"""Validate community .profile files before they reach users.

Checks performed:
  1. Format: filename rules, package name syntax (matches Rust validation)
  2. Existence: each package exists as a BINARY package in Debian trixie
  3. Vulnerabilities: scan SOURCE packages against OSV.dev for known CVEs
  4. Overrides: warn when a community profile shadows a built-in profile

Security fixes applied:
  - S5: Query binary package namespace (packages.debian.org), not source namespace
  - S4: Parse CVSS vector metrics properly (C/I/A impact), not substring matching
  - S6: Map binary→source package names before OSV queries
  - C2: Fail CLOSED on API errors (exit non-zero, not assume success)
  - Regex: Use \\Z instead of $ to reject trailing newlines

Usage:
  python3 tools/validate_profiles.py [--dir community/profiles] [--skip-cve] [--skip-existence]

Exit codes:
  0  All checks passed
  1  Format errors (invalid names, syntax)
  2  Packages not found in Debian trixie
  3  Known vulnerabilities detected (CRITICAL/HIGH CVEs)
  4  Built-in profile override (when SLIM_CI_FAIL_ON_OVERRIDE=1)
  5  API error (fail closed — network/API failure during validation)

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
# Security: use \Z instead of $ to reject trailing newlines (parity fix)
NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,30}\Z")
PKG_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9+.-]{0,254}\Z")

# --- Debian release to validate against ---
DEBIAN_RELEASE = "trixie"

# --- API endpoints ---
PKG_PAGE_URL = f"https://packages.debian.org/{DEBIAN_RELEASE}/{{pkg}}"
OSV_QUERY_URL = "https://api.osv.dev/v1/query"

# --- CVSS impact metric scoring ---
# Parse CVSS vector metrics to determine severity (S4 fix)
# Vector format: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
FAIL_SEVERITIES = {"CRITICAL", "HIGH"}

# Maximum packages per profile and profiles per dir (DoS prevention)
MAX_PACKAGES_PER_PROFILE = 100
MAX_PROFILES = 50


class APIError(Exception):
    """Raised when an API call fails — validation must fail closed."""
    pass


def eprint(*args):
    print(*args, file=sys.stderr)


def http_get(url: str, timeout: int = 15) -> tuple[int, str]:
    """Make an HTTP GET request. Raises APIError on network failure (fail closed)."""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "slim-ci/1.1"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace") if e.fp else ""
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise APIError(f"Network error fetching {url}: {e}")


def http_post_json(url: str, body: dict, timeout: int = 20) -> dict:
    """Make an HTTP POST with JSON body. Raises APIError on failure (fail closed)."""
    data = json.dumps(body).encode()
    try:
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json", "User-Agent": "slim-ci/1.1"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        raise APIError(f"HTTP {e.code} from {url}")
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as e:
        raise APIError(f"Request to {url} failed: {e}")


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
        pkg = line.split("#", 1)[0].strip()
        if not pkg:
            continue
        if not PKG_RE.match(pkg):
            errors.append(f"line {lineno}: invalid package name {pkg!r}")
            continue
        if pkg not in packages:
            packages.append(pkg)

    if len(packages) > MAX_PACKAGES_PER_PROFILE:
        errors.append(f"too many packages ({len(packages)} > {MAX_PACKAGES_PER_PROFILE} max)")

    if not packages and not errors:
        errors.append("no packages listed")

    return name, packages, errors


def check_binary_package_exists(pkg: str, cache: dict) -> bool:
    """Check if a BINARY package exists in Debian trixie via packages.debian.org.

    S5 fix: queries the binary package namespace, not the source namespace.
    Raises APIError on network failure (fail closed, C2 fix).
    """
    if pkg in cache:
        return cache[pkg]

    url = PKG_PAGE_URL.format(pkg=pkg)
    status, body = http_get(url, timeout=10)

    if status == 200:
        # Page exists — but verify it's not a "no such package" page
        if "No such package" in body or "Package not available" in body:
            exists = False
        else:
            exists = True
    elif status == 404:
        exists = False
    else:
        raise APIError(f"Unexpected HTTP {status} checking {pkg}")

    cache[pkg] = exists
    time.sleep(0.2)
    return exists


def get_source_package(binary_pkg: str, cache: dict) -> str:
    """Map a binary package name to its source package name.

    S6 fix: OSV Debian ecosystem is indexed by source package name.
    Queries packages.debian.org and extracts the Source Package field.
    Raises APIError on network failure (fail closed).
    """
    if binary_pkg in cache:
        return cache[binary_pkg]

    url = PKG_PAGE_URL.format(pkg=binary_pkg)
    status, body = http_get(url, timeout=10)

    if status != 200:
        # Package page not found — use binary name as fallback
        cache[binary_pkg] = binary_pkg
        return binary_pkg

    # Parse "Source Package" from the page HTML
    # The page contains: <th>Source Package</th><td><a href="...">source-name</a></td>
    source = binary_pkg  # fallback
    match = re.search(r'Source Package.*?<a[^>]*>([^<]+)</a>', body, re.DOTALL)
    if match:
        source = match.group(1).strip()
    else:
        # Alternative: look for "source" in the page metadata
        match = re.search(r'source package[:\s]+([a-zA-Z0-9+.-]+)', body, re.IGNORECASE)
        if match:
            source = match.group(1).strip()

    cache[binary_pkg] = source
    time.sleep(0.2)
    return source


def parse_cvss_severity(vector: str) -> str:
    """Parse a CVSS vector string to determine severity.

    S4 fix: properly parse CVSS metrics instead of substring matching.
    Vector format: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H

    Returns: CRITICAL, HIGH, MEDIUM, LOW, or UNKNOWN
    """
    if not vector or not vector.startswith("CVSS:"):
        return "UNKNOWN"

    metrics = {}
    for part in vector.split("/")[1:]:
        if ":" in part:
            key, val = part.split(":", 1)
            metrics[key] = val

    # Extract impact metrics
    c = metrics.get("C", "N")  # Confidentiality impact
    i = metrics.get("I", "N")  # Integrity impact
    a = metrics.get("A", "N")  # Availability impact

    # Count high impacts
    high_count = sum(1 for x in [c, i, a] if x == "H")
    low_count = sum(1 for x in [c, i, a] if x == "L")

    # Also check for changed scope (S:C) which increases severity
    scope_changed = metrics.get("S", "U") == "C"

    if high_count == 3:
        return "CRITICAL"
    elif high_count == 2:
        return "HIGH"
    elif high_count == 1:
        return "HIGH" if scope_changed else "MEDIUM"
    elif low_count >= 2:
        return "MEDIUM"
    elif low_count == 1:
        return "LOW"
    else:
        return "LOW"


def check_package_cves(source_pkg: str, cache: dict) -> list[dict]:
    """Query OSV.dev for known vulnerabilities in a SOURCE package.

    S6 fix: queries with source package name, not binary name.
    S4 fix: properly parses CVSS vector metrics for severity.
    C2 fix: raises APIError on failure (fail closed).
    """
    if source_pkg in cache:
        return cache[source_pkg]

    body = {
        "package": {"name": source_pkg, "ecosystem": "Debian"},
    }

    data = http_post_json(OSV_QUERY_URL, body, timeout=20)

    vulns = []
    for v in data.get("vulns", []):
        severity = "UNKNOWN"

        # Try database_specific.severity first (most reliable)
        db_sev = v.get("database_specific", {}).get("severity", "")
        if db_sev.upper() in SEVERITY_ORDER:
            severity = db_sev.upper()
        else:
            # Parse CVSS vector from severity array (S4 fix)
            for s in v.get("severity", []):
                if s.get("type") == "CVSS_V3":
                    severity = parse_cvss_severity(s.get("score", ""))
                    if severity != "UNKNOWN":
                        break

        # If still unknown, treat as blocking (fail closed on unparseable severity)
        if severity == "UNKNOWN":
            severity = "HIGH"  # Fail closed: unparseable = assume worst

        vulns.append({
            "id": v.get("id", "unknown"),
            "summary": v.get("summary", "No summary"),
            "severity": severity,
            "aliases": v.get("aliases", []),
        })

    cache[source_pkg] = vulns
    time.sleep(0.3)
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

    if len(profile_files) > MAX_PROFILES:
        eprint(f"FAIL: too many profiles ({len(profile_files)} > {MAX_PROFILES} max)")
        sys.exit(1)

    print(f"Validating {len(profile_files)} profile(s) in {profile_dir}\n")

    # --- Phase 1: Format validation ---
    print("=== Phase 1: Format validation ===")
    format_errors = []
    all_profiles = {}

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
            print(f"  {len(overrides)} override(s) detected (warning only)\n")
    else:
        print(f"  No built-in overrides\n")

    # --- Collect all packages ---
    all_packages = set()
    for packages, _ in all_profiles.values():
        all_packages.update(packages)

    # --- Phase 3: Package existence (binary namespace, S5 fix) ---
    missing_packages = []
    api_error = None
    if not args.skip_existence:
        print(f"=== Phase 3: Package existence in Debian {DEBIAN_RELEASE} ({len(all_packages)} packages) ===")
        existence_cache = {}
        for pkg in sorted(all_packages):
            try:
                if not check_binary_package_exists(pkg, existence_cache):
                    missing_packages.append(pkg)
                    print(f"  NOT FOUND: {pkg}")
                elif args.verbose:
                    print(f"  OK: {pkg}")
            except APIError as e:
                api_error = str(e)
                eprint(f"  API ERROR: {e}")
                break

        if api_error:
            eprint(f"\nFAIL: API error during existence check (fail closed): {api_error}")
            sys.exit(5)

        if missing_packages:
            eprint(f"\nFAIL: {len(missing_packages)} package(s) not found in Debian {DEBIAN_RELEASE}")
            sys.exit(2)
        print(f"  All {len(all_packages)} packages exist in Debian {DEBIAN_RELEASE}\n")
    else:
        print("=== Phase 3: Skipped (--skip-existence) ===\n")

    # --- Phase 4: CVE scanning (source namespace, S6 fix) ---
    if not args.skip_cve:
        print(f"=== Phase 4: CVE scanning via OSV.dev ({len(all_packages)} packages) ===")
        
        # First, map binary→source package names (S6 fix)
        print("  Mapping binary→source package names...")
        source_cache = {}
        binary_to_source = {}
        for pkg in sorted(all_packages):
            try:
                source = get_source_package(pkg, source_cache)
                binary_to_source[pkg] = source
                if source != pkg and args.verbose:
                    print(f"    {pkg} → source: {source}")
            except APIError as e:
                eprint(f"\nFAIL: API error mapping {pkg} (fail closed): {e}")
                sys.exit(5)

        # Then query OSV with source names
        cve_cache = {}
        all_vulns = {}
        critical_vulns = []
        unique_sources = set(binary_to_source.values())

        for source in sorted(unique_sources):
            try:
                vulns = check_package_cves(source, cve_cache)
            except APIError as e:
                eprint(f"\nFAIL: API error querying OSV for {source} (fail closed): {e}")
                sys.exit(5)

            if vulns:
                # Map back to binary names for display
                binaries = [b for b, s in binary_to_source.items() if s == source]
                for binary in binaries:
                    all_vulns[binary] = vulns
                for v in vulns:
                    sev = v["severity"]
                    aliases = ", ".join(v["aliases"][:3]) if v["aliases"] else v["id"]
                    tag = ""
                    if sev in FAIL_SEVERITIES or (fail_on_any_cve and sev != "UNKNOWN"):
                        tag = "  <<< BLOCKING"
                        for binary in binaries:
                            critical_vulns.append((binary, v))
                    print(f"  {source}: {v['id']} [{sev}] {v['summary'][:80]}{tag}")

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
