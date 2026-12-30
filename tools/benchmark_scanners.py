#!/usr/bin/env python3
"""Benchmark vulnerability scanners: Grype vs Trivy vs OSV.dev.

Compares three vulnerability scanners across multiple dimensions:
  - Scan speed (wall time)
  - Detection count (total vulnerabilities found)
  - Severity distribution (CRITICAL/HIGH/MEDIUM/LOW)
  - Package coverage (which packages have known CVEs)
  - API responsiveness (for OSV.dev)

Usage:
  python3 tools/benchmark_scanners.py [--packages pkg1,pkg2,...] [--iterations N]

Requirements:
  - grype (https://github.com/anchore/grype)
  - trivy (https://github.com/aquasecurity/trivy)
  - python3 with urllib (for OSV.dev)

Environment:
  SKIP_GRYPE=1   Skip Grype benchmark
  SKIP_TRIVY=1   Skip Trivy benchmark
  SKIP_OSV=1     Skip OSV.dev benchmark
"""

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.request
import urllib.error
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class ScanResult:
    scanner: str
    package: str
    duration_ms: float
    vulnerabilities: list[dict] = field(default_factory=list)
    error: str | None = None

    @property
    def count(self) -> int:
        return len(self.vulnerabilities)

    @property
    def severity_counts(self) -> dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
        for v in self.vulnerabilities:
            sev = v.get("severity", "UNKNOWN").upper()
            if sev in counts:
                counts[sev] += 1
            else:
                counts["UNKNOWN"] += 1
        return counts


def get_source_package(binary_pkg: str) -> str:
    """Map binary package to source package via packages.debian.org."""
    url = f"https://packages.debian.org/trixie/{binary_pkg}"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "slim-bench/1.0"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            import re
            match = re.search(r'Source Package.*?<a[^>]*>([^<]+)</a>', body, re.DOTALL)
            if match:
                return match.group(1).strip()
    except Exception:
        pass
    return binary_pkg


def benchmark_osv(packages: list[str], iterations: int) -> list[ScanResult]:
    """Benchmark OSV.dev API for vulnerability lookup."""
    results = []
    source_cache = {}

    for pkg in packages:
        # Map to source package
        if pkg not in source_cache:
            source_cache[pkg] = get_source_package(pkg)
        source = source_cache[pkg]

        durations = []
        all_vulns = []
        error = None

        for _ in range(iterations):
            start = time.perf_counter()
            try:
                body = json.dumps({
                    "package": {"name": source, "ecosystem": "Debian"}
                }).encode()
                req = urllib.request.Request(
                    "https://api.osv.dev/v1/query",
                    data=body,
                    headers={"Content-Type": "application/json", "User-Agent": "slim-bench/1.0"},
                )
                with urllib.request.urlopen(req, timeout=20) as resp:
                    data = json.loads(resp.read())
                    vulns = data.get("vulns", [])
                    if not all_vulns:
                        all_vulns = [
                            {
                                "id": v.get("id", "unknown"),
                                "severity": _parse_osv_severity(v),
                                "summary": v.get("summary", "")[:80],
                            }
                            for v in vulns
                        ]
            except Exception as e:
                error = str(e)
            duration = (time.perf_counter() - start) * 1000
            durations.append(duration)
            time.sleep(0.3)  # Rate limit

        avg_duration = sum(durations) / len(durations) if durations else 0
        results.append(ScanResult(
            scanner="OSV.dev",
            package=pkg,
            duration_ms=avg_duration,
            vulnerabilities=all_vulns,
            error=error,
        ))

    return results


def _parse_osv_severity(vuln: dict) -> str:
    """Parse severity from OSV response."""
    db_sev = vuln.get("database_specific", {}).get("severity", "")
    if db_sev.upper() in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        return db_sev.upper()

    for s in vuln.get("severity", []):
        if s.get("type") == "CVSS_V3":
            vector = s.get("score", "")
            if "C:H/I:H/A:H" in vector:
                return "CRITICAL"
            elif "C:H" in vector or "I:H" in vector or "A:H" in vector:
                return "HIGH"
            elif "C:L" in vector or "I:L" in vector or "A:L" in vector:
                return "MEDIUM"
    return "UNKNOWN"


def benchmark_grype(packages: list[str], iterations: int) -> list[ScanResult]:
    """Benchmark Grype scanner."""
    results = []

    # Check if grype is installed
    try:
        subprocess.run(["grype", "version"], capture_output=True, check=True)
    except (subprocess.CalledProcessError, FileNotFoundError):
        print("  Grype not installed, skipping", file=sys.stderr)
        return results

    for pkg in packages:
        durations = []
        all_vulns = []
        error = None

        for _ in range(iterations):
            start = time.perf_counter()
            try:
                # Create a minimal directory with package info for Grype
                with open("/tmp/grype-bench-pkg.txt", "w") as f:
                    f.write(f"{pkg}\n")
                
                proc = subprocess.run(
                    ["grype", "dir:/tmp", "--output", "json", "--file", "/tmp/grype-bench.json"],
                    capture_output=True,
                    timeout=60,
                )
                if proc.returncode == 0 and Path("/tmp/grype-bench.json").exists():
                    data = json.loads(Path("/tmp/grype-bench.json").read_text())
                    if not all_vulns:
                        all_vulns = [
                            {
                                "id": m.get("vulnerability", {}).get("id", "unknown"),
                                "severity": m.get("vulnerability", {}).get("severity", "UNKNOWN").upper(),
                                "summary": m.get("vulnerability", {}).get("description", "")[:80],
                            }
                            for m in data.get("matches", [])
                            if pkg in str(m.get("artifact", {}).get("name", ""))
                        ]
            except subprocess.TimeoutExpired:
                error = "timeout"
            except Exception as e:
                error = str(e)
            duration = (time.perf_counter() - start) * 1000
            durations.append(duration)

        avg_duration = sum(durations) / len(durations) if durations else 0
        results.append(ScanResult(
            scanner="Grype",
            package=pkg,
            duration_ms=avg_duration,
            vulnerabilities=all_vulns,
            error=error,
        ))

    return results


def benchmark_trivy(packages: list[str], iterations: int) -> list[ScanResult]:
    """Benchmark Trivy scanner."""
    results = []

    # Check if trivy is installed
    try:
        subprocess.run(["trivy", "version"], capture_output=True, check=True)
    except (subprocess.CalledProcessError, FileNotFoundError):
        print("  Trivy not installed, skipping", file=sys.stderr)
        return results

    for pkg in packages:
        durations = []
        all_vulns = []
        error = None

        for _ in range(iterations):
            start = time.perf_counter()
            try:
                proc = subprocess.run(
                    ["trivy", "filesystem", "--format", "json", "--output", "/tmp/trivy-bench.json",
                     "--severity", "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL", "--exit-code", "0", "/tmp"],
                    capture_output=True,
                    timeout=60,
                )
                if Path("/tmp/trivy-bench.json").exists():
                    data = json.loads(Path("/tmp/trivy-bench.json").read_text())
                    if not all_vulns:
                        for result in data.get("Results", []):
                            for vuln in result.get("Vulnerabilities", []):
                                if pkg in vuln.get("PkgName", ""):
                                    all_vulns.append({
                                        "id": vuln.get("VulnerabilityID", "unknown"),
                                        "severity": vuln.get("Severity", "UNKNOWN").upper(),
                                        "summary": vuln.get("Title", "")[:80],
                                    })
            except subprocess.TimeoutExpired:
                error = "timeout"
            except Exception as e:
                error = str(e)
            duration = (time.perf_counter() - start) * 1000
            durations.append(duration)

        avg_duration = sum(durations) / len(durations) if durations else 0
        results.append(ScanResult(
            scanner="Trivy",
            package=pkg,
            duration_ms=avg_duration,
            vulnerabilities=all_vulns,
            error=error,
        ))

    return results


def print_report(all_results: list[ScanResult]):
    """Print a formatted benchmark report."""
    # Group by scanner
    by_scanner = {}
    for r in all_results:
        if r.scanner not in by_scanner:
            by_scanner[r.scanner] = []
        by_scanner[r.scanner].append(r)

    print("\n" + "=" * 80)
    print("VULNERABILITY SCANNER BENCHMARK REPORT")
    print("=" * 80)

    # Summary table
    print("\n--- Summary by Scanner ---")
    print(f"{'Scanner':<12} {'Pkgs':>6} {'Avg ms':>10} {'Total CVEs':>12} {'CRIT':>6} {'HIGH':>6} {'MED':>6} {'LOW':>6}")
    print("-" * 80)

    for scanner, results in by_scanner.items():
        total_pkgs = len(results)
        avg_ms = sum(r.duration_ms for r in results) / total_pkgs if total_pkgs else 0
        total_cves = sum(r.count for r in results)
        sev_totals = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
        for r in results:
            for sev, count in r.severity_counts.items():
                sev_totals[sev] += count

        print(f"{scanner:<12} {total_pkgs:>6} {avg_ms:>10.0f} {total_cves:>12} "
              f"{sev_totals['CRITICAL']:>6} {sev_totals['HIGH']:>6} "
              f"{sev_totals['MEDIUM']:>6} {sev_totals['LOW']:>6}")

    # Per-package detail
    print("\n--- Per-Package Detail ---")
    packages = sorted(set(r.package for r in all_results))
    for pkg in packages:
        print(f"\n  {pkg}:")
        for r in all_results:
            if r.package == pkg:
                sev = r.severity_counts
                status = f"ERROR: {r.error}" if r.error else f"{r.count} CVEs"
                print(f"    {r.scanner:<12} {r.duration_ms:>8.0f}ms  "
                      f"C:{sev['CRITICAL']} H:{sev['HIGH']} M:{sev['MEDIUM']} L:{sev['LOW']}  {status}")

    # Speed comparison
    print("\n--- Speed Comparison (lower is faster) ---")
    scanner_speeds = {}
    for scanner, results in by_scanner.items():
        if results:
            avg = sum(r.duration_ms for r in results) / len(results)
            scanner_speeds[scanner] = avg
    if scanner_speeds:
        fastest = min(scanner_speeds, key=scanner_speeds.get)
        for scanner, speed in sorted(scanner_speeds.items(), key=lambda x: x[1]):
            ratio = speed / scanner_speeds[fastest]
            bar = "█" * int(ratio * 20)
            print(f"  {scanner:<12} {speed:>8.0f}ms  {bar} {'(fastest)' if scanner == fastest else f'{ratio:.1f}x slower'}")

    # Detection comparison
    print("\n--- Detection Comparison ---")
    all_pkgs = set(r.package for r in all_results)
    for pkg in sorted(all_pkgs):
        findings = {}
        for r in all_results:
            if r.package == pkg:
                findings[r.scanner] = r.count
        if findings:
            max_count = max(findings.values())
            print(f"  {pkg:<20}", end="")
            for scanner in sorted(findings):
                count = findings[scanner]
                marker = "◄ most" if count == max_count and count > 0 else ""
                print(f"  {scanner}:{count}{marker}", end="")
            print()

    print("\n" + "=" * 80)


def main():
    parser = argparse.ArgumentParser(description="Benchmark vulnerability scanners")
    parser.add_argument("--packages", help="Comma-separated package list")
    parser.add_argument("--iterations", type=int, default=3, help="Iterations per package")
    parser.add_argument("--profiles-dir", default="community/profiles", help="Extract packages from profiles")
    args = parser.parse_args()

    # Get packages
    if args.packages:
        packages = [p.strip() for p in args.packages.split(",")]
    else:
        # Extract from community profiles
        packages = set()
        profile_dir = Path(args.profiles_dir)
        if profile_dir.is_dir():
            for pf in profile_dir.glob("*.profile"):
                for line in pf.read_text().splitlines():
                    line = line.strip()
                    if line and not line.startswith("#"):
                        pkg = line.split("#")[0].strip()
                        if pkg:
                            packages.add(pkg)
        packages = sorted(packages)

    if not packages:
        print("No packages to benchmark", file=sys.stderr)
        sys.exit(1)

    print(f"Benchmarking {len(packages)} packages with {args.iterations} iterations each")
    print(f"Packages: {', '.join(packages[:10])}{'...' if len(packages) > 10 else ''}")

    all_results = []

    if not os.environ.get("SKIP_OSV"):
        print("\n--- Running OSV.dev benchmark ---")
        all_results.extend(benchmark_osv(packages, args.iterations))

    if not os.environ.get("SKIP_GRYPE"):
        print("\n--- Running Grype benchmark ---")
        all_results.extend(benchmark_grype(packages, args.iterations))

    if not os.environ.get("SKIP_TRIVY"):
        print("\n--- Running Trivy benchmark ---")
        all_results.extend(benchmark_trivy(packages, args.iterations))

    if all_results:
        print_report(all_results)

        # Save JSON results
        output = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "packages": packages,
            "iterations": args.iterations,
            "results": [
                {
                    "scanner": r.scanner,
                    "package": r.package,
                    "duration_ms": r.duration_ms,
                    "vulnerability_count": r.count,
                    "severity_counts": r.severity_counts,
                    "error": r.error,
                }
                for r in all_results
            ],
        }
        out_path = Path("benchmark-results.json")
        out_path.write_text(json.dumps(output, indent=2))
        print(f"\nResults saved to {out_path}")
    else:
        print("No scanner results collected", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
