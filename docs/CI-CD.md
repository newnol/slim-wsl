# CI/CD Pipelines

Slim WSL runs four GitHub Actions workflows. Together they build and scan every image, gate every pull request, and publish weekly releases. This document explains what each pipeline does and why.

## Overview

| Workflow | File | Triggers | Purpose |
| --- | --- | --- | --- |
| **Images** | [`images.yml`](../.github/workflows/images.yml) | Push to `main`, `v*` tags, weekly cron (Mon 04:23 UTC), manual | Build 6 image variants, scan them, publish releases |
| **PR Checks** | [`pr-checks.yml`](../.github/workflows/pr-checks.yml) | PRs touching `src/`, `tests/`, `Cargo.*` | Format, lint, test, size limit, dependency audit |
| **Security Scan** | [`security-scan.yml`](../.github/workflows/security-scan.yml) | PRs (profiles/src/Cargo.lock), push to `main`, weekly cron, manual | Grype + Trivy + OSV.dev vulnerability scanning |
| **Community Profiles** | [`community-profiles.yml`](../.github/workflows/community-profiles.yml) | PRs/pushes touching `community/profiles/`, manual | Validate profile format, existence, CVEs, overrides |

---

## 1. Images (`images.yml`)

Builds and publishes the WSL images.

**Matrix:** 3 editions (Core, Dev, AI) × 2 native runners (`ubuntu-24.04`, `ubuntu-24.04-arm`) = **6 variants** (amd64 + arm64).

**Build job steps:**

1. **Test and compile the Rust CLI** — `cargo test --locked --offline`, `cargo build --release --locked --offline`, `python3 tests/menu.py`, and enforce the **1 MiB binary size limit**.
2. **Select version** — `weekly-<run-id>` by default; `vX.Y.Z` tags (strictly matched) become release versions.
3. **Bootstrap** — runs `bootstrap.sh` inside a privileged `debian:trixie-slim` Docker container: installs `mmdebstrap` and builds the minbase rootfs from Debian's **current signed repositories**.
4. **Package and smoke test** — `package.py` builds the `.wsl`, then `tests/smoke.sh` extracts and runs it as root.
5. **Generate SBOM** — extracts the image and runs [Syft](https://github.com/anchore/syft) to produce **SPDX + CycloneDX** SBOMs.
6. **Scan the image** — [Grype](https://github.com/anchore/grype) v0.80.1 and [Trivy](https://github.com/aquasecurity/trivy) 0.58.1 scan the extracted rootfs; results uploaded as artifacts (30-day retention).
7. **Upload the built image** — `dist/*` artifacts (5-day retention).

**Publish job** (tags and scheduled runs only, after all 6 builds pass):

- Downloads all artifacts and **requires exactly 6 `.wsl` files** — incomplete releases are never published ("publish complete releases only").
- Generates `SHA256SUMS` over all images and package lists.
- Creates a GitHub release: tagged `vX.Y.Z` pushes become full releases; scheduled runs become `weekly-<run-id>` **pre-releases**.

> Weekly builds fresh from Debian stable + updates + security repos every **Monday 04:23 UTC**. They do not patch existing installations — run `sudo apt update && sudo apt upgrade` inside your distro.

---

## 2. PR Checks (`pr-checks.yml`)

Gates Rust code changes. Runs on PRs touching `src/`, `tests/`, `Cargo.toml`, `Cargo.lock`.

**`test` job:**

| Step | Command | Why |
| --- | --- | --- |
| Format check | `cargo fmt --check` | Consistent style |
| Clippy | `cargo clippy --all-targets -- -D warnings` | Warnings are errors |
| Build | `cargo build --locked --offline` | Compiles cleanly, locked deps |
| Test | `cargo test --locked --offline` | Full suite (unit + `tests/cli.rs`) |
| Binary size | release build must be **≤ 1 MiB** (1048576 bytes) | Keeps the CLI tiny and reviewable |

**`audit` job:**

| Step | What it does |
| --- | --- |
| `cargo audit` | Scans `Cargo.lock` for known-vulnerable crates (the CLI has zero dependencies, so this is belt-and-braces) |
| Verify `forbid(unsafe_code)` | Greps `src/main.rs` for `#![forbid(unsafe_code)]` **and** rebuilds — the compiler itself enforces the forbid, so removing it fails CI |
| Check for build scripts | Rejects `build.rs` or `build = …` in `Cargo.toml` (build scripts run arbitrary code at build time) |

---

## 3. Security Scan (`security-scan.yml`)

Three independent scanners, defense in depth. Runs on relevant PRs, every push to `main`, and weekly (Mondays 04:23 UTC, same slot as image builds).

**Scanners:** [Grype](https://github.com/anchore/grype) v0.80.1 (Anchore) · [Trivy](https://github.com/aquasecurity/trivy) 0.58.1 (Aqua Security) · [OSV.dev](https://osv.dev) (Google, via `tools/validate_profiles.py`).

**`scan-profiles` job** — community profile packages:

1. Extracts all unique package names from `community/profiles/*.profile`.
2. **Grype** directory scan (`--fail-on high`) → JSON + table, uploaded as artifact.
3. **Trivy** filesystem scan (HIGH, CRITICAL) → JSON + table, uploaded as artifact.
4. **OSV.dev** scan via the profile validator.
5. Prints a **scanner comparison** summary (detection counts per scanner).

**`scan-rust` job** — the CLI binary and its (empty) dependency tree:

1. Builds the release binary.
2. Generates an SBOM with **Syft** (SPDX + CycloneDX).
3. **Grype** and **Trivy** scan the binary directly.
4. **Grype** and **Trivy** scan the SBOM.
5. Uploads all results plus the SBOM (SBOM retained 90 days).

**`report` job** — downloads all artifacts and writes a summary to the GitHub Step Summary (scanners used, targets scanned, where to find results). Runs `if: always()` so the summary appears even when scans fail.

Scan results are uploaded as artifacts with 30-day retention. The workflow requests `security-events: write` permission for future SARIF upload integration.

---

## 4. Community Profiles (`community-profiles.yml`)

Validates profile PRs — with a security twist.

**The trusted-validator pattern (security fix S3):**

1. **Checkout PR code** — sparse checkout of *only* `community/profiles/` from the PR.
2. **Checkout trusted validator** — `tools/validate_profiles.py` from the **base branch** (`github.base_ref`), in a separate directory.
3. Run the **base branch's validator** against the **PR's profiles**.

This means a PR **cannot modify the script that validates it** — a classic CI self-validation attack is structurally prevented.

**What the validator checks** (see [`tools/validate_profiles.py`](../tools/validate_profiles.py)):

| Check | Detail | Exit code on failure |
| --- | --- | --- |
| Format | Filename + package syntax, matching the Rust binary's rules (`\Z` anchors reject trailing newlines) | 1 |
| Package existence | Every package exists as a **binary** package in Debian trixie (queried via packages.debian.org) | 2 |
| CVE scan | Binary→source package mapping, then OSV.dev queries with proper CVSS vector parsing (C/I/A impact metrics) | 3 (CRITICAL/HIGH) |
| Override detection | Community profile shadowing a built-in (`dev`, `ai`, `git`, …) | 4 (when `SLIM_CI_FAIL_ON_OVERRIDE=1`, which the workflow sets) |
| API errors | **Fail closed** — network/API failure exits non-zero (5), never assumes success | 5 |

**Environment variables:**

- `SLIM_CI_FAIL_ON_OVERRIDE=1` — set by the workflow; blocks built-in overrides.
- `SLIM_CI_FAIL_ON_CVE=1` — unset by default; set to block on *any* CVE, not just CRITICAL/HIGH.

---

## Protected files (CODEOWNERS)

[`.github/CODEOWNERS`](../.github/CODEOWNERS) requires maintainer review for security-critical files:

- `/tools/validate_profiles.py` — the profile validator
- `/.github/workflows/` — all CI pipelines
- `/src/discovery.rs`, `/src/profiles.rs`, `/src/main.rs` — security-critical Rust source

## Running checks locally

```bash
# Rust PR checks
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked --offline
cargo build --release --locked --offline
test "$(stat -c %s target/release/slim)" -le 1048576 && echo "size OK"

# Profile validation (what community-profiles.yml runs)
python3 tools/validate_profiles.py --dir community/profiles --verbose

# Scanner comparison (what security-scan.yml compares)
python3 tools/benchmark_scanners.py --packages curl,wget,git --iterations 3

# SBOM generation (what images.yml does with syft)
python3 tools/generate_sbom.py dist/*.wsl --output sbom/
```

## Design principles

- **Fail closed** — validation errors block merges; API failures exit non-zero.
- **Trusted tooling** — validators and workflows come from the base branch, not the PR.
- **Defense in depth** — three independent scanners, because no single vulnerability database is complete.
- **Complete releases only** — publishing requires all 6 image variants; partial releases are impossible.
- **Offline, locked Rust builds** — `--locked --offline` everywhere; the CLI has zero dependencies to fetch.
