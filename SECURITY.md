# Security Policy

Slim WSL is a small Debian environment for Windows. Security is enforced in layers — in the code, in the CLI's defaults, and in CI — not just promised in prose. This document describes the policy, how to report vulnerabilities, and the measures in place.

## Supported versions

| Version | Supported |
| --- | --- |
| Latest tagged release (e.g. v0.3.0) | ✅ Yes |
| Weekly pre-releases (`weekly-*`) | ✅ Yes (latest only) |
| Older tagged releases | ⚠️ Upgrade recommended |
| v0.1.0 preview | ❌ No — legacy, do not use |

Notes:

- **Weekly rebuilds do not patch or replace installed systems.** To receive Debian security fixes inside a running installation, use `sudo apt update && sudo apt upgrade` (or `slim update --apply`).
- **Older installs do not acquire the Rust CLI via APT.** The `slim` CLI is baked into each image at build time; upgrading the CLI means installing a newer image alongside your existing one (use a distinct distro name).
- Always verify downloads against the release `SHA256SUMS` before installing.

## Reporting a vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

1. **Preferred:** use [GitHub Private Vulnerability Reporting](https://github.com/newsoc-labs/slim-wsl/security/advisories/new) (Security tab → "Report a vulnerability"). This notifies the maintainers privately.
2. **Alternative:** if private reporting is unavailable, open a [GitHub issue](https://github.com/newsoc-labs/slim-wsl/issues) titled "Security report (private)" **without** sensitive details, and a maintainer will contact you to coordinate a private channel.

Please include:

- A description of the vulnerability and its potential impact
- Steps to reproduce or a proof of concept
- Affected versions, editions and architectures
- Any suggested mitigations (optional)

### What to expect

- **Acknowledgement** of your report within a few days.
- **Assessment** and a request for more information if needed.
- **A fix or mitigation** developed privately, then released with credit to the reporter (unless you prefer to remain anonymous).
- **Disclosure coordination** — we ask that you give us reasonable time to address the issue before public disclosure.

## Security measures

### Code-level

- **Memory-safe Rust** — the `slim` CLI is written in Rust with `#![forbid(unsafe_code)]` at the crate root. CI verifies the attribute is present *and* compiler-enforced; removing it fails the build.
- **Zero external dependencies** — standard library only. No third-party crates means no dependency supply-chain exposure for the CLI. `cargo audit` runs in CI as a belt-and-braces check.
- **No build scripts** — `build.rs` and `build = ...` in `Cargo.toml` are rejected by CI (build scripts can run arbitrary code at build time).
- **Input validation** — profile names and package names are charset-validated against strict rules (see `src/discovery.rs`). All external input is validated before use.
- **Fail closed** — on network, API or parsing errors, validation and installation fail with an error rather than assuming success.

### CLI defaults

- **Dry-run by default** — `slim install`, `slim remove`, `slim update` and `slim clean` only print a plan. Nothing changes until the user explicitly passes `--apply`. No auto-confirm flags (`-y`, `--yes`) exist.
- **Absolute command paths** — all `Command::new()` calls use absolute paths (`/usr/bin/apt-get`, `/usr/bin/curl`, …), never `PATH` lookup, preventing binary-planting attacks.
- **No background service** — the CLI runs on demand and installs no daemons.

### Download verification

- **WSL images** — the installer checks each downloaded image against the release `SHA256SUMS`. Manual installs can compare `Get-FileHash` output themselves.
- **Zellij** — downloaded from its official GitHub release over HTTPS (`--proto =https`), verified against a **pinned SHA256** compiled into the binary, extracted in a staging directory, and installed atomically without overwriting existing files.
- ⚠️ **Honest limitation:** checksums detect corrupted downloads, **not** a compromised release account. They verify integrity, not provenance of the release itself.

### CI/CD scanning

The following scanners run on PRs, pushes to `main`, and weekly (Mondays 04:23 UTC); WSL image scanning runs for image builds:

| Scanner | Vendor | Targets |
| --- | --- | --- |
| [Grype](https://github.com/anchore/grype) v0.124.0 | Anchore | Rust binary SBOM and installed Debian package SBOM |
| [Trivy](https://github.com/aquasecurity/trivy) 0.77.0 | Aqua Security | Rust binary SBOM and installed Debian package SBOM |
| [OSV.dev](https://osv.dev) | Google | Community profile packages (via `tools/validate_profiles.py`) |

- **SBOMs** — SPDX and CycloneDX bills of materials are generated (via [Syft](https://github.com/anchore/syft)) for the Rust binary and every built WSL image, and uploaded as release artifacts.
- **Trusted validator** — community profile PRs are validated by `tools/validate_profiles.py` checked out from the **base branch**, so a PR cannot modify the script that validates it.
- **CODEOWNERS** — security-critical files (`src/main.rs`, `src/profiles.rs`, `src/discovery.rs`, `tools/validate_profiles.py`, `.github/workflows/`) identify files for maintainer review; enforcement requires an active branch ruleset.
- **Binary size budget** — the release binary must stay under 1 MiB, limiting attack surface and making review tractable.

### Profile discovery hardening

- **Symlinks are skipped** when scanning profile directories (a `.profile` symlink could point anywhere).
- **XDG paths are validated** — empty or non-absolute `XDG_CONFIG_HOME`/`XDG_DATA_HOME` values are rejected to prevent CWD-relative path tricks.
- **Override warnings** — when a community profile shadows a built-in (`dev`, `ai`, `git`, …), `slim` prints a prominent warning before any install or removal.

Full pipeline details: [docs/CI-CD.md](docs/CI-CD.md).

## Known limitations

Being transparent about what Slim WSL is **not**:

- **Not a sandbox.** Drive mounts, Windows interop and WSL-managed DNS are on. `systemd`, `/etc/fstab` processing and Windows PATH injection are off, but this is a convenience distribution, not a security boundary.
- **Builds are not bit-for-bit reproducible** — they use current Debian repositories, so package versions (and hashes) vary between builds. Each release ships per-image package lists and Debian source links for auditability.
- **Debian packages retain their own licenses and security posture** — see `/usr/share/doc/*/copyright` inside the image. Slim WSL's scans block fixable HIGH/CRITICAL findings in the built package SBOM; OSV validates proposed community packages; new CVEs are addressed via `apt upgrade` inside the installation.
- **The smoke test runs images as root** — only build and test images you trust.

## Scope

This policy covers the Slim WSL project: the `slim` Rust CLI, the installer (`install.ps1`), build and packaging scripts, community profiles, and CI/CD workflows in this repository. Vulnerabilities in upstream Debian packages or Zellij itself should be reported to their respective projects.
