![Slim WSL — Debian 13, WSL 2, x64 and ARM64](assets/banner.png)

# Slim WSL

**A small Debian environment for Windows.** Pick a shell, a development toolchain, or a Python machine learning environment. Each image starts from Debian 13 `minbase`, not a personal WSL export. This is an independent project, not an official Debian distribution.

[![Images](https://github.com/newnol/slim-wsl/actions/workflows/images.yml/badge.svg)](https://github.com/newnol/slim-wsl/actions/workflows/images.yml)
[![Security Scan](https://github.com/newnol/slim-wsl/actions/workflows/security-scan.yml/badge.svg)](https://github.com/newnol/slim-wsl/actions/workflows/security-scan.yml)
[![PR Checks](https://github.com/newnol/slim-wsl/actions/workflows/pr-checks.yml/badge.svg)](https://github.com/newnol/slim-wsl/actions/workflows/pr-checks.yml)
[![Downloads](https://img.shields.io/github/downloads/newnol/slim-wsl/total?color=16a078)](https://github.com/newnol/slim-wsl/releases)
[![License](https://img.shields.io/badge/build_scripts-MIT-16a078)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.85%2B-16a078?logo=rust)](Cargo.toml)
[![Binary size](https://img.shields.io/badge/binary-%3C1%20MiB-16a078)](.github/workflows/pr-checks.yml)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-16a078.svg)](CONTRIBUTING.md)

[Download images](https://github.com/newnol/slim-wsl/releases) · [Quick start](#-quick-start) · [Inspect the installer](install.ps1) · [Benchmarks](BENCHMARKS.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Report an issue](https://github.com/newnol/slim-wsl/issues)

## ⚡ Quick Start

Get running in under 30 seconds on Windows with WSL 2 (WSL package **2.4.4 or newer** — check `wsl --version`, run `wsl --update` if necessary):

```powershell
& ([scriptblock]::Create((Invoke-RestMethod https://raw.githubusercontent.com/newnol/slim-wsl/v0.3.0/install.ps1)))
```

1. **Pick an edition** — use **↑ / ↓** and **Enter**, or press **1** for Core, **2** for Dev or **3** for AI. Press **Q** to cancel.
2. **Wait for the download** — the installer selects your native architecture, shows live download speed, progress and elapsed time, and checks the image against the release SHA256SUMS.
3. **Open your distro** — run `wsl -d Slim-Core`, `wsl -d Slim-Dev` or `wsl -d Slim-AI` and create your Linux account.

No existing distribution is removed. Review the script before running it. To skip the menu, append `-Edition Core`, `-Edition Dev` or `-Edition AI`. Redirected sessions and `-DownloadOnly` default to Core unless an edition is specified.

[![Animated installer demo: choose Core, Dev or AI, download and verify the image](assets/installer.gif)](https://raw.githubusercontent.com/newnol/slim-wsl/main/assets/installer.mp4)

[Watch the 12-second MP4](https://raw.githubusercontent.com/newnol/slim-wsl/main/assets/installer.mp4) · [Render the demo](tools/demo.py) · Illustrative animation, not a timed installation.

**Prefer a manual install?** Download the `.wsl` file for your edition and CPU (`amd64` for Intel/AMD or `arm64` for Windows on Arm). Compare `Get-FileHash .\Slim-Core-0.3.0-amd64.wsl` with `SHA256SUMS`, then double-click the image. Checksums detect corrupted downloads, not a compromised release account.

## 🤔 Why Slim WSL?

Fresh, checksum-verified x64 images on one Windows 11 host (build 26200, WSL 3.0.3). Lower is smaller or faster. This is a snapshot, **not** a performance guarantee — see [full methodology and raw samples](BENCHMARKS.md).

| Image | Download | Root disk | Process memory (PSS) | Restart | Warm |
| --- | ---: | ---: | ---: | ---: | ---: |
| **Slim Core 0.1.0** | **63.2 MiB** | **166.9 MiB** | **1.7 MiB** | **994 ms** | 816 ms |
| Debian WSL 1.26.0.0 | 85.1 MiB | 252.1 MiB | 44.5 MiB | 2423 ms | **778 ms** |
| Ubuntu 24.04.5 WSL | 371.0 MiB | 1312.3 MiB | 114.5 MiB | 5324 ms | 891 ms |

Slim Core used less disk and process memory than the official Debian image and restarted faster in this run. Debian's warm launch was slightly faster. The distributions ship different default services and packages.

- **📦 Small by construction** — Debian 13 `minbase` built with `mmdebstrap`, not a personal WSL export. APT skips recommendations and translation indexes.
- **🚀 Fast** — no systemd, no background services, no Windows PATH injection. Just Bash and the tools you pick.
- **🔒 Safe by default** — every `slim` command is a dry-run until you pass `--apply`. Downloads are SHA256-verified. Three vulnerability scanners gate every build.
- **🧩 Yours to extend** — drop a plain-text `.profile` file in a folder and `slim` learns a new stack. No code changes needed.

## ✨ Features

- 📦 **Three editions** — Core (minimal shell), Dev (Git, GCC, Python, Node.js), AI (NumPy, SciPy, scikit-learn)
- 🦀 **Native Rust CLI** — standard library only, zero dependencies, `#![forbid(unsafe_code)]`, binary under 1 MiB
- 🎛️ **Interactive menu** — `slim menu` picks tools and stacks in a terminal UI with descriptions and examples
- 🧩 **Community profiles** — plain-text `.profile` files, one APT package per line; share yours via PR
- 🔍 **Dry-run by default** — preview every change; only `--apply` touches your system
- ✅ **Verified downloads** — images and Zellij checked against pinned SHA256 checksums
- 🛡️ **Triple-scanned CI** — [Grype](https://github.com/anchore/grype), [Trivy](https://github.com/aquasecurity/trivy) and [OSV.dev](https://osv.dev) scan profiles, the Rust binary and built images; SBOMs (SPDX + CycloneDX) for every release
- 🖥️ **x64 and ARM64** — six variants built on native runners
- 📅 **Weekly fresh builds** — every Monday 04:23 UTC from Debian stable, updates and security repositories
- 🩺 **Self-diagnosis** — `slim doctor` runs five read-only checks with no network requests
- 🧭 **Guided setup** — `slim init` recommends profiles; non-interactive mode previews until `--apply`
- 📊 **Live dashboard** — `slim stats` reports CPU, RAM, disk and network without network access
- 📄 **Portable reports** — `slim report` renders Markdown, HTML or JSON, with an optional `--no-cve` offline mode
- 🐚 **Shell completions** — `slim completions bash|zsh|fish` generates completions for the full CLI

## 📦 Choose an edition

| Edition | Included | Best for |
| --- | --- | --- |
| **Core** | Bash, sudo, APT, curl, CA certificates, nano, less, procps, iproute2 and ping | A minimal interactive shell |
| **Dev** | Core + Git, SSH client, GCC, Make, Python, venv, Node.js, npm, ripgrep and jq | Building and testing software |
| **AI** | Core + Git, SSH client, Python, venv, NumPy, SciPy, scikit-learn and jq | CPU-based data analysis and ML, without bundled models, keys or GPU drivers |

![Slim Core terminal capture](assets/terminal.png)

*Rendered from a terminal session inside the Core 0.1.0 root filesystem, with a custom prompt.*

## 🚀 Inside Slim WSL

Starting with v0.3.0, every edition includes a native Rust CLI and a first-boot wizard. The CLI uses the standard library only. There is no background service.

```bash
slim info                 # edition, kernel, architecture and package count
slim doctor               # five read-only checks; no network requests
slim init --quick         # preview the dev setup (add --apply to install)
slim stats                # read-only CPU, RAM, disk and network dashboard
slim report --no-cve      # offline Markdown report (HTML/JSON also available)
slim completions bash     # generate Bash completions (zsh/fish also available)
slim list                 # packages missing from each profile, plus Zellij
slim profiles             # list all profiles (built-in + community) and search paths
slim install rust git     # preview changes without sudo
slim install rust git --apply
slim install zellij       # preview the pinned GitHub release download
slim remove git zellij    # preview removal (add --apply to remove)
slim update               # preview APT refresh, upgrade and a Zellij version check
slim clean                # preview apt-get clean (cached archives only)
```

Profiles: **dev**, **ai**, **git**, **python**, **node**, **rust**, **go**. Zellij is not an APT profile: `slim install zellij` downloads the pinned GitHub release with a verified SHA256, and `slim update` offers that pinned version when the installed binary differs or cannot report its version. `slim remove` only targets packages the named profiles actually have installed and keeps dependencies; inspect orphans with `apt-get autoremove --dry-run`. Adding tools does not change the image edition. Only `--apply` runs package changes. A preview shows direct packages, not the full dependency tree. Older installs do not acquire this CLI via APT. Keep your existing distro; use a distinct name when testing a new image.

## 🎛️ Interactive setup (main branch, not in v0.3.0)

Run `slim menu` or `slim setup` in a terminal of at least 72 columns by 20 rows. Move with the arrows or j/k. The right pane shows the language, purpose, source and an example. Press Space to toggle tools and stacks, Enter to review and y to install. Press q or Esc to exit. A plus marks an installed package or complete stack.

APT packages are deduplicated. Zellij is downloaded separately from its official GitHub release, checked against a pinned SHA256 and installed at `~/.local/bin/zellij` without overwriting an existing file. After a confirmed install, the menu offers to append the Atuin or zoxide Bash hook to `~/.bashrc`, first keeping a timestamped backup that is never overwritten and skipping hooks already present. It makes no other startup-file changes.

## 🧭 Init, stats, reports and completions

- `slim init` runs an interactive recommendation wizard. `slim init --quick` selects the Dev profile and `slim init --profile NAME` selects one profile; both preview by default, and `--apply` / `--dry-run` are valid only in these non-interactive modes.
- `slim stats` is read-only and makes no network requests. Use `--json` for machine-readable output or `--watch N` to refresh every N seconds; combining them emits one JSON object per line (NDJSON).
- `slim report` writes Markdown to stdout by default. `--format html|json`, `--title` and `--output` customize the report; `--no-cve` skips the OSV.dev network scan. An existing output file requires `--force`, and replacement is atomic.
- `slim completions bash|zsh|fish` prints a completion script. `slim completions install [SHELL]` previews the standard per-user target by default (same as `--dry-run`); `--apply` creates or replaces the file.

## 🧩 Community profiles (extensible)

Slim discovers additional profiles from `.profile` files — plain text, one APT package per line, `#` for comments. No Rust code changes needed.

```bash
slim profiles                    # list all profiles + search paths
slim install my-stack            # works with any discovered profile
slim install my-stack --apply
```

**Search paths** (later overrides earlier):

| Path | Scope |
| --- | --- |
| `/usr/share/slim/profiles/` | Distro-packaged |
| `/usr/local/share/slim/profiles/` | System administrator |
| `~/.config/slim/profiles/` | Per-user config |
| `~/.local/share/slim/profiles/` | Per-user data |

**Create your own** — save as `~/.config/slim/profiles/my-stack.profile`:

```
# My personal toolkit
curl
wget
htop
tmux
```

The filename (without `.profile`) becomes the profile name: lowercase, digits, `-`, `_`, max 31 chars. A community profile with the same name as a built-in **overrides** it.

Ready-made examples live in [`community/profiles/`](community/profiles/) — multimedia, database, netsec, writing, cloudops. See [community/README.md](community/README.md) for the full guide and [docs/PROFILES.md](docs/PROFILES.md) for the detailed specification. Share yours via pull request.

**CI/CD:** Every PR modifying `community/profiles/` is automatically validated for format errors, package existence in Debian repos, known CVEs (via OSV.dev), and built-in profile overrides. Rust code PRs run `cargo fmt`, `clippy`, `cargo audit`, and the full test suite. See [docs/CI-CD.md](docs/CI-CD.md) for pipeline details.

## 🔒 Security

Security is enforced in layers, not promised in prose:

- **🦀 Memory-safe core** — the CLI is Rust with `#![forbid(unsafe_code)]`, zero external dependencies and no build scripts. CI verifies the attribute is present and compiler-enforced.
- **🔍 Dry-run by default** — `slim install`, `slim remove`, `slim update` and `slim clean` only print a plan until you explicitly pass `--apply`.
- **✅ Verified downloads** — WSL images are checked against release SHA256SUMS; Zellij is downloaded from its official GitHub release and verified against a pinned SHA256 before installation.
- **🛡️ Triple scanner CI** — [Grype](https://github.com/anchore/grype) (Anchore), [Trivy](https://github.com/aquasecurity/trivy) (Aqua Security) and [OSV.dev](https://osv.dev) (Google) scan community profile packages, the Rust binary and built WSL images on every PR, every push to `main`, and weekly.
- **📜 SBOMs** — SPDX and CycloneDX bills of materials are generated for every release and the Rust binary.
- **🛂 Protected pipeline** — profile PRs are validated by a trusted validator checked out from the base branch (a PR cannot modify the script that validates it), and security-critical files require maintainer review via CODEOWNERS.

Run the [scanner benchmark](tools/benchmark_scanners.py) locally to compare detection rates and speed:

```bash
python3 tools/benchmark_scanners.py --packages curl,wget,git --iterations 3
python3 tools/generate_sbom.py dist/*.wsl --output sbom/
```

See [SECURITY.md](SECURITY.md) for the security policy, supported versions and how to report a vulnerability.

## ⚙️ Defaults and updates

- `systemd`, `/etc/fstab` processing and Windows PATH injection are off. Drive mounts, Windows interop and WSL-managed DNS are on. This is **not** a sandbox.
- APT skips recommendations and translation indexes. Add `--install-recommends` when needed.
- Run `sudo apt update && sudo apt upgrade` inside an existing installation. Weekly rebuilds **do not** patch or replace installed systems.

## 🔨 Build and release

On a clean Debian 13 amd64 or arm64 host with Rust 1.85+, Cargo, a C linker, `sudo`, Python 3, `mmdebstrap`, `debian-archive-keyring` and `ca-certificates` installed:

```bash
export EDITION=Core VERSION=local
cargo test --locked --offline
cargo build --release --locked --offline
sudo env EDITION="$EDITION" bash bootstrap.sh
python3 package.py
sudo bash tests/smoke.sh "dist/Slim-$EDITION-$VERSION-$(dpkg --print-architecture).wsl" "$EDITION"
```

Only test trusted images: the smoke test extracts and runs them as root. Builds use current Debian repositories and are not bit-for-bit reproducible. [GitHub Actions](.github/workflows/images.yml) builds six variants on native runners. Pushes to `main` validate them; `vX.Y.Z` tags publish releases after all tests pass. Mondays at 04:23 UTC, fresh builds from Debian stable, updates and security repositories publish as weekly pre-releases. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the codebase layout and [docs/CI-CD.md](docs/CI-CD.md) for the pipelines.

## 🗺️ Roadmap

Indicative direction, not a commitment — priorities shift with community feedback:

- **📦 Ship the interactive CLI in a tagged release** — `slim menu`, `slim setup` and the first-boot wizard currently live on `main` ahead of v0.3.0.
- **🧩 Grow the community profile library** — more curated stacks (editors, containers, science) validated by CI. [Contribute one](docs/PROFILES.md).
- **🛡️ Continuous scanning improvements** — tune Grype/Trivy/OSV thresholds and publish scan summaries with each release.
- **📊 Reproducible benchmarking** — refresh [BENCHMARKS.md](BENCHMARKS.md) against new official images as they ship.
- **🌍 More architectures and editions** — evaluate additional variants based on demand.

Have an idea? [Open an issue](https://github.com/newnol/slim-wsl/issues) or [send a PR](CONTRIBUTING.md).

## 📄 Licensing

[MIT](LICENSE) covers the project scripts and documentation. Debian packages retain their own licenses (`/usr/share/doc/*/copyright`). Each release includes per-image package lists and versioned Debian source links. [Legacy v0.1.0 source index](DEBIAN-SOURCES.txt).
