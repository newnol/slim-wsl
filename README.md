![Slim WSL — Debian 13, WSL 2, x64 and ARM64](assets/banner.png)

[![Images](https://github.com/newnol/slim-wsl/actions/workflows/images.yml/badge.svg)](https://github.com/newnol/slim-wsl/actions/workflows/images.yml) [![Downloads](https://img.shields.io/github/downloads/newnol/slim-wsl/total?color=16a078)](https://github.com/newnol/slim-wsl/releases) [![License](https://img.shields.io/badge/build_scripts-MIT-16a078)](LICENSE)

**A small Debian environment for Windows.** Pick a shell, a development toolchain, or a Python machine learning environment. Each image starts from Debian 13 `minbase`, not a personal WSL export. This is an independent project, not an official Debian distribution.

[Download images](https://github.com/newnol/slim-wsl/releases) · [Inspect the installer](install.ps1) · [Benchmarks](BENCHMARKS.md) · [Report an issue](https://github.com/newnol/slim-wsl/issues)

## Install · by newnol

[![Animated installer demo: choose Core, Dev or AI, download and verify the image](assets/installer.gif)](https://raw.githubusercontent.com/newnol/slim-wsl/main/assets/installer.mp4)

[Watch the 12-second MP4](https://raw.githubusercontent.com/newnol/slim-wsl/main/assets/installer.mp4) · [Render the demo](tools/demo.py) · Illustrative animation, not a timed installation.

Use Windows PowerShell with WSL 2 and WSL package **2.4.4 or newer** (`wsl --version`). Run `wsl --update` if necessary. The following command runs the pinned installer with live download speed, progress and elapsed time, selects your native architecture, and checks the image against the release SHA256SUMS. Review the script before running it.

```powershell
& ([scriptblock]::Create((Invoke-RestMethod https://raw.githubusercontent.com/newnol/slim-wsl/v0.3.0/install.ps1)))
```

Use **↑ / ↓** and **Enter**, or press **1** for Core, **2** for Dev or **3** for AI. Press **Q** to cancel. After installation, run `wsl -d Slim-Core`, `wsl -d Slim-Dev` or `wsl -d Slim-AI` to create your Linux account. No existing distribution is removed.

To skip the menu, append `-Edition Core`, `-Edition Dev` or `-Edition AI`. Redirected sessions and `-DownloadOnly` default to Core unless an edition is specified.

Prefer a manual install? Download the `.wsl` file for your edition and CPU (`amd64` for Intel/AMD or `arm64` for Windows on Arm). Compare `Get-FileHash .\Slim-Core-0.3.0-amd64.wsl` with `SHA256SUMS`, then double-click the image. Checksums detect corrupted downloads, not a compromised release account.

## Choose an edition

| Edition | Included | Best for |
| --- | --- | --- |
| **Core** | Bash, sudo, APT, curl, CA certificates, nano, less, procps, iproute2 and ping | A minimal interactive shell |
| **Dev** | Core + Git, SSH client, GCC, Make, Python, venv, Node.js, npm, ripgrep and jq | Building and testing software |
| **AI** | Core + Git, SSH client, Python, venv, NumPy, SciPy, scikit-learn and jq | CPU-based data analysis and ML, without bundled models, keys or GPU drivers |

![Slim Core terminal capture](assets/terminal.png)

*Rendered from a terminal session inside the Core 0.1.0 root filesystem, with a custom prompt.*

## Interactive setup (main branch, not in v0.3.0)

Run `slim menu` or `slim setup` in a terminal of at least 72 columns by 20 rows. Move with the arrows or j/k. The right pane shows the language, purpose, source and an example. Press Space to toggle tools and stacks, Enter to review and y to install. Press q or Esc to exit. A plus marks an installed package or complete stack.

APT packages are deduplicated. Zellij is downloaded separately from its official GitHub release, checked against a pinned SHA256 and installed at `~/.local/bin/zellij` without overwriting an existing file. After a confirmed install, the menu offers to append the Atuin or zoxide Bash hook to `~/.bashrc`, first keeping a timestamped backup that is never overwritten and skipping hooks already present. It makes no other startup-file changes.

## Inside Slim WSL

Starting with v0.3.0, every edition includes a native Rust CLI and a first-boot wizard. The CLI uses the standard library only. There is no background service.

```bash
slim info                 # edition, kernel, architecture and package count
slim doctor               # five read-only checks; no network requests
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

## Community profiles (extensible)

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

Ready-made examples live in [`community/profiles/`](community/profiles/) — multimedia, database, netsec, writing, cloudops. See [community/README.md](community/README.md) for the full guide. Share yours via pull request.

**CI/CD:** Every PR modifying `community/profiles/` is automatically validated for format errors, package existence in Debian repos, known CVEs (via OSV.dev), and built-in profile overrides. Rust code PRs run `cargo fmt`, `clippy`, `cargo audit`, and the full test suite. See [.github/workflows/](.github/workflows/) for pipeline details.

**Security scanning:** Three vulnerability scanners run in CI — [Grype](https://github.com/anchore/grype) (Anchore), [Trivy](https://github.com/aquasecurity/trivy) (Aqua Security), and OSV.dev (Google). Scans cover community profile packages, the Rust binary, and built WSL images. SBOMs (SPDX + CycloneDX) are generated for every release. Run the [scanner benchmark](tools/benchmark_scanners.py) locally to compare detection rates and speed:

```bash
python3 tools/benchmark_scanners.py --packages curl,wget,git --iterations 3
python3 tools/generate_sbom.py dist/*.wsl --output sbom/
```

## Defaults and updates

- `systemd`, `/etc/fstab` processing and Windows PATH injection are off. Drive mounts, Windows interop and WSL-managed DNS are on. This is **not** a sandbox.
- APT skips recommendations and translation indexes. Add `--install-recommends` when needed.
- Run `sudo apt update && sudo apt upgrade` inside an existing installation. Weekly rebuilds **do not** patch or replace installed systems.

## Build and release

On a clean Debian 13 amd64 or arm64 host with Rust 1.85+, Cargo, a C linker, `sudo`, Python 3, `mmdebstrap`, `debian-archive-keyring` and `ca-certificates` installed:

```bash
export EDITION=Core VERSION=local
cargo test --locked --offline
cargo build --release --locked --offline
sudo env EDITION="$EDITION" bash bootstrap.sh
python3 package.py
sudo bash tests/smoke.sh "dist/Slim-$EDITION-$VERSION-$(dpkg --print-architecture).wsl" "$EDITION"
```

Only test trusted images: the smoke test extracts and runs them as root. Builds use current Debian repositories and are not bit-for-bit reproducible. [GitHub Actions](.github/workflows/images.yml) builds six variants on native runners. Pushes to `main` validate them; `vX.Y.Z` tags publish releases after all tests pass. Mondays at 04:23 UTC, fresh builds from Debian stable, updates and security repositories publish as weekly pre-releases.

## Licensing

[MIT](LICENSE) covers the project scripts and documentation. Debian packages retain their own licenses (`/usr/share/doc/*/copyright`). Each release includes per-image package lists and versioned Debian source links. [Legacy v0.1.0 source index](DEBIAN-SOURCES.txt).
