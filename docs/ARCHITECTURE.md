# Architecture Overview

Slim WSL is two things that ship together: **WSL images** built from Debian 13 `minbase`, and a **native Rust CLI** (`slim`) baked into every image. This document maps the codebase.

## Repository layout

```
slim-wsl/
├── src/                    # The slim CLI (Rust, std-only, zero dependencies)
│   ├── main.rs             #   Entry point, command dispatch, apt helper
│   ├── profiles.rs         #   Built-in profiles, install/remove/list logic
│   ├── discovery.rs        #   Community .profile file discovery & validation
│   ├── menu.rs             #   Interactive terminal UI (slim menu / setup)
│   ├── setup.rs            #   First-boot wizard (user account creation)
│   ├── info.rs             #   slim info — edition/kernel/package count
│   ├── doctor.rs           #   slim doctor — five read-only checks
│   ├── audit.rs            #   slim audit — OSV.dev CVE scan
│   ├── init.rs             #   slim init — guided setup wizard
│   ├── stats.rs            #   slim stats — read-only system dashboard
│   ├── report.rs           #   slim report — Markdown/HTML/JSON reports
│   ├── completions.rs      #   slim completions — bash/zsh/fish scripts
│   ├── output.rs           #   Shared atomic text-file replacement
│   └── zellij.rs           #   Pinned Zellij download + SHA256 verification
├── tests/
│   ├── cli.rs              #   CLI integration tests (no shell involved)
│   ├── menu.py             #   Interactive menu test driver
│   └── smoke.sh            #   Image smoke test (extracts and runs as root)
├── community/profiles/     # Community .profile files (multimedia, netsec, …)
├── tools/
│   ├── validate_profiles.py    # Profile validator (format, existence, CVEs)
│   ├── generate_sbom.py        # SBOM generation for .wsl images
│   ├── benchmark_scanners.py   # Grype/Trivy/OSV comparison harness
│   └── demo.py                 # Renders the installer demo animation
├── .github/workflows/
│   ├── images.yml              # Build 6 image variants, scan, publish releases
│   ├── pr-checks.yml           # fmt, clippy, tests, size limit, cargo audit
│   ├── security-scan.yml       # Grype + Trivy + OSV.dev scanning
│   └── community-profiles.yml  # Trusted validation of profile PRs
├── bootstrap.sh            # mmdebstrap minbase rootfs builder
├── package.py              # Packs rootfs + CLI into a .wsl image
├── install.ps1             # Windows PowerShell installer (menu, download, verify)
├── benchmark.py            # WSL 2 benchmark harness (see BENCHMARKS.md)
└── dist/                   # Build output: .wsl images, SHA256SUMS, package lists
```

## Design principles

1. **Standard library only.** Zero external crates. No `clap`, `serde`, or `tokio` — argument parsing, TUI, and downloads are hand-rolled with `std` and absolute-path `Command` calls.
2. **`#![forbid(unsafe_code)]`** at the crate root, verified in CI as present and compiler-enforced.
3. **No build scripts.** No `build.rs`; CI rejects them.
4. **Dry-run by default.** Every mutating command prints a plan and waits for `--apply`.
5. **Small binary.** Release profile uses `opt-level = "s"`, `strip`, `lto`, `codegen-units = 1`, `panic = "abort"`. CI enforces a **1 MiB** ceiling.
6. **Fail closed.** Errors (network, parsing, validation) produce errors, never silent success.

## The Rust CLI (`src/`)

### Command dispatch — `main.rs`

`main()` checks `argv[0]`: when invoked as `/usr/local/sbin/slim-first-boot` it runs the first-boot wizard (`setup::run()`); otherwise it dispatches subcommands:

| Command | Module | Mutating? |
| --- | --- | --- |
| `slim menu` / `slim setup` | `menu.rs` | Only after confirmation |
| `slim info` | `info.rs` | No |
| `slim doctor` | `doctor.rs` | No (read-only, no network) |
| `slim init` | `init.rs` | Only with `--apply` or interactive confirmation |
| `slim stats` | `stats.rs` | No (read-only, no network) |
| `slim audit` | `audit.rs` | No (network scan only) |
| `slim report` | `report.rs` | No system changes; `--output` writes a file |
| `slim completions` | `completions.rs` | Printing/preview is read-only; `install --apply` writes the script |
| `slim list` | `profiles.rs` | No |
| `slim profiles` | `profiles.rs` | No |
| `slim install <profile>…` | `profiles.rs` | Only with `--apply` |
| `slim remove <profile>…` | `profiles.rs` | Only with `--apply` |
| `slim update` / `slim clean` | `main.rs` | Only with `--apply` |

The shared `apt()` helper invokes `/usr/bin/sudo /usr/bin/apt-get …` with absolute paths. Errors propagate as `Result<(), String>` and print as `slim: <error>` with a non-zero exit code.

### Profiles — `profiles.rs`

- **Built-in profiles** are compile-time constants: `DEV`, `AI`, and the `BUILTIN_PROFILES` table (`rust`, `go`, `dev`, `ai`, `python`, `node`, `git`).
- **`all_profiles()`** merges built-ins with discovered community profiles into a `BTreeMap<String, Profile>`. Community entries override built-ins; overrides print a warning to stderr (security fix S1).
- **`installed()`** reads the dpkg database via `/usr/bin/dpkg-query -W` and parses `Package\tArchitecture\tStatus` records, filtered to the running architecture (`amd64`/`arm64`) and `… ok installed` status.
- **`install()`** resolves names → unions packages into a `BTreeSet` (dedup) → diffs against installed → prints `sudo apt-get update` / `install --no-remove <pkgs>` plan → runs only with `--apply`. Unknown profiles fail **before** running anything. `--apply` + `--dry-run` together is an error.
- **`remove()`** only targets packages the named profiles actually have installed, keeps dependencies, and points to `apt-get autoremove --dry-run` for orphan inspection.
- **Zellij is special-cased**, not an APT profile: `slim install zellij` delegates to `zellij.rs`.

### Community discovery — `discovery.rs`

- Scans four directories in override order: `/usr/share/slim/profiles/`, `/usr/local/share/slim/profiles/`, `$XDG_CONFIG_HOME/slim/profiles/` (or `~/.config/…`), `$XDG_DATA_HOME/slim/profiles/` (or `~/.local/share/…`). Later wins.
- **Validation:** `valid_name()` (lowercase, digits, `-`, `_`, max 31 chars, starts with a letter) and `valid_package()` (Debian policy, simplified). Inline `#` comments are stripped; duplicates removed; empty profiles rejected.
- **Hardening:** symlinks are skipped via `file_type()` (which does not follow symlinks — fix R2); empty/non-absolute XDG values are rejected (fix S8).

### Interactive menu — `menu.rs`

A hand-rolled terminal UI (no crossterm): raw mode via `/usr/bin/stty`, alternate screen, arrow/j/k navigation, Space to toggle, Enter to review, `y` to install. The catalog lists tools (Atuin, Zellij, tmux, zoxide, fzf, ripgrep, fd, bat, Neovim, btop, jq) and stacks (dev, ai, rust, go, python, node, git) with language, purpose and example per item. Requires ≥ 72×20 terminal. After a confirmed install it offers to append Atuin/zoxide Bash hooks to `~/.bashrc` — with a timestamped backup that is never overwritten, and skipping hooks already present. APT packages are deduplicated before install.

### First-boot wizard — `setup.rs`

Runs as root on first boot (via the `slim-first-boot` argv[0] trick; `package.py` hardlinks it to `slim`). Creates the UID 1000 sudo user: validates the username, checks `getent` for collisions, runs `/usr/sbin/useradd`, then sets a password via `/usr/bin/passwd`. Resumable — if a UID 1000 account already exists it reuses it (after validating the name).

### Info & doctor — `info.rs`, `doctor.rs`

- `info` reads `/etc/slim-release` (edition/version), `/etc/os-release`, `/proc/sys/kernel/osrelease` and counts `Status: … ok installed` stanzas in `/var/lib/dpkg/status`.
- `doctor` runs five read-only checks with **no network**: WSL kernel (`/proc/sys/kernel/osrelease` contains "microsoft"), DNS (`/etc/resolv.conf` has a valid nameserver), APT/dpkg files exist, `/usr/local/bin` in `PATH`, root filesystem mounted `rw` (`/proc/mounts`).

### Init, stats, reports and completions

- `init.rs` reuses profile discovery/install and doctor checks. Interactive installs require confirmation; `--quick` and `--profile` preview unless `--apply` is explicit.
- `stats.rs` reads `/proc`, `df` and `dpkg-query` without network access. JSON watch mode emits NDJSON so every refresh remains independently parseable.
- `report.rs` reuses the audit, doctor, info, profile and rollback collectors. Each renderer escapes dynamic data for its format; file output refuses symlinks/non-regular targets and uses atomic replacement.
- `completions.rs` generates bash, zsh and fish scripts from shared command tables. Unit tests compare the generated scripts with `completions/` and independently check the top-level command list.
- `output.rs` provides create-new temp file + same-directory rename, including temp cleanup on failure, for atomic text output.

### Zellij — `zellij.rs`

The pattern to follow for HTTP downloads (per project rules):

1. Pinned `VERSION` (0.46.2) and per-arch **SHA256 constants** compiled in.
2. Download with `/usr/bin/curl -q -fL --proto =https --retry 2 --max-time 600` into a `mktemp -d` staging directory inside `~/.local/bin`.
3. Verify with `/usr/bin/sha256sum` against the pinned digest; mismatch discards the download.
4. Extract with `/usr/bin/tar --no-same-owner` (and `TAR_OPTIONS` removed from the environment).
5. Install via `fs::hard_link` (no overwrite) or atomic `fs::rename` (update). A `Scratch` RAII guard cleans up the staging directory on drop.

## Image build pipeline

```
bootstrap.sh          package.py           tests/smoke.sh
mmdebstrap minbase ──► .wsl packager ────► extract + chroot checks
(Debian trixie,         (wsl.conf, icon,     (slim info/list/install,
 signed repos)           first-boot link)     visudo, dpkg --audit)
```

- **`bootstrap.sh`** — runs `mmdebstrap --variant=minbase` against Debian trixie (`deb.debian.org` stable, updates, security), including a per-edition package list (Core: sudo, ca-certificates, curl, nano, procps, iproute2, iputils-ping, less; Dev/AI add their stacks). APT options skip translations. Requires root.
- **`package.py`** — assembles the `.wsl` tar: writes `etc/wsl.conf` (`systemd=false`, `mountFsTab=false`, automount+interop on), generates an original 32px terminal-glyph icon, installs the CLI as `/usr/local/bin/slim` hardlinked to `/usr/local/sbin/slim-first-boot`, and emits package/source lists.
- **`tests/smoke.sh`** — extracts the image as root and asserts: no `/etc/resolv.conf` baked in, `defaultName` set, first-boot link correct, `slim info`/`list`/`install --dry-run`/`clean` behave, invalid profiles rejected, `visudo -c` clean, `dpkg --audit` empty, edition-specific tools present (and absent for Core).

## CI/CD

Four GitHub Actions workflows — see **[docs/CI-CD.md](CI-CD.md)** for the full breakdown. Security-critical files are protected by [CODEOWNERS](../.github/CODEOWNERS).

## Where to make changes

| I want to… | Look at |
| --- | --- |
| Add a built-in profile | `BUILTIN_PROFILES` in `src/profiles.rs` (+ tests) |
| Add a community profile | `community/profiles/` — no code change ([guide](PROFILES.md)) |
| Change discovery rules | `src/discovery.rs` (+ mirror rules in `tools/validate_profiles.py`) |
| Add a CLI command | `src/main.rs` dispatch + a module (+ `tests/cli.rs`) |
| Change the menu catalog | `catalog()` in `src/menu.rs` |
| Change image contents | `bootstrap.sh` (packages) / `package.py` (image config) |
| Change CI | `.github/workflows/` (maintainer-reviewed via CODEOWNERS) |
