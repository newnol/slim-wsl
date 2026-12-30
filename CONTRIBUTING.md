# Contributing to Slim WSL

Thanks for considering a contribution! Slim WSL is a small Debian environment for Windows with a native Rust CLI. Contributions of all kinds are welcome: community profiles, Rust code, documentation, benchmarks, and bug reports.

- 📦 **Submitting a community profile?** See [docs/PROFILES.md](docs/PROFILES.md) — no Rust code required.
- 🦀 **Contributing Rust code?** Read on.
- 📖 **Improving docs?** Docs live in `README.md`, `docs/`, and `community/README.md`.

## Ways to contribute

| Contribution | Where | CI that validates it |
| --- | --- | --- |
| Community profiles (`.profile` files) | `community/profiles/` | [Community Profiles](.github/workflows/community-profiles.yml) + [Security Scan](.github/workflows/security-scan.yml) |
| Rust CLI code | `src/` | [PR Checks](.github/workflows/pr-checks.yml) + [Security Scan](.github/workflows/security-scan.yml) |
| Tests | `tests/`, `#[cfg(test)]` modules | [PR Checks](.github/workflows/pr-checks.yml) |
| Documentation | `README.md`, `docs/`, `community/` | None (review only) |
| Bug reports & ideas | [GitHub Issues](https://github.com/newnol/slim-wsl/issues) | — |

## Development setup

### Prerequisites

- **Debian 13** (trixie) amd64 or arm64 host — a clean machine or VM is recommended
- **Rust 1.85+** with Cargo and a C linker
- **Python 3**
- For image builds: `sudo`, `mmdebstrap`, `debian-archive-keyring`, `ca-certificates`

### Build the CLI

```bash
# Clone your fork
git clone https://github.com/<you>/slim-wsl
cd slim-wsl

# Test and build (offline, locked dependencies — there are none)
cargo test --locked --offline
cargo build --release --locked --offline

# The binary must stay under 1 MiB — CI enforces this
stat -c %s target/release/slim
```

### Build a WSL image (optional)

```bash
export EDITION=Core VERSION=local
sudo env EDITION="$EDITION" bash bootstrap.sh   # mmdebstrap minbase rootfs
python3 package.py                              # packs dist/Slim-*.wsl
sudo bash tests/smoke.sh "dist/Slim-$EDITION-$VERSION-$(dpkg --print-architecture).wsl" "$EDITION"
```

Only test trusted images: the smoke test extracts and runs them as root.

### Run the CLI locally

```bash
./target/release/slim help
./target/release/slim profiles
./target/release/slim install rust        # dry-run preview
python3 tests/menu.py target/release/slim # interactive menu test
```

## Code style guide

The project has strict rules, enforced by CI and review. Read `src/` for examples.

### Non-negotiable rules

1. **Standard library only.** Zero external dependencies. No `serde`, no `clap`, no `tokio`. Argument parsing, terminal handling and HTTP downloads are done with `std` and absolute-path `Command` calls (e.g. `/usr/bin/curl`).
2. **No unsafe code.** `src/main.rs` starts with `#![forbid(unsafe_code)]`. CI verifies the attribute is present and compiler-enforced. Do not remove it.
3. **No build scripts.** No `build.rs`, no `build = ...` in `Cargo.toml`. CI rejects both.
4. **Dry-run by default.** Any operation that changes the system (`install`, `remove`, `update`, `clean`) must print a plan and do nothing until the user passes `--apply`. Never use `-y` or equivalent auto-confirm flags.
5. **Absolute paths for `Command::new()`.** Use `/usr/bin/apt-get`, `/usr/bin/curl`, etc. — never rely on `PATH` lookup. See `src/zellij.rs` for the download pattern (curl with `--proto =https`, pinned SHA256, staging directory, atomic install).
6. **Binary size budget.** The release binary must stay under **1 MiB** (`opt-level = "s"`, `strip`, `lto`, `codegen-units = 1`, `panic = "abort"`). CI fails the build above 1048576 bytes.

### Required practices

- **Write tests for all new code.** Unit tests go in `#[cfg(test)] mod tests` at the bottom of each file; CLI integration tests go in `tests/cli.rs`.
- **Validate all external input.** Package names and profile names are charset-validated (see `valid_name`/`valid_package` in `src/discovery.rs`). Follow the existing patterns.
- **Fail closed.** On API errors, network failures, or unreadable input, return an error — never assume success.
- **Format and lint.** Run `cargo fmt` and `cargo clippy --all-targets -- -D warnings` before submitting. CI runs both with warnings denied.

### Before you submit

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked --offline
cargo build --release --locked --offline
test "$(stat -c %s target/release/slim)" -le 1048576 && echo "size OK"
```

## Pull request process

1. **Fork** the repo and create a branch from `main`.
2. **Make your change** following the rules above. Keep PRs focused — one feature or fix per PR.
3. **Run the checks locally** (commands above).
4. **Open a PR** against `main` with a clear description of what and why.
5. **CI runs automatically.** See [docs/CI-CD.md](docs/CI-CD.md) for exactly what each workflow does:
   - **PR Checks** (Rust changes): `cargo fmt --check`, `clippy -D warnings`, build, full test suite, 1 MiB binary size limit, `cargo audit`, `forbid(unsafe_code)` verification, no-build-scripts check.
   - **Community Profiles** (profile changes): format validation, package existence in Debian trixie, CVE scan via OSV.dev, built-in override detection — using a **trusted validator from the base branch**, so a PR cannot modify the script that validates it.
   - **Security Scan**: Grype, Trivy and OSV.dev across profiles, the Rust binary and SBOMs.
6. **Maintainer review.** Security-critical files (`src/main.rs`, `src/profiles.rs`, `src/discovery.rs`, `tools/validate_profiles.py`, `.github/workflows/`) are protected by [CODEOWNERS](.github/CODEOWNERS) and require maintainer review.
7. **Address feedback** and keep the PR up to date with `main`.

### PR guidelines

- Describe **what** changed and **why**. Link related issues.
- For profiles: include the package list rationale and confirm you ran `python3 tools/validate_profiles.py --dir community/profiles --verbose` locally.
- For Rust: mention which tests cover the new code and confirm the binary size is within budget.
- Small, reviewable PRs merge faster than large ones.

## Community profiles (no code required)

The fastest way to contribute is a `.profile` file — plain text, one APT package per line. CI validates format, package existence and CVEs automatically.

```bash
# 1. Create your profile
cat > community/profiles/my-stack.profile <<'EOF'
# My toolkit
curl
htop
tmux
EOF

# 2. Validate locally
python3 tools/validate_profiles.py --dir community/profiles --verbose

# 3. Open a PR
```

Full specification: **[docs/PROFILES.md](docs/PROFILES.md)**. Examples: [`community/profiles/`](community/profiles/).

## Reporting bugs

Open an [issue](https://github.com/newnol/slim-wsl/issues) with:

- Your edition (Core/Dev/AI), version (`slim info`), and architecture
- Windows build and WSL version (`wsl --version`)
- Steps to reproduce, expected vs. actual behavior
- Relevant output (redact secrets)

**Found a security vulnerability?** Please do **not** open a public issue. See [SECURITY.md](SECURITY.md) for responsible reporting.

## License

By contributing, you agree that your contributions are licensed under the project's [MIT License](LICENSE).
