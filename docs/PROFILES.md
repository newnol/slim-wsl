# Community Profiles — Detailed Guide

Community profiles let you extend `slim` with your own package stacks — **no Rust code changes required**. A profile is a plain-text file; drop it in a discovered directory and `slim` treats it like a built-in.

## What is a profile?

A profile is a named list of APT packages. When you run `slim install <name>`, the CLI:

1. Resolves the profile (built-in or community).
2. Compares its packages against what `dpkg` reports as installed.
3. Prints a **preview** of missing packages (dry-run by default).
4. Installs only when you pass `--apply`.

Profiles come from two sources:

- **Built-in** — compiled into the binary: `dev`, `ai`, `git`, `python`, `node`, `rust`, `go`.
- **Community** — `.profile` files discovered from standard directories at runtime.

## File format

One APT package name per line. `#` starts a comment (full-line or inline). Blank lines are ignored. Duplicate packages are deduplicated.

```
# My custom stack
git           # version control
curl          # HTTP client
htop

tmux          # terminal multiplexer
```

### Profile name rules (the filename)

The filename without the `.profile` extension becomes the profile name:

| Rule | Example |
| --- | --- |
| Lowercase letters, digits, `-`, `_` only | `my-stack` ✅, `My-Stack` ❌ |
| Must start with a lowercase letter | `python_ml` ✅, `-lead` ❌, `0stack` ❌ |
| Max 31 characters | `a`…`z` (31 chars) ✅, 32 chars ❌ |
| No spaces or other characters | `has space` ❌ |

### Package name rules (each line)

Validated per Debian policy (simplified), matching the Rust binary exactly:

- Start with an alphanumeric character
- Then alphanumeric, `+`, `-`, `.` only
- Max 255 characters
- Examples: `git` ✅, `libssl-dev` ✅, `g++` ✅, `python3.11` ✅ · `-git` ❌, `has space` ❌, `slash/name` ❌

A file with **no valid packages** (e.g. only comments) is rejected.

## Search paths and override order

`slim` scans these directories in order; **later sources override earlier ones** with the same profile name:

| # | Path | Scope |
| --- | --- | --- |
| 1 | *(built-in, compiled in)* | Ships with the image |
| 2 | `/usr/share/slim/profiles/` | Distro-packaged |
| 3 | `/usr/local/share/slim/profiles/` | System administrator |
| 4 | `$XDG_CONFIG_HOME/slim/profiles/` or `~/.config/slim/profiles/` | Per-user config |
| 5 | `$XDG_DATA_HOME/slim/profiles/` or `~/.local/share/slim/profiles/` | Per-user data |

A community profile with the same name as a built-in **overrides** it. For example, `~/.config/slim/profiles/git.profile` replaces the built-in `git` profile.

> ⚠️ **Override warnings:** when a community profile shadows a built-in, `slim list`, `slim profiles`, `slim install` and `slim remove` print a prominent warning showing the source file and replacement packages. CI blocks PRs that override built-ins by default (`SLIM_CI_FAIL_ON_OVERRIDE=1`).

**Hardening notes:** symlinked `.profile` files are skipped (not followed), and empty or non-absolute `XDG_*_HOME` values are rejected to prevent path tricks.

## Quick start: create and use a profile

```bash
# 1. Create the file (per-user config path is recommended)
mkdir -p ~/.config/slim/profiles
cat > ~/.config/slim/profiles/my-stack.profile <<'EOF'
# My personal toolkit
curl
wget
htop
tmux
EOF

# 2. Verify slim discovers it
slim profiles            # lists built-in + community profiles and search paths
slim list                # shows readiness: installed/total per profile

# 3. Preview, then install
slim install my-stack           # dry-run: prints the apt-get plan, changes nothing
slim install my-stack --apply   # actually installs missing packages
```

System-wide installation (all users) uses `/usr/local/share/slim/profiles/` and requires root.

## Built-in profiles reference

| Profile | Packages |
| --- | --- |
| `dev` | git, openssh-client, build-essential, python3, python3-venv, nodejs, npm, ripgrep, jq |
| `ai` | git, openssh-client, python3, python3-venv, python3-numpy, python3-scipy, python3-sklearn, jq |
| `git` | git, openssh-client |
| `python` | python3, python3-venv, python3-pip |
| `node` | nodejs, npm |
| `rust` | rustc, cargo, build-essential |
| `go` | golang-go |

**Zellij is not a profile.** `slim install zellij` downloads the pinned GitHub release (currently 0.46.2), verifies it against a compiled-in SHA256, and installs it at `~/.local/bin/zellij`. It cannot be overridden by a `.profile` file.

## Available community profiles

Ready-made examples live in [`community/profiles/`](../community/profiles/):

| Profile | Packages | Description |
| --- | --- | --- |
| `multimedia` | ffmpeg, imagemagick, vlc, gimp, inkscape | Audio/video/image editing |
| `database` | postgresql, postgresql-client, mysql-client, sqlite3, redis-tools | Database servers and clients |
| `netsec` | nmap, wireshark, tcpdump, netcat-openbsd, openssh-client, curl, wget | Network analysis and security |
| `writing` | pandoc, texlive-base, aspell, hunspell, libreoffice-writer | Documentation and publishing |
| `cloudops` | awscli, kubectl, terraform, ansible, docker.io, docker-compose | Cloud and infrastructure |

Use one directly:

```bash
cp community/profiles/multimedia.profile ~/.config/slim/profiles/
slim install multimedia --apply
```

## Validation

### Locally (before submitting)

```bash
# Full validation (requires network: Debian repos + OSV.dev)
python3 tools/validate_profiles.py --dir community/profiles --verbose

# Quick format-only check (no network)
python3 tools/validate_profiles.py --dir community/profiles --skip-cve --skip-existence
```

### In CI

Every PR modifying `community/profiles/` triggers automated checks — using a **trusted validator checked out from the base branch**, so a PR cannot modify the script that validates it:

| Check | What it does | Blocks PR? |
| --- | --- | --- |
| **Format** | Filename rules and package name syntax (same rules as the Rust binary) | Yes |
| **Override detection** | Warns if your profile name shadows a built-in (`dev`, `ai`, `git`, …) | Yes (configurable) |
| **Package existence** | Queries Debian trixie repos to confirm every package exists as a binary package | Yes |
| **CVE scanning** | Maps binary→source packages and scans against OSV.dev for known vulnerabilities | Yes (CRITICAL/HIGH) |

Additionally, the **Security Scan** workflow runs Grype and Trivy over all community profile packages on every such PR.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | All checks passed |
| 1 | Format errors (invalid names, syntax) |
| 2 | Packages not found in Debian repos |
| 3 | CRITICAL/HIGH vulnerabilities detected |
| 4 | Built-in profile override (when blocking enabled) |
| 5 | API error (fails closed — network/API failure during validation) |

### CI configuration

| Variable | Default | Effect |
| --- | --- | --- |
| `SLIM_CI_FAIL_ON_OVERRIDE=1` | Set in workflow | Block PRs that override built-in profiles |
| `SLIM_CI_FAIL_ON_CVE=1` | Unset | Block on ANY CVE, not just CRITICAL/HIGH |

## Sharing your profile

1. **Fork** the repo.
2. **Add** your `.profile` file to `community/profiles/`. Use a descriptive comment header (purpose, install command, copy target) like the existing examples.
3. **Validate locally** (command above).
4. **Open a pull request** — CI validates format, package existence and CVEs automatically. See [CONTRIBUTING.md](../CONTRIBUTING.md) for the PR process.

Tips for a good community profile:

- Keep it **focused** — one purpose per profile (e.g. `netsec`, not `everything`).
- Prefer **Debian trixie** package names; CI verifies they exist.
- Avoid packages with known **CRITICAL/HIGH CVEs** — CI blocks them.
- Don't override built-in names unless there's a compelling reason (CI blocks it by default).
