# Community Profiles

Drop-in `.profile` files that extend `slim` with community-contributed package stacks.

## How to use

Copy any `.profile` file to one of the search paths:

```bash
# User-level (recommended)
cp community/profiles/multimedia.profile ~/.config/slim/profiles/

# System-wide (requires root)
sudo cp community/profiles/multimedia.profile /usr/local/share/slim/profiles/
```

Then install:

```bash
slim profiles          # list all available profiles
slim install multimedia # preview
slim install multimedia --apply
```

## File format

One APT package name per line. `#` starts a comment (full-line or inline).

```
# My custom stack
git           # version control
curl          # HTTP client
htop
```

The filename (without `.profile`) becomes the profile name. Rules:
- Lowercase letters, digits, `-`, `_` only
- Must start with a lowercase letter
- Max 31 characters

## Search paths (later overrides earlier)

| Path | Scope |
| --- | --- |
| `/usr/share/slim/profiles/` | Distro-packaged |
| `/usr/local/share/slim/profiles/` | System administrator |
| `~/.config/slim/profiles/` | Per-user config |
| `~/.local/share/slim/profiles/` | Per-user data |

A community profile with the same name as a built-in **overrides** it.
For example, `~/.config/slim/profiles/git.profile` replaces the built-in `git` profile.

## Share your profiles

1. Fork this repo
2. Add your `.profile` file to `community/profiles/`
3. Open a pull request — **CI automatically validates your submission**

## CI/CD Validation

Every PR that modifies `community/profiles/` triggers automated checks:

| Check | What it does | Blocks PR? |
| --- | --- | --- |
| **Format** | Validates filename rules and package name syntax (same rules as the Rust binary) | Yes |
| **Override detection** | Warns if your profile name shadows a built-in (`dev`, `ai`, `git`, etc.) | Yes (configurable) |
| **Package existence** | Queries Debian repos to confirm every package exists | Yes |
| **CVE scanning** | Scans packages against OSV.dev for known vulnerabilities | Yes (CRITICAL/HIGH) |

### Run validation locally before submitting

```bash
# Full validation (requires network)
python3 tools/validate_profiles.py --dir community/profiles --verbose

# Quick format-only check (no network)
python3 tools/validate_profiles.py --dir community/profiles --skip-cve --skip-existence
```

### CI configuration

Environment variables to adjust CI behavior:

| Variable | Default | Effect |
| --- | --- | --- |
| `SLIM_CI_FAIL_ON_OVERRIDE=1` | Set in workflow | Block PRs that override built-in profiles |
| `SLIM_CI_FAIL_ON_CVE=1` | Unset | Block on ANY CVE, not just CRITICAL/HIGH |

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | All checks passed |
| 1 | Format errors (invalid names, syntax) |
| 2 | Packages not found in Debian repos |
| 3 | CRITICAL/HIGH vulnerabilities detected |
| 4 | Built-in profile override (when blocking enabled) |

## Available profiles

| Profile | Packages | Description |
| --- | --- | --- |
| `multimedia` | ffmpeg, imagemagick, vlc, gimp, inkscape | Audio/video/image editing |
| `database` | postgresql, mysql-client, sqlite3, redis-tools | Database servers and clients |
| `netsec` | nmap, wireshark, tcpdump, netcat-openbsd | Network analysis and security |
| `writing` | pandoc, texlive-base, aspell, libreoffice-writer | Documentation and publishing |
| `cloudops` | awscli, kubectl, terraform, ansible, docker.io | Cloud and infrastructure |
