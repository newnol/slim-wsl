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
3. Open a pull request

## Available profiles

| Profile | Packages | Description |
| --- | --- | --- |
| `multimedia` | ffmpeg, imagemagick, vlc, gimp, inkscape | Audio/video/image editing |
| `database` | postgresql, mysql-client, sqlite3, redis-tools | Database servers and clients |
| `netsec` | nmap, wireshark, tcpdump, netcat-openbsd | Network analysis and security |
| `writing` | pandoc, texlive-base, aspell, libreoffice-writer | Documentation and publishing |
| `cloudops` | awscli, kubectl, terraform, ansible, docker.io | Cloud and infrastructure |
