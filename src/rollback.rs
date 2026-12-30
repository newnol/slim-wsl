//! `slim rollback` — automatic snapshots before package operations, with restore.
//!
//! Before packages change, a snapshot of the current dpkg status and the
//! manually-installed package list (`apt-mark showmanual`) is saved to
//! `~/.local/state/slim/snapshots/<timestamp>/` (or `$XDG_STATE_HOME/slim/snapshots/`):
//!
//!   - `status`     copy of /var/lib/dpkg/status
//!   - `manual.txt` output of `apt-mark showmanual`
//!   - `meta.json`  timestamp, slim version, trigger command
//!
//! `slim rollback list` shows the available snapshots;
//! `slim rollback <timestamp|latest>` previews a rollback (dry run by default):
//! packages added since the snapshot are removed, packages removed since it
//! are reinstalled. `--apply` performs the rollback, taking a fresh snapshot
//! first so the rollback itself is reversible. Snapshots are pruned
//! automatically: at most MAX_SNAPSHOTS are kept and any older than
//! MAX_AGE_DAYS are deleted.
//!
//! Security: snapshot names are validated as strict timestamps (which also
//! blocks path traversal), directory entries are never followed through
//! symlinks, and every package name is charset-validated before being passed
//! to apt-get. No shell, no `-y`: apt-get asks for confirmation interactively.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DPKG_STATUS: &str = "/var/lib/dpkg/status";
const APT_MARK: &str = "/usr/bin/apt-mark";
const SUDO: &str = "/usr/bin/sudo";
const APT_GET: &str = "/usr/bin/apt-get";
/// Auto-cleanup policy: keep at most this many snapshots (newest win).
const MAX_SNAPSHOTS: usize = 10;
/// Auto-cleanup policy: delete snapshots older than this many days.
const MAX_AGE_DAYS: u64 = 30;

const HELP: &str = "usage: slim rollback <command>\n\
     slim rollback list                        Show available snapshots\n\
     slim rollback <timestamp|latest>          Preview rollback (dry run)\n\
     slim rollback <timestamp|latest> --apply  Remove added packages, reinstall removed ones\n\
     Snapshots live in ~/.local/state/slim/snapshots/ and are saved automatically\n\
     before package operations (see profiles.rs::apply_packages).";

/// Snapshot metadata, stored as `meta.json` next to `status` and `manual.txt`.
#[derive(Debug, Clone, PartialEq)]
struct Meta {
    timestamp: String,
    slim_version: String,
    trigger: String,
}

/// Serializes metadata to the meta.json format (hand-rolled, std-only).
fn meta_json(meta: &Meta) -> String {
    format!(
        "{{\n  \"timestamp\": \"{}\",\n  \"slim_version\": \"{}\",\n  \"trigger\": \"{}\"\n}}\n",
        json_escape(&meta.timestamp),
        json_escape(&meta.slim_version),
        json_escape(&meta.trigger)
    )
}

/// Escapes a string for inclusion in a JSON string literal.
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Extracts a string field from a JSON object. Lenient by design: it reads
/// back the meta.json files this module writes, for display purposes only.
/// `pub(crate)`: also used by `slim report` (report.rs) for snapshot history.
pub(crate) fn json_field(content: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let start = content.find(&pat)? + pat.len();
    let rest = content[start..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let hex: String = chars.by_ref().take(4).collect();
                    out.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
                }
                other => {
                    out.push('\\');
                    out.push(other);
                }
            },
            c => out.push(c),
        }
    }
    None
}

/// Returns the snapshot root: `$XDG_STATE_HOME/slim/snapshots` when set to a
/// non-empty absolute path, else `~/.local/state/slim/snapshots`.
fn state_dir() -> Result<PathBuf, String> {
    // Security: reject empty or non-absolute XDG values (same rule as
    // discovery.rs); an empty value would produce a CWD-relative path.
    if let Some(xdg) = env::var_os("XDG_STATE_HOME") {
        let p = PathBuf::from(&xdg);
        if !xdg.is_empty() && p.is_absolute() {
            return Ok(p.join("slim/snapshots"));
        }
        eprintln!("slim: ignoring invalid XDG_STATE_HOME (must be non-empty absolute path)");
    }
    let home = PathBuf::from(env::var_os("HOME").ok_or("HOME is unset")?);
    if !home.is_absolute() {
        return Err("HOME must be absolute".into());
    }
    Ok(home.join(".local/state/slim/snapshots"))
}

/// Days since 1970-01-01 for a civil date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let mp = if m > 2 { m - 3 } else { m + 9 }; // [0, 11]
    let doy = (153 * mp + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146097 + doe - 719468
}

/// Civil date (year, month, day) for a count of days since 1970-01-01.
/// `pub(crate)`: also used by `slim report` (report.rs) for UTC timestamps.
pub(crate) fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Formats a time as `YYYYMMDD-HHMMSS` (UTC), the snapshot directory name.
fn format_timestamp(t: SystemTime) -> String {
    let secs = t
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86400);
    let sod = secs.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}{m:02}{d:02}-{:02}{:02}{:02}",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

/// Parses a snapshot directory name back into a time. Accepts the optional
/// same-second collision suffix (`-1`, `-2`, ...). Returns None for anything
/// else, which also keeps path traversal out of snapshot lookups.
fn parse_timestamp(name: &str) -> Option<SystemTime> {
    let mut parts = name.split('-');
    let date = parts.next()?;
    let time = parts.next()?;
    let suffix = parts.next();
    if parts.next().is_some() {
        return None;
    }
    if let Some(s) = suffix {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    if date.len() != 8
        || time.len() != 6
        || !date.bytes().all(|b| b.is_ascii_digit())
        || !time.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let y: i64 = date[0..4].parse().ok()?;
    let mo: i64 = date[4..6].parse().ok()?;
    let d: i64 = date[6..8].parse().ok()?;
    let hh: i64 = time[0..2].parse().ok()?;
    let mm: i64 = time[2..4].parse().ok()?;
    let ss: i64 = time[4..6].parse().ok()?;
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 59 {
        return None;
    }
    let days = days_from_civil(y, mo, d);
    // Reject impossible dates (Feb 30, Feb 29 on non-leap years) via round-trip.
    if civil_from_days(days) != (y, mo, d) {
        return None;
    }
    let secs = days * 86400 + hh * 3600 + mm * 60 + ss;
    if secs < 0 {
        return None;
    }
    Some(UNIX_EPOCH + Duration::from_secs(secs as u64))
}

/// Runs `apt-mark showmanual` and returns its stdout.
fn show_manual() -> Result<String, String> {
    let out = Command::new(APT_MARK)
        .arg("showmanual")
        .output()
        .map_err(|e| format!("cannot run {APT_MARK}: {e}"))?;
    if !out.status.success() {
        return Err("apt-mark showmanual failed".into());
    }
    String::from_utf8(out.stdout).map_err(|e| format!("apt-mark output is not UTF-8: {e}"))
}

/// Validates one package name from `apt-mark showmanual` before it is passed
/// to apt-get. Same charset as discovery.rs::valid_package, plus an optional
/// `:arch` qualifier (multi-arch systems print e.g. `libc6:amd64`).
fn valid_manual_name(name: &str) -> bool {
    let (base, arch) = match name.split_once(':') {
        Some((b, a)) => (b, Some(a)),
        None => (name, None),
    };
    if base.is_empty()
        || base.len() > 255
        || !base.starts_with(|c: char| c.is_ascii_alphanumeric())
        || !base
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
    {
        return false;
    }
    match arch {
        None => true,
        Some(a) => !a.is_empty() && a.bytes().all(|b| b.is_ascii_alphanumeric()),
    }
}

/// Parses `apt-mark showmanual` output into a validated set of package names.
fn parse_manual(text: &str) -> Result<BTreeSet<String>, String> {
    let mut set = BTreeSet::new();
    for line in text.lines() {
        let name = line.trim();
        if name.is_empty() {
            continue;
        }
        if !valid_manual_name(name) {
            return Err(format!(
                "unexpected package name in apt-mark output: {name:?}"
            ));
        }
        set.insert(name.to_string());
    }
    Ok(set)
}

/// Writes one snapshot directory: status copy, manual.txt and meta.json.
fn write_snapshot(dir: &Path, status_src: &Path, manual: &str, meta: &Meta) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    fs::copy(status_src, dir.join("status"))
        .map_err(|e| format!("cannot copy {} into snapshot: {e}", status_src.display()))?;
    fs::write(dir.join("manual.txt"), manual)
        .map_err(|e| format!("cannot write snapshot manual.txt: {e}"))?;
    fs::write(dir.join("meta.json"), meta_json(meta))
        .map_err(|e| format!("cannot write snapshot meta.json: {e}"))?;
    Ok(())
}

/// Creates a snapshot under `base` from already-gathered data (the testable
/// core of `snapshot`). Returns the new snapshot directory.
fn snapshot_into(
    base: &Path,
    status_src: &Path,
    manual: &str,
    trigger: &str,
    now: SystemTime,
) -> Result<PathBuf, String> {
    fs::create_dir_all(base).map_err(|e| format!("cannot create {}: {e}", base.display()))?;
    let stamp = format_timestamp(now);
    // Two snapshots within the same second get a `-1`, `-2`, ... suffix.
    let mut name = stamp.clone();
    for i in 1..1000u32 {
        if !base.join(&name).exists() {
            break;
        }
        name = format!("{stamp}-{i}");
    }
    if base.join(&name).exists() {
        return Err("could not allocate a unique snapshot directory name".into());
    }
    let dir = base.join(&name);
    let meta = Meta {
        timestamp: name,
        slim_version: env!("CARGO_PKG_VERSION").to_string(),
        trigger: trigger.to_string(),
    };
    write_snapshot(&dir, status_src, manual, &meta)?;
    Ok(dir)
}

/// Saves the current dpkg status and manually-installed package list into a
/// new snapshot directory and returns its path. Called BEFORE package
/// operations (see profiles.rs::apply_packages). Old snapshots are pruned
/// afterwards; a cleanup failure warns but does not fail the snapshot.
pub fn snapshot() -> Result<PathBuf, String> {
    let base = state_dir()?;
    let manual = show_manual()?;
    let trigger = format!(
        "slim {}",
        env::args_os()
            .skip(1)
            .map(|a| a.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(" ")
    );
    let path = snapshot_into(
        &base,
        Path::new(DPKG_STATUS),
        &manual,
        &trigger,
        SystemTime::now(),
    )?;
    if let Err(e) = cleanup_old(MAX_AGE_DAYS) {
        eprintln!("slim: WARNING: snapshot cleanup failed: {e}");
    }
    Ok(path)
}

/// Lists snapshot directories under `base`, oldest first. Entries that are
/// not real directories (symlinks are never followed), whose names are not
/// timestamps, or that lack a regular meta.json file are skipped.
fn list_in(base: &Path) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    let entries = match fs::read_dir(base) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(format!("cannot read {}: {e}", base.display())),
    };
    for entry in entries.flatten() {
        let path = entry.path();
        // file_type() does not follow symlinks: a linked directory is skipped.
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        // symlink_metadata does not follow symlinks: a linked meta.json does
        // not turn an arbitrary directory into a snapshot.
        let meta_ok = fs::symlink_metadata(path.join("meta.json"))
            .map(|m| m.file_type().is_file())
            .unwrap_or(false);
        if parse_timestamp(name).is_none() || !meta_ok {
            continue;
        }
        out.push(path);
    }
    out.sort();
    Ok(out)
}

/// Lists available snapshots, oldest first.
pub fn list_snapshots() -> Result<Vec<PathBuf>, String> {
    list_in(&state_dir()?)
}

/// Removes snapshots older than `max_age_days`, then prunes the list to the
/// newest `max_keep` entries. Returns the removed directories.
fn cleanup_in(
    base: &Path,
    max_age_days: u64,
    max_keep: usize,
    now: SystemTime,
) -> Result<Vec<PathBuf>, String> {
    let mut removed = Vec::new();
    let cutoff = now
        .checked_sub(Duration::from_secs(max_age_days.saturating_mul(86400)))
        .unwrap_or(UNIX_EPOCH);
    for path in list_in(base)? {
        let created = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(parse_timestamp)
            .unwrap_or(now);
        if created < cutoff {
            fs::remove_dir_all(&path)
                .map_err(|e| format!("cannot remove {}: {e}", path.display()))?;
            removed.push(path);
        }
    }
    let remaining = list_in(base)?;
    if remaining.len() > max_keep {
        // list_in is sorted oldest first: drop the excess from the front.
        for path in remaining.iter().take(remaining.len() - max_keep) {
            fs::remove_dir_all(path)
                .map_err(|e| format!("cannot remove {}: {e}", path.display()))?;
            removed.push(path.clone());
        }
    }
    Ok(removed)
}

/// Auto-cleanup: deletes snapshots older than `max_age_days` and keeps at
/// most MAX_SNAPSHOTS newest ones. Prints each removed snapshot.
pub fn cleanup_old(max_age_days: u64) -> Result<(), String> {
    let base = state_dir()?;
    for path in cleanup_in(&base, max_age_days, MAX_SNAPSHOTS, SystemTime::now())? {
        println!("removed old snapshot: {}", path.display());
    }
    Ok(())
}

/// Finds the snapshot directory for `name` ("latest" = newest). The name is
/// re-validated here defensively even though callers check it first.
fn resolve_snapshot(base: &Path, name: &str) -> Result<PathBuf, String> {
    let snapshots = list_in(base)?;
    if name == "latest" {
        return snapshots.last().cloned().ok_or_else(|| {
            "no snapshots found; they are saved automatically before package operations".to_string()
        });
    }
    if parse_timestamp(name).is_none() {
        return Err(format!("invalid snapshot name: {name:?}"));
    }
    let dir = base.join(name);
    if snapshots.contains(&dir) {
        Ok(dir)
    } else {
        Err(format!(
            "snapshot not found: {name}\nrun slim rollback list to see available snapshots"
        ))
    }
}

/// Compares manually-installed packages against a snapshot. Returns
/// `(to_remove, to_install)`: packages added since the snapshot and packages
/// present in the snapshot but now missing.
fn plan_rollback(
    snapshot: &BTreeSet<String>,
    current: &BTreeSet<String>,
) -> (Vec<String>, Vec<String>) {
    let to_remove: Vec<String> = current.difference(snapshot).cloned().collect();
    let to_install: Vec<String> = snapshot.difference(current).cloned().collect();
    (to_remove, to_install)
}

/// Runs `sudo apt-get <subcommand> [extra...] [packages...]` interactively.
/// No `-y`: apt-get asks for confirmation, matching the rest of slim.
fn apt_run(subcommand: &str, extra: &[&str], packages: &[String]) -> Result<(), String> {
    let status = Command::new(SUDO)
        .arg(APT_GET)
        .arg(subcommand)
        .args(extra)
        .args(packages)
        .status()
        .map_err(|e| format!("cannot run sudo: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("apt-get {subcommand} failed ({status})"))
    }
}

/// Prints the snapshot list, newest first.
fn print_snapshots(snapshots: &[PathBuf]) {
    println!(">>>_ Slim snapshots  /  by newnol\n");
    if snapshots.is_empty() {
        println!("  no snapshots yet");
        println!("\nSnapshots are saved automatically before package operations.");
        return;
    }
    for path in snapshots.iter().rev() {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("?");
        let meta = fs::read_to_string(path.join("meta.json")).unwrap_or_default();
        let version = json_field(&meta, "slim_version").unwrap_or_else(|| "?".to_string());
        let trigger = json_field(&meta, "trigger").unwrap_or_else(|| "?".to_string());
        println!("  {name}  slim {version}  trigger: {trigger}");
    }
    println!("\nPreview: slim rollback latest");
    println!("Restore:  slim rollback <timestamp> --apply");
}

fn list_command() -> Result<(), String> {
    let snapshots = list_snapshots()?;
    print_snapshots(&snapshots);
    Ok(())
}

/// Previews or performs a rollback to the named snapshot (`latest` = newest).
fn rollback_command(name: &str, apply: bool) -> Result<(), String> {
    // Reject anything that is not a strict timestamp BEFORE touching the
    // filesystem: this also blocks path traversal ("../", "/", ...).
    if name != "latest" && parse_timestamp(name).is_none() {
        return Err(format!(
            "invalid snapshot {name:?}: expected a timestamp like 20251230-034900\n{HELP}"
        ));
    }
    let base = state_dir()?;
    let dir = resolve_snapshot(&base, name)?;
    let stamp = dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(name)
        .to_string();
    let meta = fs::read_to_string(dir.join("meta.json")).unwrap_or_default();
    let trigger = json_field(&meta, "trigger").unwrap_or_else(|| "unknown".to_string());
    let manual_path = dir.join("manual.txt");
    let manual_text = fs::read_to_string(&manual_path)
        .map_err(|e| format!("cannot read {}: {e}", manual_path.display()))?;
    let snapshot_pkgs = parse_manual(&manual_text)?;
    let current_pkgs = parse_manual(&show_manual()?)?;
    let (to_remove, to_install) = plan_rollback(&snapshot_pkgs, &current_pkgs);

    println!(">>>_ Rollback to {stamp}  /  by newnol\n");
    println!("  snapshot: {}", dir.display());
    println!("  created by: {trigger}");
    if to_remove.is_empty() && to_install.is_empty() {
        println!("\nnothing to do: manually installed packages match the snapshot");
        return Ok(());
    }
    if !to_remove.is_empty() {
        println!("\n  remove (installed after the snapshot):");
        println!("    sudo apt-get remove {}", to_remove.join(" "));
    }
    if !to_install.is_empty() {
        println!("\n  reinstall (removed after the snapshot):");
        println!("    sudo apt-get update");
        println!(
            "    sudo apt-get install --no-remove {}",
            to_install.join(" ")
        );
    }
    println!("\n  Dependencies stay installed; inspect orphans with apt-get autoremove --dry-run");
    if !apply {
        println!("\ndry run: rerun with --apply to rollback");
        return Ok(());
    }
    // Safety: snapshot the current state first so this rollback is reversible.
    let backup = snapshot()?;
    println!("\npre-rollback snapshot: {}", backup.display());
    // Remove added packages first: reinstalling first could fail on conflicts,
    // and removing a dependency of a to-be-reinstalled package would take it down.
    if !to_remove.is_empty() {
        println!("sudo apt-get remove {}", to_remove.join(" "));
        apt_run("remove", &[], &to_remove)?;
    }
    if !to_install.is_empty() {
        println!("sudo apt-get update");
        apt_run("update", &[], &[])?;
        println!("sudo apt-get install --no-remove {}", to_install.join(" "));
        apt_run("install", &["--no-remove"], &to_install)?;
    }
    println!("rollback to {stamp} complete");
    Ok(())
}

/// Splits argv into `(apply, positionals)`; `Ok(None)` means help was requested.
fn parse_args(args: &[String]) -> Result<Option<(bool, Vec<String>)>, String> {
    let (mut apply, mut names) = (false, Vec::new());
    for arg in args {
        match arg.as_str() {
            "--apply" if args.iter().any(|a| a == "--dry-run") => {
                return Err("choose --apply or --dry-run, not both".into())
            }
            "--apply" => apply = true,
            "--dry-run" => apply = false,
            "-h" | "--help" => return Ok(None),
            flag if flag.starts_with('-') => return Err(format!("unknown flag: {flag}")),
            name => names.push(name.to_string()),
        }
    }
    Ok(Some((apply, names)))
}

/// Handler for `slim rollback ...` (wired up in main.rs).
pub fn run(args: &[String]) -> Result<(), String> {
    let Some((apply, names)) = parse_args(args)? else {
        println!("{HELP}");
        return Ok(());
    };
    let Some((cmd, rest)) = names.split_first() else {
        if apply {
            return Err(format!("missing snapshot timestamp\n{HELP}"));
        }
        println!("{HELP}");
        return Ok(());
    };
    match cmd.as_str() {
        "help" => {
            println!("{HELP}");
            Ok(())
        }
        "list" => {
            if apply || !rest.is_empty() {
                return Err(format!("usage: slim rollback list\n{HELP}"));
            }
            list_command()
        }
        name => {
            if let Some(extra) = rest.first() {
                return Err(format!("unexpected argument: {extra}\n{HELP}"));
            }
            rollback_command(name, apply)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    static COUNTER: AtomicU32 = AtomicU32::new(0);

    /// Temporary directory removed on drop (same pattern as zellij.rs Scratch).
    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = env::temp_dir().join(format!(
                "slim-rollback-{}-{tag}-{nanos}-{unique}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            TempDir(path)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    /// Fabricates a valid-looking snapshot directory under `base`.
    fn fake_snapshot(base: &Path, name: &str, manual: &str) -> PathBuf {
        let dir = base.join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("status"),
            "Package: x\nStatus: install ok installed\n",
        )
        .unwrap();
        fs::write(dir.join("manual.txt"), manual).unwrap();
        fs::write(
            dir.join("meta.json"),
            meta_json(&Meta {
                timestamp: name.to_string(),
                slim_version: "0.0.0".to_string(),
                trigger: "slim test".to_string(),
            }),
        )
        .unwrap();
        dir
    }

    #[test]
    fn timestamp_roundtrip() {
        let t = UNIX_EPOCH + Duration::from_secs(1_767_066_540);
        assert_eq!(format_timestamp(t), "20251230-034900");
        assert_eq!(parse_timestamp("20251230-034900"), Some(t));
        assert_eq!(format_timestamp(UNIX_EPOCH), "19700101-000000");
        assert_eq!(parse_timestamp("19700101-000000"), Some(UNIX_EPOCH));
        // Leap day: 2000 was a leap year.
        let leap = UNIX_EPOCH + Duration::from_secs(951_782_400);
        assert_eq!(format_timestamp(leap), "20000229-000000");
        assert_eq!(parse_timestamp("20000229-000000"), Some(leap));
        // Same-second collision suffixes parse to the same second.
        assert_eq!(parse_timestamp("20251230-034900-1"), Some(t));
        assert_eq!(parse_timestamp("20251230-034900-42"), Some(t));
    }

    #[test]
    fn timestamp_rejects_invalid_names() {
        for bad in [
            "",
            "latest",
            "../etc",
            "20251230",
            "20251230-0349",
            "20251230-0349000",
            "2025130-034900",
            "20251330-000000",
            "20250000-000000",
            "20250230-000000",
            "19000229-000000",
            "20251230-244900",
            "20251230-036000",
            "20251230-034960",
            "20251230-034900-",
            "20251230-034900-x",
            "20251230-034900-1-2",
            " 20251230-034900",
            "20251230-034900 ",
            "19691231-235959",
            "20251230/034900",
        ] {
            assert_eq!(parse_timestamp(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn manual_parsing_validates_names() {
        let set = parse_manual("git\ncurl\n\n  libc6:amd64  \n").unwrap();
        assert_eq!(
            set,
            BTreeSet::from([
                "git".to_string(),
                "curl".to_string(),
                "libc6:amd64".to_string()
            ])
        );
        assert!(parse_manual("").unwrap().is_empty());
        assert!(parse_manual("bad name\n").is_err());
        assert!(parse_manual("-y\n").is_err());
        assert!(parse_manual("pkg;rm -rf\n").is_err());
        assert!(parse_manual("pkg:\n").is_err());
        assert!(parse_manual(":amd64\n").is_err());
    }

    #[test]
    fn rollback_plan_diffs_manual_sets() {
        let snap = BTreeSet::from(["a".to_string(), "b".to_string(), "c".to_string()]);
        let cur = BTreeSet::from(["b".to_string(), "c".to_string(), "d".to_string()]);
        let (to_remove, to_install) = plan_rollback(&snap, &cur);
        assert_eq!(to_remove, vec!["d".to_string()]);
        assert_eq!(to_install, vec!["a".to_string()]);
        let (none_remove, none_install) = plan_rollback(&snap, &snap);
        assert!(none_remove.is_empty());
        assert!(none_install.is_empty());
    }

    #[test]
    fn meta_json_roundtrips_through_parser() {
        let meta = Meta {
            timestamp: "20251230-034900".to_string(),
            slim_version: "0.5.0".to_string(),
            trigger: "slim install dev --apply \"quoted\" \\slash\nnewline\u{1}".to_string(),
        };
        let json = meta_json(&meta);
        assert_eq!(
            json_field(&json, "timestamp").as_deref(),
            Some("20251230-034900")
        );
        assert_eq!(json_field(&json, "slim_version").as_deref(), Some("0.5.0"));
        assert_eq!(json_field(&json, "trigger"), Some(meta.trigger.clone()));
        assert_eq!(json_field(&json, "missing"), None);
    }

    #[test]
    fn snapshot_creation_writes_all_files() {
        let tmp = TempDir::new("create");
        let base = tmp.path().join("snapshots");
        let status = tmp.path().join("status");
        fs::write(&status, "Package: git\nStatus: install ok installed\n").unwrap();
        let now = UNIX_EPOCH + Duration::from_secs(1_767_066_540);
        let dir = snapshot_into(
            &base,
            &status,
            "git\ncurl\n",
            "slim install git --apply",
            now,
        )
        .unwrap();
        assert_eq!(
            dir.file_name().and_then(|n| n.to_str()),
            Some("20251230-034900")
        );
        assert_eq!(
            fs::read_to_string(dir.join("status")).unwrap(),
            "Package: git\nStatus: install ok installed\n"
        );
        assert_eq!(
            fs::read_to_string(dir.join("manual.txt")).unwrap(),
            "git\ncurl\n"
        );
        let meta = fs::read_to_string(dir.join("meta.json")).unwrap();
        assert_eq!(
            json_field(&meta, "timestamp").as_deref(),
            Some("20251230-034900")
        );
        assert_eq!(
            json_field(&meta, "slim_version").as_deref(),
            Some(env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(
            json_field(&meta, "trigger").as_deref(),
            Some("slim install git --apply")
        );
        // A second snapshot in the same second gets a unique suffix.
        let dir2 = snapshot_into(&base, &status, "git\n", "slim remove curl --apply", now).unwrap();
        assert_eq!(
            dir2.file_name().and_then(|n| n.to_str()),
            Some("20251230-034900-1")
        );
        // Both are listed, oldest first, and manual.txt round-trips.
        assert_eq!(list_in(&base).unwrap(), vec![dir.clone(), dir2.clone()]);
        let pkgs = parse_manual(&fs::read_to_string(dir.join("manual.txt")).unwrap()).unwrap();
        assert_eq!(
            pkgs,
            BTreeSet::from(["git".to_string(), "curl".to_string()])
        );
    }

    #[test]
    fn listing_skips_foreign_entries() {
        let tmp = TempDir::new("list");
        let base = tmp.path().join("snapshots");
        fs::create_dir_all(&base).unwrap();
        let valid = fake_snapshot(&base, "20251230-034900", "git\n");
        fs::write(base.join("not-a-dir"), "x").unwrap();
        fs::create_dir_all(base.join("random-dir")).unwrap();
        fs::create_dir_all(base.join("20251230-034901")).unwrap(); // no meta.json
                                                                   // A symlinked directory must not be followed (same rule as discovery.rs).
        #[cfg(unix)]
        std::os::unix::fs::symlink(&valid, base.join("20251230-034902")).unwrap();
        // A symlinked meta.json does not make a directory a snapshot.
        let linked_meta = base.join("20251230-034903");
        fs::create_dir_all(&linked_meta).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(valid.join("meta.json"), linked_meta.join("meta.json")).unwrap();
        assert_eq!(list_in(&base).unwrap(), vec![valid]);
        // A missing base directory lists as empty, not an error.
        assert!(list_in(&tmp.path().join("nope")).unwrap().is_empty());
    }

    #[test]
    fn cleanup_removes_by_age_and_keeps_boundary() {
        let tmp = TempDir::new("cleanup-age");
        let base = tmp.path().join("snapshots");
        fs::create_dir_all(&base).unwrap();
        let now = parse_timestamp("20251230-000000").unwrap();
        let keep10 = fake_snapshot(&base, "20251220-000000", "a\n"); // 10 days old
        let keep29 = fake_snapshot(&base, "20251201-000000", "a\n"); // 29 days old
        let keep30 = fake_snapshot(&base, "20251130-000000", "a\n"); // exactly 30 days: kept
        let old31 = fake_snapshot(&base, "20251129-000000", "a\n"); // 31 days: removed
        let old40 = fake_snapshot(&base, "20251120-000000", "a\n"); // 40 days: removed
        let removed = cleanup_in(&base, 30, 10, now).unwrap();
        assert_eq!(removed, vec![old40.clone(), old31.clone()]);
        assert!(!old31.exists());
        assert!(!old40.exists());
        assert_eq!(list_in(&base).unwrap(), vec![keep30, keep29, keep10]);
    }

    #[test]
    fn cleanup_prunes_to_newest_max() {
        let tmp = TempDir::new("cleanup-max");
        let base = tmp.path().join("snapshots");
        fs::create_dir_all(&base).unwrap();
        let now = parse_timestamp("20251230-000000").unwrap();
        let mut made = Vec::new();
        for i in 0..12 {
            made.push(fake_snapshot(&base, &format!("20251230-0000{i:02}"), "a\n"));
        }
        let removed = cleanup_in(&base, 30, 10, now).unwrap();
        assert_eq!(removed, vec![made[0].clone(), made[1].clone()]);
        assert_eq!(list_in(&base).unwrap(), made[2..].to_vec());
        // No-op when within limits.
        assert!(cleanup_in(&base, 30, 10, now).unwrap().is_empty());
    }

    #[test]
    fn resolve_latest_and_exact_names() {
        let tmp = TempDir::new("resolve");
        let base = tmp.path().join("snapshots");
        fs::create_dir_all(&base).unwrap();
        assert!(resolve_snapshot(&base, "latest").is_err());
        let old = fake_snapshot(&base, "20251220-000000", "a\n");
        let new = fake_snapshot(&base, "20251230-000000", "a\n");
        assert_eq!(resolve_snapshot(&base, "latest").unwrap(), new);
        assert_eq!(resolve_snapshot(&base, "20251220-000000").unwrap(), old);
        assert!(resolve_snapshot(&base, "20250101-000000").is_err());
        assert!(resolve_snapshot(&base, "../etc").is_err());
    }

    #[test]
    fn run_validates_arguments_before_any_side_effect() {
        assert!(run(&[]).is_ok()); // prints help
        assert!(run(&args(&["--help"])).is_ok());
        assert!(run(&args(&["help"])).is_ok());
        assert!(run(&args(&["--apply"])).is_err()); // missing snapshot
        assert!(run(&args(&["list", "--apply"])).is_err());
        assert!(run(&args(&["list", "extra"])).is_err());
        assert!(run(&args(&["--force"])).is_err());
        assert!(run(&args(&["20251230-034900", "--apply", "--dry-run"])).is_err());
        assert!(run(&args(&["../.."])).is_err()); // traversal rejected pre-filesystem
        assert!(run(&args(&["latest", "extra"])).is_err());
        assert!(run(&args(&["not-a-timestamp"])).is_err());
    }

    #[test]
    fn print_snapshots_smoke() {
        let tmp = TempDir::new("print");
        let base = tmp.path().join("snapshots");
        let dir = fake_snapshot(&base, "20251230-034900", "git\n");
        print_snapshots(&[dir]);
        print_snapshots(&[]); // empty state prints a friendly message
    }
}
