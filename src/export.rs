//! `slim export` / `slim import` — share setups as `.profile` files.
//!
//! Export writes installed APT packages (dpkg-query via `profiles::installed`)
//! as plain text: one package per line, `#` comments — the exact format
//! discovery.rs parses, so an exported file round-trips through discovery and
//! can also be dropped into `~/.config/slim/profiles/`. `--minimal` restricts
//! the export to packages belonging to a known (built-in or community) profile;
//! `--name` labels the profile (validated with `discovery::valid_name`);
//! `--output` writes to a file instead of stdout and refuses to overwrite an
//! existing file without `--force` (dry-run by default for destructive ops).
//!
//! Import reads a profile from a local file or an https:// URL, validates every
//! line with the same rules as discovery.rs (`discovery::parse_profile`, which
//! checks each name with `discovery::valid_package`), re-validates every package
//! before any install, shows a preview, and installs only with `--apply`.
//! URL imports go through curl with `--proto =https --proto-redir =https`, so
//! plain-http URLs and redirects to http are rejected; downloads land in a
//! mktemp staging directory that is removed on drop, and profiles larger than
//! MAX_PROFILE_BYTES are refused.

use crate::{discovery, profiles};
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const EXPORT_HELP: &str =
    "usage: slim export [--output <path>] [--minimal] [--name <name>] [--force]\n\
     Export installed packages as a .profile file (one package per line).\n\
     --minimal        only packages from known profiles, not all system packages\n\
     --name <name>    profile label written into the file header\n\
     --output <path>  write to a file instead of stdout (needs --force to overwrite)";
const IMPORT_HELP: &str = "usage: slim import <file|https-url> [--dry-run|--apply]\n\
     Validate a .profile file, preview missing packages, install with --apply";

/// Largest profile accepted on import (bytes). Package lists are tiny, so this
/// only ever trips on abuse or accidents.
const MAX_PROFILE_BYTES: u64 = 1024 * 1024;

/// Longest accepted import URL.
const MAX_URL_LEN: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExportOptions {
    output: Option<String>,
    minimal: bool,
    name: Option<String>,
    force: bool,
}

/// Parses `slim export` args; `Ok(None)` means help was requested.
fn parse_export_args(args: &[String]) -> Result<Option<ExportOptions>, String> {
    let mut opts = ExportOptions {
        output: None,
        minimal: false,
        name: None,
        force: false,
    };
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--minimal" => opts.minimal = true,
            "--force" => opts.force = true,
            "--output" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "--output requires a path".to_string())?;
                if value.is_empty() || value.starts_with('-') {
                    return Err("--output requires a path".into());
                }
                opts.output = Some(value.clone());
            }
            "--name" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "--name requires a name".to_string())?;
                if value.is_empty() || value.starts_with('-') {
                    return Err("--name requires a name".into());
                }
                opts.name = Some(value.clone());
            }
            flag if flag.starts_with('-') => return Err(format!("unknown flag: {flag}")),
            other => return Err(format!("unexpected argument: {other}\n{EXPORT_HELP}")),
        }
    }
    Ok(Some(opts))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ImportOptions {
    source: String,
    apply: bool,
}

/// Parses `slim import` args; `Ok(None)` means help was requested.
fn parse_import_args(args: &[String]) -> Result<Option<ImportOptions>, String> {
    let (mut apply, mut source) = (false, None);
    for arg in args {
        match arg.as_str() {
            "--apply" if args.iter().any(|a| a == "--dry-run") => {
                return Err("choose --apply or --dry-run, not both".into())
            }
            "--apply" => apply = true,
            "--dry-run" => apply = false,
            "-h" | "--help" => return Ok(None),
            flag if flag.starts_with('-') => return Err(format!("unknown flag: {flag}")),
            name => {
                if source.is_some() {
                    return Err(format!("unexpected argument: {name}\n{IMPORT_HELP}"));
                }
                source = Some(name.to_string());
            }
        }
    }
    match source {
        Some(source) => Ok(Some(ImportOptions { source, apply })),
        None => Err(format!("missing source\n{IMPORT_HELP}")),
    }
}

/// Union of packages from every known profile (built-in + community).
fn known_packages() -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for profile in profiles::all_profiles().values() {
        set.extend(profile.packages.iter().cloned());
    }
    set
}

/// Filters installed packages for export: drops names that fail
/// `discovery::valid_package`; output is sorted and deduplicated.
/// With `minimal`, only packages belonging to a known profile are kept.
fn filter_installed(
    installed: &BTreeSet<String>,
    known: &BTreeSet<String>,
    minimal: bool,
) -> Vec<String> {
    installed
        .iter()
        .filter(|p| discovery::valid_package(p))
        .filter(|p| !minimal || known.contains(p.as_str()))
        .cloned()
        .collect()
}

/// Renders the .profile text: comment header plus one package per line.
/// Round-trips through `discovery::parse_profile`.
fn render_profile(name: Option<&str>, packages: &[String]) -> String {
    let mut out = String::new();
    match name {
        Some(name) => out.push_str(&format!("# slim profile: {name}\n")),
        None => out.push_str("# slim profile\n"),
    }
    out.push_str(&format!(
        "# {} packages, exported by slim {}\n",
        packages.len(),
        env!("CARGO_PKG_VERSION")
    ));
    out.push_str("# import with: slim import <this-file> --apply\n");
    for package in packages {
        out.push_str(package);
        out.push('\n');
    }
    out
}

pub fn run_export(args: &[String]) -> Result<(), String> {
    let Some(opts) = parse_export_args(args)? else {
        println!("{EXPORT_HELP}");
        return Ok(());
    };
    if let Some(name) = &opts.name {
        if !discovery::valid_name(name) {
            return Err(format!("invalid profile name: {name:?}\n{EXPORT_HELP}"));
        }
    }
    // Refuse destructive overwrites up front, before touching the dpkg database.
    // Security: use symlink_metadata to detect dangling symlinks too.
    if let Some(path) = &opts.output {
        let target = Path::new(path);
        if let Ok(meta) = fs::symlink_metadata(target) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "{} is a symlink; refusing to write through it",
                    target.display()
                ));
            }
            if meta.is_dir() {
                return Err(format!("{} is a directory", target.display()));
            }
            if !opts.force {
                return Err(format!(
                    "{} already exists; pass --force to overwrite",
                    target.display()
                ));
            }
        }
    }
    let installed = profiles::installed()?;
    let packages = filter_installed(&installed, &known_packages(), opts.minimal);
    if packages.is_empty() {
        return Err(if opts.minimal {
            "no installed packages belong to known profiles; rerun without --minimal".into()
        } else {
            "no installed packages found".into()
        });
    }
    let text = render_profile(opts.name.as_deref(), &packages);
    match &opts.output {
        None => print!("{text}"),
        Some(path) => {
            let target = Path::new(path);
            // Security: re-check for symlinks at write time (TOCTOU defense).
            if let Ok(meta) = fs::symlink_metadata(target) {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "{} is a symlink; refusing to write through it",
                        target.display()
                    ));
                }
            }
            fs::write(target, &text)
                .map_err(|e| format!("cannot write {}: {e}", target.display()))?;
            println!("wrote {} packages to {}", packages.len(), target.display());
        }
    }
    Ok(())
}

/// Validates an import URL: https only, no embedded credentials, printable
/// ASCII only. http:// and other schemes are rejected outright.
fn valid_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    !rest.is_empty()
        && url.len() <= MAX_URL_LEN
        && !rest.contains('@')
        && rest.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Removes the staging directory on drop, like zellij.rs does.
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Reads a profile file with a size cap; rejects non-files and non-UTF-8 data.
fn read_profile_file(path: &Path) -> Result<String, String> {
    let meta = fs::metadata(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if meta.len() > MAX_PROFILE_BYTES {
        return Err(format!(
            "{} is too large ({} bytes; max {MAX_PROFILE_BYTES})",
            path.display(),
            meta.len()
        ));
    }
    fs::read_to_string(path).map_err(|e| format!("{}: not valid UTF-8 text: {e}", path.display()))
}

/// Downloads `url` into a mktemp staging directory and returns its text.
/// curl is restricted to https for both the request and any redirect, so a
/// http:// URL or a redirect to http fails here before anything is parsed.
fn fetch_url(url: &str) -> Result<String, String> {
    let base = env::temp_dir();
    if !base.is_absolute() {
        return Err("TMPDIR must be an absolute path".into());
    }
    let tmp = Command::new("/usr/bin/mktemp")
        .current_dir(&base)
        .args(["-d", "slim-import.XXXXXXXXXX"])
        .output()
        .map_err(|e| e.to_string())?;
    let name = String::from_utf8_lossy(&tmp.stdout);
    let name = name.trim();
    if !tmp.status.success()
        || !name.starts_with("slim-import.")
        || name.contains('/')
        || name.contains("..")
    {
        return Err("Cannot create staging directory".into());
    }
    let scratch = Scratch(base.join(name));
    let status = Command::new("/usr/bin/curl")
        .current_dir(&scratch.0)
        .args([
            "-q",
            "-fL",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--retry",
            "2",
            "--max-time",
            "60",
            "--max-filesize",
            "1048576",
            "-o",
            "import.profile",
            url,
        ])
        .status()
        .map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(format!(
            "download failed ({status}); only https:// URLs are allowed and http redirects are rejected"
        ));
    }
    read_profile_file(&scratch.0.join("import.profile"))
}

/// Packages from the profile that are not currently installed.
fn plan_missing(packages: &[String], present: &BTreeSet<String>) -> Vec<String> {
    packages
        .iter()
        .filter(|p| !present.contains(p.as_str()))
        .cloned()
        .collect()
}

pub fn run_import(args: &[String]) -> Result<(), String> {
    let Some(opts) = parse_import_args(args)? else {
        println!("{IMPORT_HELP}");
        return Ok(());
    };
    let (content, source_desc) = if opts.source.contains("://") {
        if !valid_url(&opts.source) {
            return Err(format!(
                "invalid or insecure URL: {:?}\nonly https:// URLs without embedded credentials are allowed",
                opts.source
            ));
        }
        (fetch_url(&opts.source)?, opts.source.clone())
    } else {
        let path = Path::new(&opts.source);
        (read_profile_file(path)?, path.display().to_string())
    };
    // Same validation rules as community profile discovery (discovery.rs):
    // parse_profile checks every line with valid_package.
    let packages = discovery::parse_profile(&content, Path::new(&source_desc))?;
    // Defense in depth: re-validate every package before anything is installed.
    for package in &packages {
        if !discovery::valid_package(package) {
            return Err(format!("invalid package name: {package:?}"));
        }
    }
    let present = profiles::installed()?;
    let missing = plan_missing(&packages, &present);
    println!("profile: {source_desc} ({} packages)", packages.len());
    if missing.is_empty() {
        println!("nothing to do: all packages already installed");
        return Ok(());
    }
    println!("already installed: {}", packages.len() - missing.len());
    println!("missing: {}", missing.join(", "));
    println!(
        "sudo apt-get update\nsudo apt-get install --no-remove {}",
        missing.join(" ")
    );
    if !opts.apply {
        println!("dry run: rerun with --apply to install");
        return Ok(());
    }
    profiles::apply_packages(&missing)?;
    println!("installed {} packages from {source_desc}", missing.len());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn temp_file(name: &str, content: &str) -> PathBuf {
        let path = env::temp_dir().join(format!("slim-export-test-{}-{name}", std::process::id()));
        fs::write(&path, content).unwrap();
        path
    }

    #[test]
    fn export_args_defaults_and_flags() {
        let opts = parse_export_args(&args(&[])).unwrap().unwrap();
        assert_eq!(
            opts,
            ExportOptions {
                output: None,
                minimal: false,
                name: None,
                force: false
            }
        );
        let opts = parse_export_args(&args(&[
            "--minimal",
            "--name",
            "my-stack",
            "--output",
            "out.profile",
            "--force",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(
            opts,
            ExportOptions {
                output: Some("out.profile".into()),
                minimal: true,
                name: Some("my-stack".into()),
                force: true
            }
        );
    }

    #[test]
    fn export_args_reject_bad_input() {
        assert!(parse_export_args(&args(&["--output"])).is_err());
        assert!(parse_export_args(&args(&["--name"])).is_err());
        assert!(parse_export_args(&args(&["--output", "--minimal"])).is_err());
        assert!(parse_export_args(&args(&["--bogus"])).is_err());
        assert!(parse_export_args(&args(&["positional"])).is_err());
        assert_eq!(parse_export_args(&args(&["--help"])), Ok(None));
    }

    #[test]
    fn import_args_parsing() {
        let opts = parse_import_args(&args(&["stack.profile"]))
            .unwrap()
            .unwrap();
        assert_eq!(
            opts,
            ImportOptions {
                source: "stack.profile".into(),
                apply: false
            }
        );
        let opts = parse_import_args(&args(&["https://example.com/s.profile", "--apply"]))
            .unwrap()
            .unwrap();
        assert!(opts.apply);
        assert_eq!(opts.source, "https://example.com/s.profile");
        assert_eq!(parse_import_args(&args(&["--help"])), Ok(None));
    }

    #[test]
    fn import_args_reject_bad_input() {
        assert!(parse_import_args(&args(&[])).is_err());
        assert!(parse_import_args(&args(&["a", "b"])).is_err());
        assert!(parse_import_args(&args(&["a", "--apply", "--dry-run"])).is_err());
        assert!(parse_import_args(&args(&["a", "--dry-run", "--apply"])).is_err());
        assert!(parse_import_args(&args(&["a", "--force"])).is_err());
    }

    #[test]
    fn minimal_export_filters_to_known_profiles() {
        let installed = set(&["git", "curl", "libc6", "linux-image-generic"]);
        let known = set(&["git", "curl", "npm"]);
        assert_eq!(
            filter_installed(&installed, &known, true),
            vec!["curl".to_string(), "git".to_string()]
        );
    }

    #[test]
    fn full_export_keeps_all_valid_packages_sorted() {
        let installed = set(&["vim", "git", "libc6"]);
        let known = set(&["git"]);
        assert_eq!(
            filter_installed(&installed, &known, false),
            vec!["git".to_string(), "libc6".to_string(), "vim".to_string()]
        );
    }

    #[test]
    fn export_drops_invalid_package_names() {
        let installed = set(&["git", "bad name", "-leading-dash", "slash/name"]);
        let known = set(&["git", "bad name", "-leading-dash", "slash/name"]);
        assert_eq!(
            filter_installed(&installed, &known, false),
            vec!["git".to_string()]
        );
        assert_eq!(
            filter_installed(&installed, &known, true),
            vec!["git".to_string()]
        );
    }

    #[test]
    fn rendered_profile_round_trips_through_discovery_parser() {
        let packages = vec!["curl".to_string(), "git".to_string()];
        let text = render_profile(Some("my-stack"), &packages);
        assert!(text.contains("# slim profile: my-stack"));
        let parsed = discovery::parse_profile(&text, Path::new("test.profile")).unwrap();
        assert_eq!(parsed, packages);
        let text = render_profile(None, &packages);
        let parsed = discovery::parse_profile(&text, Path::new("test.profile")).unwrap();
        assert_eq!(parsed, packages);
    }

    #[test]
    fn url_validation_is_https_only() {
        assert!(valid_url("https://example.com/stack.profile"));
        assert!(valid_url("https://example.com:8443/a/b.profile?x=1"));
        assert!(!valid_url("http://example.com/stack.profile"));
        assert!(!valid_url("ftp://example.com/stack.profile"));
        assert!(!valid_url("https://"));
        assert!(!valid_url("https://user:pass@example.com/x.profile"));
        assert!(!valid_url("https://example.com/a b"));
        assert!(!valid_url("https://example.com/\u{7f}"));
        assert!(!valid_url("https://example.com/é.profile"));
        assert!(!valid_url(&format!(
            "https://example.com/{}",
            "a".repeat(MAX_URL_LEN)
        )));
    }

    #[test]
    fn plan_missing_lists_only_absent_packages() {
        let packages = vec!["git".to_string(), "curl".to_string(), "vim".to_string()];
        let present = set(&["git", "vim"]);
        assert_eq!(plan_missing(&packages, &present), vec!["curl".to_string()]);
        assert!(plan_missing(&packages, &set(&["git", "curl", "vim"])).is_empty());
    }

    #[test]
    fn export_rejects_invalid_name_before_anything_else() {
        let err = run_export(&args(&["--name", "Bad Name"])).unwrap_err();
        assert!(err.contains("invalid profile name"), "{err}");
        let err = run_export(&args(&["--name", &"a".repeat(32)])).unwrap_err();
        assert!(err.contains("invalid profile name"), "{err}");
    }

    #[test]
    fn export_refuses_to_overwrite_without_force() {
        let path = temp_file("existing.profile", "git\n");
        let err = run_export(&args(&["--output", path.to_str().unwrap()])).unwrap_err();
        let _ = fs::remove_file(&path);
        assert!(err.contains("--force"), "{err}");
    }

    #[test]
    fn export_rejects_directory_output() {
        let dir = env::temp_dir();
        let err = run_export(&args(&["--output", dir.to_str().unwrap()])).unwrap_err();
        assert!(err.contains("is a directory"), "{err}");
    }

    #[test]
    fn import_rejects_insecure_urls_before_any_network_use() {
        for url in [
            "http://example.com/x.profile",
            "ftp://example.com/x.profile",
            "https://user:pass@example.com/x.profile",
            "https://",
        ] {
            let err = run_import(&args(&[url])).unwrap_err();
            assert!(err.contains("https"), "{url}: {err}");
        }
    }

    #[test]
    fn import_rejects_missing_and_non_file_sources() {
        assert!(run_import(&args(&[])).is_err());
        let err = run_import(&args(&["/nonexistent/slim-test.profile"])).unwrap_err();
        assert!(err.contains("cannot read"), "{err}");
        let dir = env::temp_dir();
        let err = run_import(&args(&[dir.to_str().unwrap()])).unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
    }

    #[test]
    fn import_rejects_invalid_package_names() {
        let path = temp_file("bad.profile", "git\ninvalid package!\n");
        let err = run_import(&args(&[path.to_str().unwrap()])).unwrap_err();
        let _ = fs::remove_file(&path);
        assert!(err.contains("invalid package name"), "{err}");
    }

    #[test]
    fn import_rejects_empty_profiles() {
        let path = temp_file("empty.profile", "# only a comment\n\n");
        let err = run_import(&args(&[path.to_str().unwrap()])).unwrap_err();
        let _ = fs::remove_file(&path);
        assert!(err.contains("no packages"), "{err}");
    }

    #[test]
    fn import_rejects_oversized_profiles() {
        let path = temp_file("big.profile", &"a".repeat(MAX_PROFILE_BYTES as usize + 1));
        let err = run_import(&args(&[path.to_str().unwrap()])).unwrap_err();
        let _ = fs::remove_file(&path);
        assert!(err.contains("too large"), "{err}");
    }

    #[test]
    fn import_dry_run_previews_without_installing() {
        // A valid profile with a package that cannot exist in dpkg; the default
        // dry run must succeed and must not attempt any install.
        let path = temp_file("good.profile", "# test\ngit\nslim-no-such-package-xyz\n");
        let result = run_import(&args(&[path.to_str().unwrap()]));
        let _ = fs::remove_file(&path);
        assert!(result.is_ok(), "{result:?}");
    }
}
