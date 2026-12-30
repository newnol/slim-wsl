//! `slim install <profile>... [--dry-run|--apply]`, curated apt-get profiles.
//! Dry run by default; no shell, no `-y`, only dpkg-missing packages.
//! Package names are charset-validated (alphanumeric/+/-/.); community profiles
//! are discovered from .profile files and warned when overriding built-ins.
//! Zellij is not an APT profile: it installs from a pinned GitHub release with a verified SHA256.
//!
//! Profiles come from two sources:
//!   - Built-in: compiled into the binary (dev, ai, python, node, git, rust, go)
//!   - Community: `.profile` files discovered from standard directories (see discovery.rs)

use crate::{discovery, zellij};
use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

const HELP: &str = "usage: slim install <profile>... [--dry-run|--apply]\n\
     Profiles: dev ai python node git rust go + community profiles from ~/.config/slim/profiles/";
const REMOVE_HELP: &str = "usage: slim remove <profile>... [--dry-run|--apply]";

const DEV: &[&str] = &[
    "git",
    "openssh-client",
    "build-essential",
    "python3",
    "python3-venv",
    "nodejs",
    "npm",
    "ripgrep",
    "jq",
];
const AI: &[&str] = &[
    "git",
    "openssh-client",
    "python3",
    "python3-venv",
    "python3-numpy",
    "python3-scipy",
    "python3-sklearn",
    "jq",
];

const BUILTIN_PROFILES: &[(&str, &[&str])] = &[
    ("rust", &["rustc", "cargo", "build-essential"]),
    ("go", &["golang-go"]),
    ("dev", DEV),
    ("ai", AI),
    ("python", &["python3", "python3-venv", "python3-pip"]),
    ("node", &["nodejs", "npm"]),
    ("git", &["git", "openssh-client"]),
];

/// A unified view of a profile, whether built-in or community-contributed.
#[derive(Debug, Clone)]
pub struct Profile {
    pub packages: Vec<String>,
    pub builtin: bool,
    pub source: Option<std::path::PathBuf>,
}

/// Returns all available profiles: built-in first, then community (which may override).
/// When a community profile overrides a built-in, a warning is printed to stderr.
pub fn all_profiles() -> BTreeMap<String, Profile> {
    let mut map = BTreeMap::new();
    for (name, packages) in BUILTIN_PROFILES {
        map.insert(
            name.to_string(),
            Profile {
                packages: packages.iter().map(|s| s.to_string()).collect(),
                builtin: true,
                source: None,
            },
        );
    }
    let discovered = discovery::discover();
    // Detect and warn about built-in overrides (security: S1)
    for name in discovered.keys() {
        if BUILTIN_PROFILES.iter().any(|(n, _)| n == name) {
            eprintln!(
                "slim: WARNING: community profile {:?} overrides built-in profile. \
                 Built-in packages are replaced by: {}",
                name,
                discovered[name].source.display()
            );
        }
    }
    for (name, discovered) in discovered {
        map.insert(
            name.clone(),
            Profile {
                packages: discovered.packages,
                builtin: false,
                source: Some(discovered.source),
            },
        );
    }
    map
}

/// Returns the names of built-in profiles that are overridden by community profiles.
pub fn overridden_builtins() -> Vec<String> {
    let discovered = discovery::discover();
    discovered
        .keys()
        .filter(|name| BUILTIN_PROFILES.iter().any(|(n, _)| n == *name))
        .cloned()
        .collect()
}

/// Looks up a single profile by name. Community profiles override built-in ones.
pub fn resolve(name: &str) -> Option<Profile> {
    all_profiles().remove(name)
}

/// Returns the package list for a profile name, or None if unknown.
/// Kept for backward compatibility with menu.rs.
pub(crate) fn profile(name: &str) -> Option<Vec<String>> {
    resolve(name).map(|p| p.packages)
}

fn parse_packages(text: &str, arch: &str) -> BTreeSet<String> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split('\t');
            let name = fields.next()?;
            let platform = fields.next()?;
            let status = fields.next()?;
            ((platform == arch || platform == "all") && status.ends_with(" ok installed"))
                .then(|| name.to_owned())
        })
        .collect()
}

pub(crate) fn installed() -> Result<BTreeSet<String>, String> {
    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        _ => return Err("Unsupported architecture".into()),
    };
    let out = Command::new("/usr/bin/dpkg-query")
        .args(["-W", "-f=${Package}\\t${Architecture}\\t${Status}\\n"])
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err("Could not read dpkg database".into());
    }
    Ok(parse_packages(&String::from_utf8_lossy(&out.stdout), arch))
}

/// Lists all profiles with their readiness status and source.
pub fn list() -> Result<(), String> {
    let present = installed()?;
    let profiles = all_profiles();
    let overrides = overridden_builtins();

    println!(">>>_ Slim profiles  /  by newnol\n");

    // Security warning: show overridden built-ins prominently (S1 fix)
    if !overrides.is_empty() {
        println!("  \x1b[1;31m⚠ SECURITY WARNING: built-in profile(s) overridden:\x1b[0m");
        for name in &overrides {
            if let Some(p) = profiles.get(name) {
                let src = p
                    .source
                    .as_ref()
                    .map(|s| s.display().to_string())
                    .unwrap_or_default();
                println!("    \x1b[1;31m  {} <- {}\x1b[0m", name, src);
            }
        }
        println!();
    }

    for (name, profile) in &profiles {
        let missing: Vec<_> = profile
            .packages
            .iter()
            .filter(|p| !present.contains(p.as_str()))
            .collect();
        let status = if missing.is_empty() {
            "ready".to_owned()
        } else {
            format!(
                "missing: {}",
                missing
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        let origin = if profile.builtin {
            "built-in".to_string()
        } else {
            format!(
                "community: {}",
                profile
                    .source
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default()
            )
        };
        println!(
            "  {name:12} {:>2}/{}  {status}  [{origin}]",
            profile.packages.len() - missing.len(),
            profile.packages.len()
        );
    }
    if zellij::present() {
        match zellij::installed_version() {
            Some(v) if v == zellij::VERSION => {
                println!("  {:12}   {v} (pinned, up to date)", "zellij")
            }
            Some(v) => println!(
                "  {:12}   {v} installed, {} pinned (slim update)",
                "zellij",
                zellij::VERSION
            ),
            None => println!(
                "  {:12}   installed, version unreadable (pinned {})",
                "zellij",
                zellij::VERSION
            ),
        }
    } else {
        println!(
            "  {:12}   not installed (pinned {})",
            "zellij",
            zellij::VERSION
        );
    }
    println!("\nPreview: slim install <profile>");
    println!("Community: slim profiles  (list all sources)");
    Ok(())
}

/// Lists all available profiles and their sources, including search paths.
pub fn profiles() -> Result<(), String> {
    let profiles = all_profiles();
    let overrides = overridden_builtins();

    println!(">>>_ Available profiles  /  by newnol\n");

    // Security warning: show overridden built-ins prominently (S1 fix)
    if !overrides.is_empty() {
        println!("\x1b[1;31m⚠ SECURITY WARNING: built-in profile(s) overridden by community files:\x1b[0m");
        for name in &overrides {
            if let Some(p) = profiles.get(name) {
                let src = p
                    .source
                    .as_ref()
                    .map(|s| s.display().to_string())
                    .unwrap_or_default();
                println!("  \x1b[1;31m  {} <- {}\x1b[0m", name, src);
            }
        }
        println!();
    }

    println!("Built-in (compiled into slim):");
    for (name, profile) in profiles.iter().filter(|(_, p)| p.builtin) {
        println!("  {name:12}  {}", profile.packages.join(", "));
    }
    let community: Vec<_> = profiles.iter().filter(|(_, p)| !p.builtin).collect();
    if !community.is_empty() {
        println!("\nCommunity (discovered from files):");
        for (name, profile) in community {
            let src = profile
                .source
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            println!("  {name:12}  {}  ({src})", profile.packages.join(", "));
        }
    } else {
        println!("\nNo community profiles found.");
    }
    println!("\nSearch paths (later overrides earlier):");
    for path in discovery::paths() {
        let exists = if path.is_dir() { "exists" } else { "missing" };
        println!("  {}  [{}]", path.display(), exists);
    }
    println!("\nCreate your own: save a .profile file (one package per line) in any search path.");
    println!("Example: ~/.config/slim/profiles/my-stack.profile");
    Ok(())
}

/// Splits argv into `(apply, profiles)`; `Ok(None)` means help was requested.
fn parse(args: &[String]) -> Result<Option<(bool, Vec<String>)>, String> {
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

pub fn install(args: &[String]) -> Result<(), String> {
    let Some((apply, names)) = parse(args)? else {
        println!("{HELP}");
        return Ok(());
    };
    if names.is_empty() {
        return Err(format!("missing profile\n{HELP}"));
    }
    let profiles = all_profiles();
    let overrides = overridden_builtins();
    let mut packages: BTreeSet<String> = BTreeSet::new();
    let mut want_zellij = false;
    for name in &names {
        if name == "zellij" {
            want_zellij = true;
            continue;
        }
        // Security warning: warn when installing an overridden built-in (S1 fix)
        if overrides.contains(name) {
            if let Some(p) = profiles.get(name) {
                let src = p
                    .source
                    .as_ref()
                    .map(|s| s.display().to_string())
                    .unwrap_or_default();
                eprintln!(
                    "slim: \x1b[1;31mWARNING: {:?} is a community override of a built-in profile.\x1b[0m",
                    name
                );
                eprintln!("slim:   Source: {}", src);
                eprintln!("slim:   Packages: {}", p.packages.join(", "));
                eprintln!("slim:   Verify this is expected before proceeding with --apply.");
            }
        }
        match profiles.get(name) {
            Some(p) => packages.extend(p.packages.iter().cloned()),
            None => return Err(format!("unknown profile: {name}\n{HELP}")),
        }
    }
    let present = installed()?;
    let missing: Vec<String> = packages
        .iter()
        .filter(|p| !present.contains(p.as_str()))
        .cloned()
        .collect();
    let zpresent = want_zellij && zellij::present();
    let zver = if zpresent {
        zellij::installed_version()
    } else {
        None
    };
    if missing.is_empty() && (!want_zellij || zver.as_deref() == Some(zellij::VERSION)) {
        println!("nothing to do: {}", names.join(", "));
        return Ok(());
    }
    if want_zellij {
        match (zpresent, zver.as_deref()) {
            (false, _) => println!(
                "zellij {} from GitHub -> ~/.local/bin/zellij (SHA256 verified)",
                zellij::VERSION
            ),
            (true, Some(v)) if v == zellij::VERSION => println!("zellij {v} already installed"),
            (true, Some(v)) => println!(
                "zellij {v} installed; {} pinned, run slim update to upgrade",
                zellij::VERSION
            ),
            (true, None) => println!(
                "zellij installed but its version is unreadable; run slim update to reinstall {}",
                zellij::VERSION
            ),
        }
    }
    if !missing.is_empty() {
        println!(
            "sudo apt-get update\nsudo apt-get install --no-remove {}",
            missing.join(" ")
        );
    }
    if !apply {
        println!("dry run: rerun with --apply to install");
        return Ok(());
    }
    if !missing.is_empty() {
        apply_packages(&missing)?;
    }
    if !zpresent && want_zellij {
        zellij::install()?;
    }
    Ok(())
}

pub fn remove(args: &[String]) -> Result<(), String> {
    let Some((apply, names)) = parse(args)? else {
        println!("{REMOVE_HELP}");
        return Ok(());
    };
    if names.is_empty() {
        return Err(format!("missing profile\n{REMOVE_HELP}"));
    }
    let profiles = all_profiles();
    let overrides = overridden_builtins();
    let mut packages: BTreeSet<String> = BTreeSet::new();
    let mut want_zellij = false;
    for name in &names {
        if name == "zellij" {
            want_zellij = true;
            continue;
        }
        // Security warning: warn when removing an overridden built-in (S1 fix)
        if overrides.contains(name) {
            if let Some(p) = profiles.get(name) {
                let src = p
                    .source
                    .as_ref()
                    .map(|s| s.display().to_string())
                    .unwrap_or_default();
                eprintln!(
                    "slim: \x1b[1;31mWARNING: {:?} is a community override of a built-in profile.\x1b[0m",
                    name
                );
                eprintln!("slim:   Source: {}", src);
            }
        }
        match profiles.get(name) {
            Some(p) => packages.extend(p.packages.iter().cloned()),
            None => return Err(format!("unknown profile: {name}\n{REMOVE_HELP}")),
        }
    }
    let present = installed()?;
    let removable: Vec<String> = packages
        .iter()
        .filter(|p| present.contains(p.as_str()))
        .cloned()
        .collect();
    let zpresent = want_zellij && zellij::present();
    if removable.is_empty() && !zpresent {
        println!("nothing to do: {}", names.join(", "));
        return Ok(());
    }
    if !removable.is_empty() {
        println!("sudo apt-get remove {}", removable.join(" "));
    }
    if zpresent {
        println!("rm ~/.local/bin/zellij");
    }
    println!("Dependencies stay installed; inspect orphans with apt-get autoremove --dry-run");
    if !apply {
        println!("dry run: rerun with --apply to remove");
        return Ok(());
    }
    // Save a rollback snapshot before removing packages.
    match crate::rollback::snapshot() {
        Ok(path) => println!("snapshot: {}", path.display()),
        Err(e) => eprintln!("slim: WARNING: snapshot failed: {e}"),
    }
    if !removable.is_empty() {
        let status = Command::new("/usr/bin/sudo")
            .args(["/usr/bin/apt-get", "remove"])
            .args(&removable)
            .status()
            .map_err(|e| format!("cannot run sudo: {e}"))?;
        if !status.success() {
            return Err(format!("apt-get remove failed ({status})"));
        }
    }
    if zpresent {
        zellij::remove()?;
    }
    Ok(())
}

pub(crate) fn apply_packages(missing: &[String]) -> Result<(), String> {
    // Save a rollback snapshot before changing packages (see rollback.rs).
    // A snapshot failure warns but does not block the install.
    match crate::rollback::snapshot() {
        Ok(path) => println!("snapshot: {}", path.display()),
        Err(e) => eprintln!("slim: WARNING: snapshot failed: {e}"),
    }
    super::apt(&["update"])?;
    let status = Command::new("/usr/bin/sudo")
        .args(["/usr/bin/apt-get", "install", "--no-remove"])
        .args(missing)
        .status()
        .map_err(|e| format!("cannot run sudo: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("apt-get install failed ({status})"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn package_states() {
        let records="a\tamd64\tinstall ok installed\nb\tall\thold ok installed\nc\tarm64\tinstall ok installed\nd\tall\tdeinstall ok config-files\ne\tall\tinstall reinstreq installed";
        assert_eq!(
            parse_packages(records, "amd64"),
            BTreeSet::from(["a".to_owned(), "b".to_owned()])
        );
    }

    #[test]
    fn dry_run_is_the_default() {
        assert_eq!(parse(&args(&["dev"])), Ok(Some((false, args(&["dev"])))));
    }

    #[test]
    fn flags_and_errors() {
        assert_eq!(
            parse(&args(&["ai", "--apply"])).map(|o| o.map(|(a, _)| a)),
            Ok(Some(true))
        );
        assert!(parse(&args(&["--force"])).is_err());
        assert_eq!(parse(&args(&["--help"])), Ok(None));
    }

    #[test]
    fn builtin_profiles_match_spec() {
        let profiles = all_profiles();
        assert!(profiles.contains_key("git"));
        assert!(profiles.contains_key("dev"));
        assert!(profiles.contains_key("ai"));
        assert!(profiles.contains_key("rust"));
        let git = &profiles["git"];
        assert!(git.builtin);
        assert_eq!(git.packages, vec!["git", "openssh-client"]);
        assert!(profiles["dev"]
            .packages
            .contains(&"build-essential".to_string()));
        assert!(profiles["ai"]
            .packages
            .contains(&"python3-sklearn".to_string()));
        assert!(profiles["rust"].packages.contains(&"cargo".to_string()));
    }

    #[test]
    fn resolve_finds_builtin() {
        let p = resolve("git").unwrap();
        assert!(p.builtin);
        assert_eq!(p.packages, vec!["git", "openssh-client"]);
        assert!(resolve("nonexistent").is_none());
    }

    #[test]
    fn unknown_profile_fails_before_running_anything() {
        assert!(install(&args(&["nope", "--apply"]))
            .unwrap_err()
            .starts_with("unknown profile"));
        assert!(remove(&args(&["nope", "--apply"]))
            .unwrap_err()
            .starts_with("unknown profile"));
    }

    #[test]
    fn zellij_is_extra_not_an_apt_profile() {
        assert!(resolve("zellij").is_none());
        assert!(install(&args(&["zellij", "nope"])).is_err());
        assert!(remove(&args(&["zellij", "nope"])).is_err());
    }

    #[test]
    fn remove_rejects_bad_requests_before_running_anything() {
        assert!(remove(&args(&[])).is_err());
        assert!(remove(&args(&["git", "--apply", "--dry-run"])).is_err());
        assert!(remove(&args(&["--force"])).is_err());
        assert_eq!(
            parse(&args(&["zellij"])),
            Ok(Some((false, args(&["zellij"]))))
        );
    }
}
