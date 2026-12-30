//! `slim install <dev|ai|python|node|git|rust|go|zellij>... [--dry-run|--apply]`, curated apt-get profiles.
//! Dry run by default; no shell, no `-y`, only dpkg-missing packages, allowlisted names.
//! Zellij is not an APT profile: it installs from a pinned GitHub release with a verified SHA256.

use crate::zellij;
use std::collections::BTreeSet;
use std::process::Command;

const HELP: &str =
    "usage: slim install <dev|ai|python|node|git|rust|go|zellij>... [--dry-run|--apply]";
const REMOVE_HELP: &str =
    "usage: slim remove <dev|ai|python|node|git|rust|go|zellij>... [--dry-run|--apply]";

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

const PROFILES: &[(&str, &[&str])] = &[
    ("rust", &["rustc", "cargo", "build-essential"]),
    ("go", &["golang-go"]),
    ("dev", DEV),
    ("ai", AI),
    ("python", &["python3", "python3-venv", "python3-pip"]),
    ("node", &["nodejs", "npm"]),
    ("git", &["git", "openssh-client"]),
];

pub(crate) fn profile(name: &str) -> Option<&'static [&'static str]> {
    PROFILES.iter().find(|(n, _)| *n == name).map(|(_, p)| *p)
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

pub fn list() -> Result<(), String> {
    let present = installed()?;
    println!(">>>_ Slim profiles  /  by newnol\n");
    for (name, packages) in PROFILES {
        let missing: Vec<_> = packages
            .iter()
            .copied()
            .filter(|p| !present.contains(*p))
            .collect();
        let status = if missing.is_empty() {
            "ready".to_owned()
        } else {
            format!("missing: {}", missing.join(", "))
        };
        println!(
            "  {name:8} {:>2}/{}  {status}",
            packages.len() - missing.len(),
            packages.len()
        );
    }
    if zellij::present() {
        match zellij::installed_version() {
            Some(v) if v == zellij::VERSION => {
                println!("  {:8}   {v} (pinned, up to date)", "zellij")
            }
            Some(v) => println!(
                "  {:8}   {v} installed, {} pinned (slim update)",
                "zellij",
                zellij::VERSION
            ),
            None => println!(
                "  {:8}   installed, version unreadable (pinned {})",
                "zellij",
                zellij::VERSION
            ),
        }
    } else {
        println!("  {:8}   not installed (pinned {})", "zellij", zellij::VERSION);
    }
    println!("\nPreview: slim install <profile>");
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
    let mut packages: BTreeSet<&'static str> = BTreeSet::new();
    let mut want_zellij = false;
    for name in &names {
        if name == "zellij" {
            want_zellij = true;
            continue;
        }
        match profile(name) {
            Some(list) => packages.extend(list.iter().copied()),
            None => return Err(format!("unknown profile: {name}\n{HELP}")),
        }
    }
    let present = installed()?;
    let missing: Vec<&str> = packages
        .into_iter()
        .filter(|p| !present.contains(*p))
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
    let mut packages: BTreeSet<&'static str> = BTreeSet::new();
    let mut want_zellij = false;
    for name in &names {
        if name == "zellij" {
            want_zellij = true;
            continue;
        }
        match profile(name) {
            Some(list) => packages.extend(list.iter().copied()),
            None => return Err(format!("unknown profile: {name}\n{REMOVE_HELP}")),
        }
    }
    let present = installed()?;
    let removable: Vec<&str> = packages
        .into_iter()
        .filter(|p| present.contains(*p))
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

pub(crate) fn apply_packages(missing: &[&str]) -> Result<(), String> {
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
    fn profiles_match_spec() {
        assert_eq!(profile("git"), Some(&["git", "openssh-client"][..]));
        assert!(profile("dev").unwrap().contains(&"build-essential"));
        assert!(profile("ai").unwrap().contains(&"python3-sklearn"));
        assert!(profile("rust").unwrap().contains(&"cargo"));
        assert!(parse(&args(&["git", "--apply", "--dry-run"])).is_err());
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
        assert_eq!(profile("zellij"), None);
        assert!(install(&args(&["zellij", "nope"])).is_err());
        assert!(remove(&args(&["zellij", "nope"])).is_err());
    }

    #[test]
    fn remove_rejects_bad_requests_before_running_anything() {
        assert!(remove(&args(&[])).is_err());
        assert!(remove(&args(&["git", "--apply", "--dry-run"])).is_err());
        assert!(remove(&args(&["--force"])).is_err());
        assert_eq!(parse(&args(&["zellij"])), Ok(Some((false, args(&["zellij"])))));
    }
}
