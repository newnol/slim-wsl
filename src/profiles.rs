//! `slim install <dev|ai|python|node|git> [--dry-run|--apply]`, curated apt-get profiles.
//! Dry run by default; no shell, no `-y`, only dpkg-missing packages, allowlisted names.

use std::collections::BTreeSet;
use std::process::Command;

const HELP: &str = "usage: slim install <dev|ai|python|node|git|rust|go>... [--dry-run|--apply]";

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
    for name in &names {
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
    if missing.is_empty() {
        println!("nothing to do: {}", names.join(","));
        return Ok(());
    }
    println!(
        "sudo apt-get update\nsudo apt-get install --no-remove {}",
        missing.join(" ")
    );
    if !apply {
        println!("dry run: rerun with --apply to install");
        return Ok(());
    }
    apply_packages(&missing)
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
    }
}
