//! `slim profile <subcommand>` — profile management tools.
//!
//!   slim profile new <name>   interactive creator; writes ~/.config/slim/profiles/<name>.profile
//!   slim profile lint <file>  validate a .profile file; exit 0 if valid, 1 listing every problem
//!   slim profile diff <a> <b> compare two profiles; each is a name or a .profile file path
//!   slim profile show <name>  source, packages and installed status of one profile
//!
//! Validation is shared with discovery.rs (valid_name, valid_package, parse_profile),
//! so `new` and `lint` accept exactly what profile discovery accepts and `diff`
//! parses files with the same parser discovery uses. Resolution and package status
//! come from profiles::resolve / profiles::installed, so built-in overrides surface
//! the same S1 warnings as `slim list`. `new` never overwrites an existing file
//! (O_EXCL via create_new) and refuses symlinked directories, following the R1
//! patterns in menu.rs; creating a brand-new file is not destructive, so no
//! --apply gate is needed.

use crate::{discovery, profiles, zellij};
use std::collections::BTreeSet;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

const HELP: &str = "usage: slim profile <subcommand> [args]\n\
     new <name>     create a profile interactively in ~/.config/slim/profiles/\n\
     lint <file>    validate a .profile file; exit 0 if valid, 1 listing every problem\n\
     diff <a> <b>   compare two profiles; each is a name or a .profile file path\n\
     show <name>    show source, packages and installed status of a profile";

pub fn run(args: &[String]) -> Result<(), String> {
    let Some((cmd, rest)) = args.split_first() else {
        println!("{HELP}");
        return Ok(());
    };
    if matches!(cmd.as_str(), "help" | "-h" | "--help")
        || rest.iter().any(|a| a == "-h" || a == "--help")
    {
        println!("{HELP}");
        return Ok(());
    }
    match cmd.as_str() {
        "new" => new(rest),
        "lint" => lint(rest),
        "diff" => diff(rest),
        "show" => show(rest),
        _ => Err(format!("unknown profile subcommand: {cmd:?}\n{HELP}")),
    }
}

/// Directory `profile new` writes to. Mirrors discovery's config search path so the
/// new file is always discoverable: $XDG_CONFIG_HOME/slim/profiles when set and
/// valid, otherwise ~/.config/slim/profiles.
fn profiles_dir() -> Result<PathBuf, String> {
    if let Some(config) = env::var_os("XDG_CONFIG_HOME") {
        let dir = PathBuf::from(&config);
        if config.is_empty() || !dir.is_absolute() {
            return Err("XDG_CONFIG_HOME must be a non-empty absolute path".into());
        }
        return Ok(dir.join("slim/profiles"));
    }
    let home = PathBuf::from(env::var_os("HOME").ok_or("HOME is unset")?);
    if !home.is_absolute() {
        return Err("HOME must be absolute".into());
    }
    Ok(home.join(".config/slim/profiles"))
}

/// Renders the .profile text: comment header plus one package per line.
/// Round-trips through discovery::parse_profile, like export.rs does.
fn render_profile(name: &str, packages: &[String]) -> String {
    let mut out = format!(
        "# slim profile: {name}\n# {} packages, created by slim profile new\n",
        packages.len()
    );
    for pkg in packages {
        out.push_str(pkg);
        out.push('\n');
    }
    out
}

fn new(args: &[String]) -> Result<(), String> {
    let [name] = args else {
        return Err(format!("usage: slim profile new <name>\n{HELP}"));
    };
    if !discovery::valid_name(name) {
        return Err(format!(
            "invalid profile name: {name:?}\n\
             names start with a lowercase letter and use only a-z, 0-9, '-' and '_'; max 31 chars"
        ));
    }
    let dir = profiles_dir()?;
    let path = dir.join(format!("{name}.profile"));
    // Refuse to clobber anything already there, including (broken) symlinks;
    // creation below re-checks atomically with O_EXCL.
    if fs::symlink_metadata(&path).is_ok() {
        return Err(format!("profile already exists: {}", path.display()));
    }
    // Overriding is a supported feature but never silent (same S1 culture as
    // profiles.rs); resolve() also prints its usual override warnings.
    if let Some(existing) = profiles::resolve(name) {
        if existing.builtin {
            eprintln!(
                "slim: note: {name:?} is a built-in profile; a community file with this name overrides it"
            );
        } else if let Some(src) = &existing.source {
            eprintln!(
                "slim: note: community profile {name:?} already exists at {}",
                src.display()
            );
        }
    }
    println!(">>>_ New profile: {name}");
    println!("Enter APT packages one per line; an empty line finishes.\n");
    let stdin = io::stdin();
    let mut packages: Vec<String> = Vec::new();
    loop {
        print!("package [{}]: ", packages.len() + 1);
        io::stdout().flush().map_err(|e| e.to_string())?;
        let mut line = String::new();
        let read = stdin.read_line(&mut line).map_err(|e| e.to_string())?;
        let entry = line.trim();
        if read == 0 || entry.is_empty() {
            break;
        }
        if !discovery::valid_package(entry) {
            println!("  invalid package name {entry:?}; use letters, digits, '+', '-' and '.'");
            continue;
        }
        if packages.iter().any(|p| p == entry) {
            println!("  {entry} is already listed; skipping");
            continue;
        }
        packages.push(entry.to_string());
    }
    if packages.is_empty() {
        return Err("no packages entered; profile not created".into());
    }
    // Security: refuse to write through a symlinked profiles directory (R1 pattern).
    if let Ok(meta) = fs::symlink_metadata(&dir) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing symlinked directory: {}", dir.display()));
        }
    }
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    // Security: create_new(true) = O_EXCL; fails instead of overwriting any existing
    // file or symlink (R1 pattern from menu.rs).
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    file.write_all(render_profile(name, &packages).as_bytes())
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    println!(
        "\nCreated {} ({} packages):",
        path.display(),
        packages.len()
    );
    for pkg in &packages {
        println!("  {pkg}");
    }
    println!("\nPreview: slim install {name}");
    println!("Check:   slim profile lint {}", path.display());
    Ok(())
}

/// Everything wrong with one profile file's contents; empty problems means valid.
/// Unlike discovery::parse_profile (fails fast, dedups silently), lint lists every
/// problem: name rules, package syntax, duplicates and empty files.
struct LintReport {
    problems: Vec<String>,
    packages: usize,
}

fn lint_content(content: &str, path: &Path) -> LintReport {
    let mut problems = Vec::new();
    // The file stem becomes the profile name (same rule as discovery::scan_dir).
    match path.file_stem().and_then(|s| s.to_str()) {
        Some(stem) if discovery::valid_name(stem) => {}
        Some(stem) => problems.push(format!(
            "{}: invalid profile name {stem:?}; names start lowercase and use only a-z, 0-9, '-' and '_' (max 31 chars)",
            path.display()
        )),
        None => problems.push(format!("{}: cannot determine profile name", path.display())),
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut packages = 0usize;
    for (lineno, raw) in content.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Same inline-comment rule as discovery::parse_profile.
        let pkg = line.split('#').next().unwrap_or("").trim();
        if pkg.is_empty() {
            continue;
        }
        if !discovery::valid_package(pkg) {
            problems.push(format!(
                "{}:{}: invalid package name: {pkg:?}",
                path.display(),
                lineno + 1
            ));
            continue;
        }
        if !seen.insert(pkg) {
            problems.push(format!(
                "{}:{}: duplicate package: {pkg:?}",
                path.display(),
                lineno + 1
            ));
            continue;
        }
        packages += 1;
    }
    if packages == 0 {
        problems.push(format!("{}: no packages listed", path.display()));
    }
    LintReport { problems, packages }
}

fn lint(args: &[String]) -> Result<(), String> {
    let [file] = args else {
        return Err(format!("usage: slim profile lint <file>\n{HELP}"));
    };
    let path = Path::new(file);
    let content =
        fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let report = lint_content(&content, path);
    if report.problems.is_empty() {
        println!("{}: OK ({} packages)", path.display(), report.packages);
        return Ok(());
    }
    // main prints "slim: {e}" to stderr and exits 1, so every problem is listed.
    Err(report.problems.join("\n"))
}

/// True when the argument denotes a file path rather than a profile name.
fn is_path_arg(arg: &str) -> bool {
    arg.contains('/') || arg.ends_with(".profile")
}

/// Loads a profile given as a name (profiles::resolve) or as a .profile file path
/// (discovery::parse_profile, so diff accepts exactly what discovery accepts).
fn load(arg: &str) -> Result<(String, Vec<String>), String> {
    if is_path_arg(arg) {
        let path = Path::new(arg);
        let content =
            fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let packages = discovery::parse_profile(&content, path)?;
        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(arg)
            .to_string();
        Ok((name, packages))
    } else {
        profiles::resolve(arg)
            .map(|p| (arg.to_string(), p.packages))
            .ok_or_else(|| format!("unknown profile: {arg}\n{HELP}"))
    }
}

/// Returns (only in a, only in b, common); each list is sorted and deduplicated.
fn diff_packages(a: &[String], b: &[String]) -> (Vec<String>, Vec<String>, Vec<String>) {
    let set_a: BTreeSet<&str> = a.iter().map(String::as_str).collect();
    let set_b: BTreeSet<&str> = b.iter().map(String::as_str).collect();
    (
        set_a.difference(&set_b).map(|s| s.to_string()).collect(),
        set_b.difference(&set_a).map(|s| s.to_string()).collect(),
        set_a.intersection(&set_b).map(|s| s.to_string()).collect(),
    )
}

fn print_section(title: &str, items: &[String]) {
    if items.is_empty() {
        println!("  {title}: none");
    } else {
        println!("  {title} ({}):", items.len());
        for item in items {
            println!("    {item}");
        }
    }
}

fn diff(args: &[String]) -> Result<(), String> {
    let [a, b] = args else {
        return Err(format!("usage: slim profile diff <a> <b>\n{HELP}"));
    };
    let (name_a, pkgs_a) = load(a)?;
    let (name_b, pkgs_b) = load(b)?;
    let (only_a, only_b, common) = diff_packages(&pkgs_a, &pkgs_b);
    println!(">>>_ Profile diff: {name_a}  vs  {name_b}\n");
    print_section(&format!("Only in {name_a}"), &only_a);
    print_section(&format!("Only in {name_b}"), &only_b);
    print_section("Common", &common);
    Ok(())
}

fn show(args: &[String]) -> Result<(), String> {
    let [name] = args else {
        return Err(format!("usage: slim profile show <name>\n{HELP}"));
    };
    let profile =
        profiles::resolve(name).ok_or_else(|| format!("unknown profile: {name}\n{HELP}"))?;
    let mut present = profiles::installed()?;
    if zellij::present() {
        // Zellij is not an APT package; menu.rs counts it the same way.
        present.insert("zellij".to_string());
    }
    println!(">>>_ Profile: {name}\n");
    if profile.builtin {
        println!("  Source: built-in (compiled into slim)");
    } else {
        match &profile.source {
            Some(src) => println!("  Source: community file {}", src.display()),
            None => println!("  Source: community"),
        }
        if profiles::overridden_builtins().iter().any(|n| n == name) {
            println!("  \x1b[1;31m⚠ overrides the built-in profile {name:?}\x1b[0m");
        }
    }
    println!("  Packages: {}", profile.packages.len());
    let mut missing = 0usize;
    for pkg in &profile.packages {
        if present.contains(pkg.as_str()) {
            println!("    [ok]  {pkg}");
        } else {
            missing += 1;
            println!("    [!]   {pkg}  (missing)");
        }
    }
    if missing == 0 {
        println!("\n  Status: ready; all packages installed");
    } else {
        println!(
            "\n  Status: {missing} of {} packages missing",
            profile.packages.len()
        );
        println!("  Preview: slim install {name}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    /// Fresh temp directory per test (distinct tag avoids parallel-test collisions).
    fn test_dir(tag: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!("slim-profile-cmd-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn lint_accepts_valid_profile() {
        let report = lint_content(
            "# header\ngit\ncurl # http client\n\nwget\n",
            Path::new("my-stack.profile"),
        );
        assert!(report.problems.is_empty(), "{:?}", report.problems);
        assert_eq!(report.packages, 3);
    }

    #[test]
    fn lint_lists_every_problem() {
        let report = lint_content("bad pkg!\ngit\ngit\n", Path::new("Bad-Name.profile"));
        assert_eq!(report.problems.len(), 3, "{:?}", report.problems);
        assert!(report.problems[0].contains("invalid profile name"));
        assert!(report.problems[1].contains(":1: invalid package name"));
        assert!(report.problems[2].contains(":3: duplicate package"));
        assert_eq!(report.packages, 1);
    }

    #[test]
    fn lint_rejects_empty_profile() {
        let report = lint_content("# only comments\n\n   \n", Path::new("empty.profile"));
        assert_eq!(report.problems.len(), 1, "{:?}", report.problems);
        assert!(report.problems[0].contains("no packages listed"));
        assert_eq!(report.packages, 0);
    }

    #[test]
    fn lint_flags_invalid_names() {
        for file in ["Bad.profile", "-lead.profile", "has space.profile"] {
            let report = lint_content("git\n", Path::new(file));
            assert_eq!(report.problems.len(), 1, "{file}: {:?}", report.problems);
            assert!(
                report.problems[0].contains("invalid profile name"),
                "{file}"
            );
        }
        let long = format!("{}.profile", "a".repeat(32));
        let report = lint_content("git\n", Path::new(&long));
        assert!(report.problems[0].contains("invalid profile name"));
    }

    #[test]
    fn lint_handles_crlf_and_comment_only_lines() {
        let report = lint_content(
            "git\r\n# comment\r\ncurl#inline\r\n",
            Path::new("ok.profile"),
        );
        assert!(report.problems.is_empty(), "{:?}", report.problems);
        assert_eq!(report.packages, 2);
    }

    #[test]
    fn lint_and_discovery_agree_on_valid_files() {
        for content in [
            "git\n",
            "# h\ngit\ncurl # c\n\nwget\n",
            "g++\npython3.11\nlibssl-dev\n",
        ] {
            let path = Path::new("ok.profile");
            let report = lint_content(content, path);
            assert!(
                report.problems.is_empty(),
                "{content:?}: {:?}",
                report.problems
            );
            assert!(
                discovery::parse_profile(content, path).is_ok(),
                "{content:?}"
            );
        }
    }

    #[test]
    fn rendered_profile_round_trips_through_discovery_parser() {
        let packages = strings(&["curl", "git"]);
        let text = render_profile("my-stack", &packages);
        let parsed = discovery::parse_profile(&text, Path::new("my-stack.profile")).unwrap();
        assert_eq!(parsed, packages);
        let report = lint_content(&text, Path::new("my-stack.profile"));
        assert!(report.problems.is_empty(), "{:?}", report.problems);
        assert_eq!(report.packages, 2);
    }

    #[test]
    fn diff_disjoint_profiles() {
        let (only_a, only_b, common) =
            diff_packages(&strings(&["git", "curl"]), &strings(&["python3"]));
        assert_eq!(only_a, strings(&["curl", "git"]));
        assert_eq!(only_b, strings(&["python3"]));
        assert!(common.is_empty());
    }

    #[test]
    fn diff_overlapping_profiles() {
        let (only_a, only_b, common) = diff_packages(
            &strings(&["git", "curl", "jq"]),
            &strings(&["git", "python3"]),
        );
        assert_eq!(only_a, strings(&["curl", "jq"]));
        assert_eq!(only_b, strings(&["python3"]));
        assert_eq!(common, strings(&["git"]));
    }

    #[test]
    fn diff_identical_profiles() {
        let (only_a, only_b, common) =
            diff_packages(&strings(&["git", "curl"]), &strings(&["curl", "git"]));
        assert!(only_a.is_empty());
        assert!(only_b.is_empty());
        assert_eq!(common, strings(&["curl", "git"]));
    }

    #[test]
    fn diff_deduplicates_and_handles_empty() {
        let (only_a, only_b, common) = diff_packages(&strings(&["git", "git"]), &strings(&["git"]));
        assert!(only_a.is_empty());
        assert!(only_b.is_empty());
        assert_eq!(common, strings(&["git"]));
        let (only_a, only_b, common) = diff_packages(&[], &strings(&["git"]));
        assert!(only_a.is_empty());
        assert_eq!(only_b, strings(&["git"]));
        assert!(common.is_empty());
    }

    #[test]
    fn path_arguments_are_recognized() {
        assert!(!is_path_arg("git"));
        assert!(!is_path_arg("my-stack"));
        assert!(is_path_arg("./git"));
        assert!(is_path_arg("dir/foo"));
        assert!(is_path_arg("/tmp/x.profile"));
        assert!(is_path_arg("foo.profile"));
    }

    #[test]
    fn load_reads_profile_files() {
        let dir = test_dir("load");
        let path = dir.join("a.profile");
        fs::write(&path, "git\ncurl # c\n\n").unwrap();
        let (name, packages) = load(path.to_str().unwrap()).unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(name, "a");
        assert_eq!(packages, strings(&["git", "curl"]));
    }

    #[test]
    fn load_rejects_invalid_files_and_unknown_names() {
        let dir = test_dir("load-bad");
        let path = dir.join("bad.profile");
        fs::write(&path, "git\nbad pkg!\n").unwrap();
        let err = load(path.to_str().unwrap()).unwrap_err();
        let _ = fs::remove_dir_all(&dir);
        assert!(err.contains("invalid package name"), "{err}");
        assert!(load("/nonexistent/x.profile").is_err());
        assert!(load("no-such-profile-xyz").is_err());
    }
}
