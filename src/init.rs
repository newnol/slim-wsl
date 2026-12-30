//! `slim init [--quick | --profile <name>] [--apply]` — guided first-time setup.
//!
//! Interactive wizard (line-based stdin/stdout prompts, like menu.rs confirmations):
//!   1. Welcome banner + what slim does
//!   2. Read-only environment checks (doctor); failures warn but do not block
//!   3. Ask user type: Developer / Data Scientist / Security Researcher / Custom
//!   4. Recommended profiles pre-selected; the user toggles any profile
//!   5. Installation preview — installs only after an explicit "y"
//!   6. Offer to run `slim audit` for a baseline security check
//!   7. Next steps
//!
//! Non-interactive modes: `--quick` selects the dev profile, `--profile <name>`
//! selects one profile (`zellij` allowed, matching `slim install`). Both preview
//! by default; `--apply` installs (dry-run is the default for destructive ops).
//!
//! The recommendation logic (`recommend`) and all input parsing are pure
//! functions, unit-tested below without needing a terminal.

use crate::{audit, doctor, profiles};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, IsTerminal, Write};

const HELP: &str = "usage: slim init [--quick | --profile <name>] [--apply]\n\
     Guided first-time setup wizard.\n\
     (no flags)         Interactive wizard (needs a terminal)\n\
     --quick            Skip questions, set up the dev profile\n\
     --profile <name>   Set up one profile (zellij allowed)\n\
     --apply            Install for real with --quick/--profile (default: preview)
     --dry-run          Preview only with --quick/--profile (default)";

/// ANSI-shadow ASCII art for "slim".
const BANNER: &str = "\
   ███████╗██╗     ██╗███╗   ███╗\n\
   ██╔════╝██║     ██║████╗ ████║\n\
   ███████╗██║     ██║██╔████╔██║\n\
   ╚════██║██║     ██║██║╚██╔╝██║\n\
   ███████║███████╗██║██║ ╚═╝ ██║\n\
   ╚══════╝╚══════╝╚═╝╚═╝     ╚═╝\n";

/// The kind of user the wizard is talking to (step 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UserType {
    Developer,
    DataScientist,
    Security,
    Custom,
}

/// How init was invoked (argument parsing result).
#[derive(Debug, PartialEq, Eq)]
enum Mode {
    Wizard,
    Quick,
    Profile(String),
}

/// Parses argv into `(mode, apply)`; `Ok(None)` means help was requested.
/// Mirrors profiles.rs: `--apply` together with `--dry-run` is an error.
fn parse_args(args: &[String]) -> Result<Option<(Mode, bool)>, String> {
    let mut mode = Mode::Wizard;
    let mut mode_set = false;
    let mut apply = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--quick" => {
                if mode_set {
                    return Err("choose one of --quick or --profile, not both".into());
                }
                mode = Mode::Quick;
                mode_set = true;
            }
            "--profile" => {
                if mode_set {
                    return Err("choose one of --quick or --profile, not both".into());
                }
                let name = iter.next().ok_or("missing value for --profile")?;
                if name.is_empty() {
                    return Err("missing value for --profile".into());
                }
                mode = Mode::Profile(name.clone());
                mode_set = true;
            }
            flag if flag.starts_with("--profile=") => {
                if mode_set {
                    return Err("choose one of --quick or --profile, not both".into());
                }
                let name = &flag["--profile=".len()..];
                if name.is_empty() {
                    return Err("missing value for --profile".into());
                }
                mode = Mode::Profile(name.to_string());
                mode_set = true;
            }
            "--apply" if args.iter().any(|a| a == "--dry-run") => {
                return Err("choose --apply or --dry-run, not both".into())
            }
            "--apply" => apply = true,
            "--dry-run" => apply = false,
            "-h" | "--help" => return Ok(None),
            flag if flag.starts_with('-') => return Err(format!("unknown flag: {flag}")),
            other => return Err(format!("unexpected argument: {other:?}")),
        }
    }
    if !mode_set
        && args
            .iter()
            .any(|arg| arg == "--apply" || arg == "--dry-run")
    {
        return Err("--apply/--dry-run require --quick or --profile".into());
    }
    Ok(Some((mode, apply)))
}

/// Maps free-text step-3 answers to a user type.
fn parse_user_type(input: &str) -> Option<UserType> {
    match input.trim().to_ascii_lowercase().as_str() {
        "1" | "developer" | "dev" => Some(UserType::Developer),
        "2" | "data" | "data scientist" | "scientist" | "ds" => Some(UserType::DataScientist),
        "3" | "security" | "security researcher" | "sec" => Some(UserType::Security),
        "4" | "custom" => Some(UserType::Custom),
        _ => None,
    }
}

/// Recommended profile names for a user type, filtered to profiles that
/// actually exist (built-in or community). Pure: unit-tested without a
/// terminal. `jupyter` and `netsec` are community profiles, so they are
/// recommended only when present in one of the discovery search paths.
/// Security users also get the built-in `slim audit`, offered in step 6.
fn recommend(user_type: UserType, available: &BTreeSet<String>) -> Vec<String> {
    let wanted: &[&str] = match user_type {
        UserType::Developer => &["dev", "git", "python", "node"],
        UserType::DataScientist => &["ai", "python", "jupyter"],
        UserType::Security => &["netsec"],
        UserType::Custom => &[],
    };
    wanted
        .iter()
        .filter(|name| available.contains(**name))
        .map(|name| name.to_string())
        .collect()
}

/// Parses a toggle answer like "1 3" into zero-based indices.
/// Returns None when any token is not a valid 1-based index.
fn parse_toggles(input: &str, len: usize) -> Option<Vec<usize>> {
    let mut indices = Vec::new();
    for word in input.split_whitespace() {
        let n: usize = word.parse().ok()?;
        if n == 0 || n > len {
            return None;
        }
        indices.push(n - 1);
    }
    (!indices.is_empty()).then_some(indices)
}

/// Prints a question and reads one line. Err on EOF so prompt loops
/// cannot spin forever on a closed stdin.
fn prompt(question: &str) -> Result<String, String> {
    print!("{question}");
    io::stdout().flush().map_err(|e| e.to_string())?;
    let mut input = String::new();
    let read = io::stdin()
        .read_line(&mut input)
        .map_err(|e| e.to_string())?;
    if read == 0 {
        return Err("unexpected end of input".into());
    }
    Ok(input.trim().to_string())
}

/// Yes/no question; Enter takes the default.
fn confirm(question: &str, default_yes: bool) -> Result<bool, String> {
    let hint = if default_yes { "[Y/n]" } else { "[y/N]" };
    let answer = prompt(&format!("{question} {hint} "))?;
    if answer.is_empty() {
        return Ok(default_yes);
    }
    Ok(matches!(answer.to_ascii_lowercase().as_str(), "y" | "yes"))
}

fn ask_user_type() -> Result<UserType, String> {
    println!("How will you use slim?");
    println!("  1) Developer");
    println!("  2) Data Scientist");
    println!("  3) Security Researcher");
    println!("  4) Custom — pick profiles myself");
    loop {
        let answer = prompt("Choose [1-4]: ")?;
        if let Some(user_type) = parse_user_type(&answer) {
            return Ok(user_type);
        }
        println!("Please enter 1, 2, 3 or 4.");
    }
}

/// Step 4: list every available profile with the recommended ones
/// pre-checked. The user toggles entries by number; Enter accepts.
fn pick_profiles(
    recommended: &[String],
    available: &BTreeSet<String>,
) -> Result<Vec<String>, String> {
    let names: Vec<String> = available.iter().cloned().collect();
    let mut selected: BTreeSet<String> = recommended.iter().cloned().collect();
    loop {
        println!();
        for (i, name) in names.iter().enumerate() {
            let mark = if selected.contains(name) {
                "[x]"
            } else {
                "[ ]"
            };
            let note = if recommended.contains(name) {
                " (recommended)"
            } else {
                ""
            };
            println!("  {mark} {:>2}) {name}{note}", i + 1);
        }
        let input = prompt("\nToggle numbers (e.g. '2 4'), or press Enter to continue: ")?;
        if input.is_empty() {
            break;
        }
        match parse_toggles(&input, names.len()) {
            Some(indices) => {
                for i in indices {
                    if !selected.remove(&names[i]) {
                        selected.insert(names[i].clone());
                    }
                }
            }
            None => println!("Please enter profile numbers separated by spaces."),
        }
    }
    Ok(names
        .into_iter()
        .filter(|name| selected.contains(name))
        .collect())
}

/// Step 5: per-profile readiness and the exact apt-get plan.
/// Returns true when anything is missing (an install would do something).
fn preview(all: &BTreeMap<String, profiles::Profile>, selected: &[String]) -> Result<bool, String> {
    let present = profiles::installed()?;
    let mut missing_all: BTreeSet<String> = BTreeSet::new();
    for name in selected {
        let Some(profile) = all.get(name) else {
            continue;
        };
        let missing: Vec<&str> = profile
            .packages
            .iter()
            .filter(|pkg| !present.contains(pkg.as_str()))
            .map(String::as_str)
            .collect();
        missing_all.extend(missing.iter().map(|s| s.to_string()));
        if missing.is_empty() {
            println!(
                "  {name:12} ready ({} packages installed)",
                profile.packages.len()
            );
        } else {
            println!("  {name:12} missing: {}", missing.join(", "));
        }
    }
    if missing_all.is_empty() {
        println!("\nEverything selected is already installed.");
        Ok(false)
    } else {
        println!("\n  sudo apt-get update");
        println!(
            "  sudo apt-get install --no-remove {}",
            missing_all.into_iter().collect::<Vec<_>>().join(" ")
        );
        Ok(true)
    }
}

fn next_steps() {
    println!("\nNext steps:");
    println!("  slim menu      Pick tools and stacks interactively");
    println!("  slim stats     System dashboard (CPU, RAM, disk, network)");
    println!("  slim list      Show profile readiness and missing packages");
    println!("  slim doctor    Re-run the environment checks");
    println!("  slim audit     Scan installed packages for known CVEs");
}

/// `--quick` / `--profile <name>`: no questions, straight to the plan.
/// Dry-run by default; `--apply` installs.
fn non_interactive(names: &[String], apply: bool) -> Result<(), String> {
    let all = profiles::all_profiles();
    for name in names {
        // zellij installs from GitHub, not APT — `slim install` accepts it
        // as an extra, so init accepts it too.
        if name != "zellij" && !all.contains_key(name.as_str()) {
            return Err(format!("unknown profile: {name}\n{HELP}"));
        }
    }
    print!("{BANNER}");
    println!("       >>>_  Slim WSL  /  by newnol\n");
    println!("Selected profiles: {}\n", names.join(", "));
    let mut install_args: Vec<String> = names.to_vec();
    install_args.push(if apply { "--apply" } else { "--dry-run" }.to_string());
    profiles::install(&install_args)?;
    next_steps();
    Ok(())
}

/// The interactive wizard.
fn wizard() -> Result<(), String> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(
            "slim init needs an interactive terminal; use --quick or --profile <name> instead"
                .into(),
        );
    }
    // Step 1: welcome.
    print!("{BANNER}");
    println!("       >>>_  Slim WSL  /  by newnol\n");
    println!("Welcome to slim — a sharp, minimal toolkit for WSL.");
    println!("This wizard will check your environment, recommend profiles,");
    println!("and preview exactly what would be installed.");
    println!("Nothing is installed without your explicit confirmation.\n");

    // Step 2: read-only doctor checks; failures warn but do not block.
    println!("[2/7] Environment check (read-only)");
    match doctor::run() {
        Ok(()) => println!("All checks passed."),
        Err(e) => println!("{e} — continuing; revisit with `slim doctor` anytime."),
    }

    // Step 3: user type.
    println!("\n[3/7] About you");
    let user_type = ask_user_type()?;

    // Step 4: recommended profiles, user toggles.
    println!("\n[4/7] Choose profiles");
    let all = profiles::all_profiles();
    let available: BTreeSet<String> = all.keys().cloned().collect();
    let recommended = recommend(user_type, &available);
    if recommended.is_empty() {
        println!("No recommendation matches your choice — pick any profiles below.");
    } else {
        println!("Recommended for you: {}", recommended.join(", "));
    }
    if user_type == UserType::Security {
        println!("slim audit (the built-in CVE scanner) is offered in step 6.");
    }
    let selected = pick_profiles(&recommended, &available)?;

    // Step 5: preview, then install only on an explicit "y".
    if selected.is_empty() {
        println!("\n[5/7] No profiles selected — nothing to install.");
    } else {
        println!("\n[5/7] Installation preview");
        if preview(&all, &selected)? {
            if confirm("\nInstall now?", false)? {
                let mut install_args: Vec<String> = selected.clone();
                install_args.push("--apply".to_string());
                profiles::install(&install_args)?;
            } else {
                println!(
                    "Skipped. Run later: slim install {} --apply",
                    selected.join(" ")
                );
            }
        }
    }

    // Step 6: optional baseline audit. Findings are reported, not fatal here.
    println!("\n[6/7] Baseline security check");
    if confirm(
        "Run slim audit now (scans installed packages for known CVEs)?",
        false,
    )? {
        match audit::run(&[]) {
            Ok(()) => println!("Audit complete: no high-severity findings."),
            Err(e) => println!("Audit finished: {e}"),
        }
    } else {
        println!("Skipped. Run `slim audit` anytime.");
    }

    // Step 7: next steps.
    println!("\n[7/7] You're all set!");
    next_steps();
    Ok(())
}

pub fn run(args: &[String]) -> Result<(), String> {
    let Some((mode, apply)) = parse_args(args)? else {
        println!("{HELP}");
        return Ok(());
    };
    match mode {
        Mode::Wizard => wizard(),
        Mode::Quick => non_interactive(&["dev".to_string()], apply),
        Mode::Profile(name) => non_interactive(&[name], apply),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn available(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn developer_gets_the_dev_stack() {
        let avail = available(&["dev", "git", "python", "node", "ai", "rust", "go"]);
        assert_eq!(
            recommend(UserType::Developer, &avail),
            vec!["dev", "git", "python", "node"]
        );
    }

    #[test]
    fn recommendations_skip_unavailable_profiles() {
        // jupyter is not built in; recommend it only when a community
        // profile provides it.
        let no_jupyter = available(&["ai", "python", "dev"]);
        assert_eq!(
            recommend(UserType::DataScientist, &no_jupyter),
            vec!["ai", "python"]
        );
        let with_jupyter = available(&["ai", "python", "jupyter"]);
        assert_eq!(
            recommend(UserType::DataScientist, &with_jupyter),
            vec!["ai", "python", "jupyter"]
        );
    }

    #[test]
    fn security_needs_the_netsec_community_profile() {
        let with_netsec = available(&["dev", "netsec"]);
        assert_eq!(recommend(UserType::Security, &with_netsec), vec!["netsec"]);
        let without_netsec = available(&["dev", "git", "python"]);
        assert!(recommend(UserType::Security, &without_netsec).is_empty());
    }

    #[test]
    fn custom_recommends_nothing() {
        let avail = available(&["dev", "git", "python", "node"]);
        assert!(recommend(UserType::Custom, &avail).is_empty());
    }

    #[test]
    fn recommendation_order_is_stable() {
        let avail = available(&["node", "dev", "git", "python"]);
        assert_eq!(
            recommend(UserType::Developer, &avail),
            vec!["dev", "git", "python", "node"]
        );
    }

    #[test]
    fn user_type_input_accepts_numbers_and_names() {
        assert_eq!(parse_user_type("1"), Some(UserType::Developer));
        assert_eq!(parse_user_type("dev"), Some(UserType::Developer));
        assert_eq!(parse_user_type("Developer"), Some(UserType::Developer));
        assert_eq!(parse_user_type("2"), Some(UserType::DataScientist));
        assert_eq!(
            parse_user_type("data scientist"),
            Some(UserType::DataScientist)
        );
        assert_eq!(parse_user_type("3"), Some(UserType::Security));
        assert_eq!(parse_user_type("security"), Some(UserType::Security));
        assert_eq!(parse_user_type("4"), Some(UserType::Custom));
        assert_eq!(parse_user_type("custom"), Some(UserType::Custom));
        assert_eq!(parse_user_type(" 2 "), Some(UserType::DataScientist));
        assert_eq!(parse_user_type("5"), None);
        assert_eq!(parse_user_type(""), None);
        assert_eq!(parse_user_type("wizard"), None);
    }

    #[test]
    fn toggles_parse_and_validate_range() {
        assert_eq!(parse_toggles("1 3", 4), Some(vec![0, 2]));
        assert_eq!(parse_toggles("4", 4), Some(vec![3]));
        assert_eq!(parse_toggles("2  2", 4), Some(vec![1, 1]));
        assert_eq!(parse_toggles("0", 4), None);
        assert_eq!(parse_toggles("5", 4), None);
        assert_eq!(parse_toggles("1 x", 4), None);
        assert_eq!(parse_toggles("-1", 4), None);
        assert_eq!(parse_toggles("   ", 4), None);
    }

    #[test]
    fn arg_parsing_modes() {
        assert_eq!(parse_args(&args(&[])), Ok(Some((Mode::Wizard, false))));
        assert_eq!(
            parse_args(&args(&["--quick"])),
            Ok(Some((Mode::Quick, false)))
        );
        assert_eq!(
            parse_args(&args(&["--quick", "--apply"])),
            Ok(Some((Mode::Quick, true)))
        );
        assert_eq!(
            parse_args(&args(&["--quick", "--dry-run"])),
            Ok(Some((Mode::Quick, false)))
        );
        assert_eq!(
            parse_args(&args(&["--profile", "netsec"])),
            Ok(Some((Mode::Profile("netsec".to_string()), false)))
        );
        assert_eq!(
            parse_args(&args(&["--profile=git", "--apply"])),
            Ok(Some((Mode::Profile("git".to_string()), true)))
        );
        assert_eq!(
            parse_args(&args(&["--profile", "zellij"])),
            Ok(Some((Mode::Profile("zellij".to_string()), false)))
        );
        assert_eq!(parse_args(&args(&["--help"])), Ok(None));
        assert_eq!(parse_args(&args(&["-h"])), Ok(None));
    }

    #[test]
    fn arg_parsing_rejects_conflicts_and_junk() {
        assert!(parse_args(&args(&["--quick", "--profile", "dev"])).is_err());
        assert!(parse_args(&args(&["--profile", "dev", "--quick"])).is_err());
        assert!(parse_args(&args(&["--quick", "--quick"])).is_err());
        assert!(parse_args(&args(&["--apply", "--dry-run"])).is_err());
        assert!(parse_args(&args(&["--dry-run", "--apply"])).is_err());
        assert!(parse_args(&args(&["--apply"])).is_err());
        assert!(parse_args(&args(&["--dry-run"])).is_err());
        assert!(parse_args(&args(&["--profile"])).is_err());
        assert!(parse_args(&args(&["--profile="])).is_err());
        assert!(parse_args(&args(&["--force"])).is_err());
        assert!(parse_args(&args(&["dev"])).is_err());
    }

    #[test]
    fn banner_is_six_lines_of_ascii_art() {
        assert_eq!(BANNER.lines().count(), 6);
        assert!(BANNER.contains('█'));
        assert!(HELP.contains("--quick"));
        assert!(HELP.contains("--profile"));
    }
}
