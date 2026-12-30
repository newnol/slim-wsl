#![forbid(unsafe_code)]
mod audit;
mod completions;
mod discovery;
mod doctor;
mod export;
mod info;
mod init;
mod menu;
mod output;
mod profile_cmd;
mod profiles;
mod report;
mod rollback;
mod setup;
mod stats;
mod zellij;
use std::{
    env,
    process::{Command, ExitCode},
};

const HELP: &str = ">>>_  Slim WSL  /  by newnol

  slim menu               Pick tools and stacks interactively (alias: setup)
  slim init               Guided first-time setup wizard
  slim info               Image, architecture, kernel and installed packages
  slim doctor             Read-only environment checks
  slim stats              System dashboard: CPU, RAM, disk, network (--json, --watch N)
  slim audit              Scan installed packages for known CVEs (OSV.dev)
  slim report             Security report: system, packages, CVEs (HTML/Markdown/JSON)
  slim list               Show profile readiness and missing packages
  slim profiles           List all profiles (built-in + community) and search paths
  slim profile SUBCMD     Manage profiles: new, lint, diff, show
  slim install PROFILE    Preview missing packages (add --apply to install)
  slim remove PROFILE     Preview removal (add --apply to remove)
  slim export             Export installed packages as a shareable .profile file
  slim import SOURCE      Preview install from a .profile file or https:// URL
  slim rollback list      Show available snapshots
  slim rollback latest    Preview rollback (add --apply to restore)
  slim update             Preview APT refresh, upgrade and Zellij check (add --apply to run)
  slim clean              Preview APT archive cleanup (add --apply to run)
  slim completions SHELL  Generate shell completions (bash|zsh|fish)

  Profiles: dev  ai  python  node  git  rust  go  + community (.profile files)
  Extras: zellij (pinned GitHub release, SHA256 verified)
  Community: ~/.config/slim/profiles/*.profile (one package per line)
  Example: slim install git python --apply";

fn apt(args: &[&str]) -> Result<(), String> {
    let status = Command::new("/usr/bin/sudo")
        .arg("/usr/bin/apt-get")
        .args(args)
        .status()
        .map_err(|e| e.to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("apt-get {} failed: {status}", args[0]))
    }
}
fn run(args: &[String]) -> Result<(), String> {
    let Some((cmd, rest)) = args.split_first() else {
        println!("{HELP}");
        return Ok(());
    };
    match cmd.as_str() {
        "install" => return profiles::install(rest),
        "remove" => return profiles::remove(rest),
        "audit" => return audit::run(rest),
        "stats" => return stats::run(rest),
        "report" => return report::run(rest),
        "export" => return export::run_export(rest),
        "import" => return export::run_import(rest),
        "profile" => return profile_cmd::run(rest),
        "rollback" => return rollback::run(rest),
        "init" => return init::run(rest),
        "completions" => return completions::run(rest),
        "update" | "clean" => {
            let apply = match rest {
                [] => false,
                [flag] if flag == "--dry-run" => false,
                [flag] if flag == "--apply" => true,
                _ => return Err(format!("usage: slim {cmd} [--apply|--dry-run]")),
            };
            let plan: &[&[&str]] = if cmd == "clean" {
                &[&["clean"]]
            } else {
                &[&["update"], &["upgrade", "--no-remove"]]
            };
            for step in plan {
                println!("sudo apt-get {}", step.join(" "));
                if apply {
                    apt(step)?
                }
            }
            if cmd == "update" && zellij::present() {
                match zellij::installed_version() {
                    Some(v) if v == zellij::VERSION => println!("zellij {v} is up to date"),
                    Some(v) => {
                        println!(
                            "zellij {v} -> {} from GitHub (SHA256 verified)",
                            zellij::VERSION
                        );
                        if apply {
                            zellij::update()?;
                        }
                    }
                    None => {
                        println!(
                            "zellij (version unreadable) -> {} from GitHub (SHA256 verified)",
                            zellij::VERSION
                        );
                        if apply {
                            zellij::update()?;
                        }
                    }
                }
            }
            if !apply {
                println!("Preview only. Run slim {cmd} --apply to proceed.")
            }
        }
        _ if !rest.is_empty() => return Err("Unexpected arguments. See slim help".into()),
        "help" | "--help" | "-h" => println!("{HELP}"),
        "--version" | "-V" => println!("slim {}", env!("CARGO_PKG_VERSION")),
        "menu" | "setup" => return menu::run(),
        "info" => info::show(),
        "doctor" => return doctor::run(),
        "list" => return profiles::list(),
        "profiles" => return profiles::profiles(),
        _ => return Err("Unknown command. See slim help".into()),
    }
    Ok(())
}
fn main() -> ExitCode {
    let result = if env::args_os().next().as_deref()
        == Some(std::ffi::OsStr::new("/usr/local/sbin/slim-first-boot"))
    {
        setup::run()
    } else {
        run(&env::args().skip(1).collect::<Vec<_>>())
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("slim: {e}");
            ExitCode::FAILURE
        }
    }
}
