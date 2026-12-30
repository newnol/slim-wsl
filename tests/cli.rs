use std::process::Command;

fn cli(args: &[&str], success: bool) -> String {
    cli_env(args, success, None)
}

fn cli_env(args: &[&str], success: bool, home: Option<&str>) -> String {
    let mut command = Command::new(env!("CARGO_BIN_EXE_slim"));
    command.args(args).env_clear();
    if let Some(home) = home {
        command.env("HOME", home);
    }
    let output = command.output().unwrap();
    assert_eq!(output.status.success(), success, "{args:?}: {output:?}");
    String::from_utf8(if success {
        output.stdout
    } else {
        output.stderr
    })
    .unwrap()
}

#[test]
fn discover_commands_without_a_shell() {
    assert_eq!(cli(&[], true), cli(&["help"], true));
    assert!(cli(&["--version"], true).contains(env!("CARGO_PKG_VERSION")));
    assert!(cli(&["install", "--help"], true).contains("--dry-run"));
    assert!(cli(&["remove", "--help"], true).contains("--dry-run"));
    for cmd in ["init", "stats", "report", "completions"] {
        let help = cli(&[cmd, "--help"], true);
        assert!(help.starts_with("usage: slim "), "{cmd}: {help}");
    }
}

#[test]
fn new_read_only_commands_emit_json() {
    let stats = cli_env(&["stats", "--json"], true, None);
    assert!(stats.contains("\"cpu\": {"), "{stats}");
    assert!(stats.contains("\"network\": ["), "{stats}");

    let report = cli_env(
        &["report", "--format", "json", "--no-cve"],
        true,
        Some("/nonexistent"),
    );
    assert!(report.contains("\"system\": {"), "{report}");
    assert!(report.contains("\"cve\": null"), "{report}");
}

#[test]
fn zellij_installs_outside_apt() {
    let plan = cli(&["install", "zellij"], true);
    assert!(plan.contains("GitHub"), "{plan}");
    assert!(plan.contains("dry run"), "{plan}");
    assert!(!plan.contains("apt-get install"), "{plan}");
    assert!(cli(&["remove", "zellij"], true).contains("nothing to do"));
}

#[test]
fn maintenance_defaults_to_preview() {
    for cmd in ["clean", "update"] {
        let plan = cli(&[cmd], true);
        assert!(plan.contains("Preview only"));
        assert_eq!(plan, cli(&[cmd, "--dry-run"], true));
    }
}

#[test]
fn malformed_requests_are_rejected() {
    for args in [
        &["install", "--dry-run", "--apply"][..],
        &["install", "--apply", "--dry-run"],
        &["install", "git", "not-a-profile"],
        &["install"],
        &["remove"],
        &["remove", "--yes"],
        &["remove", "git", "--apply", "--dry-run"],
        &["remove", "not-a-profile"],
        &["clean", "--yes"],
        &["update", "--dry-run", "--apply"],
        &["doctor", "--apply"],
        &["info", "--apply"],
        &["init", "--apply"],
        &["init", "--dry-run"],
        &["stats", "--bogus"],
        &["stats", "--watch", "0"],
        &["report", "--format", "pdf"],
        &["report", "--output"],
        &["completions", "powershell"],
        &["completions", "bash", "extra"],
        &["--unknown"],
    ] {
        assert!(cli(args, false).starts_with("slim: "));
    }
}
