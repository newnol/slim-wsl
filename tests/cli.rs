use std::process::Command;

fn cli(args: &[&str], success: bool) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_slim"))
        .args(args)
        .env_clear()
        .output()
        .unwrap();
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
        &["--unknown"],
    ] {
        assert!(cli(args, false).starts_with("slim: "));
    }
}
