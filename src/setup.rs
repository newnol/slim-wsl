use std::io::{self, Write};
use std::process::Command;

fn valid(name: &str) -> bool {
    name.len() <= 31
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}
fn query(bin: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(bin)
        .args(args)
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!("{bin} failed"));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}
fn execute(bin: &str, args: &[&str]) -> Result<(), String> {
    if Command::new(bin)
        .args(args)
        .status()
        .map_err(|e| e.to_string())?
        .success()
    {
        Ok(())
    } else {
        Err(format!("{bin} failed. Reopen the distribution to retry."))
    }
}
fn uid_owner(passwd: &str) -> Option<&str> {
    passwd
        .lines()
        .find(|l| l.split(':').nth(2) == Some("1000"))
        .and_then(|l| l.split(':').next())
}
pub fn run() -> Result<(), String> {
    if query("/usr/bin/id", &["-u"])? != "0" {
        return Err("First boot requires root".into());
    }
    println!("\n  >>>_  SLIM WSL    by newnol\n\n  Welcome! Set up your Linux account.\n");
    let passwd = std::fs::read_to_string("/etc/passwd").map_err(|e| e.to_string())?;
    let name = if let Some(owner) = uid_owner(&passwd) {
        if !valid(owner) {
            return Err("Unexpected UID 1000 account".into());
        }
        owner.to_owned()
    } else {
        loop {
            print!("  [1/2] Username: ");
            io::stdout().flush().map_err(|e| e.to_string())?;
            let mut input = String::new();
            if io::stdin()
                .read_line(&mut input)
                .map_err(|e| e.to_string())?
                == 0
            {
                return Err("No input. Open an interactive terminal.".into());
            }
            let name = input.trim();
            if !valid(name)
                || ["passwd", "group"]
                    .iter()
                    .any(|db| query("/usr/bin/getent", &[db, name]).is_ok())
            {
                println!(
                    "  Choose an unused name: start with a-z, then a-z, 0-9, _ or - (max 31)."
                );
                continue;
            }
            execute(
                "/usr/sbin/useradd",
                &[
                    "-m",
                    "-U",
                    "-u",
                    "1000",
                    "-G",
                    "sudo",
                    "-s",
                    "/bin/bash",
                    name,
                ],
            )?;
            break name.to_owned();
        }
    };
    if !query("/usr/bin/id", &["-nG", &name])?
        .split_whitespace()
        .any(|g| g == "sudo")
    {
        return Err("UID 1000 lacks sudo membership".into());
    }
    if query("/usr/bin/passwd", &["-S", &name])?
        .split_whitespace()
        .nth(1)
        != Some("P")
    {
        println!("  [2/2] Choose a password for {name}. Input stays hidden.");
        execute("/usr/bin/passwd", &[&name])?;
    }
    println!("\n  Ready, {name}. Run slim info or slim doctor to get started.\n");
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn usernames() {
        for n in ["", "-x", "Bob", "0", "a:b", "a b", "../x", &"a".repeat(32)] {
            assert!(!valid(n))
        }
        assert!(valid("dev_1-a"));
    }
    #[test]
    fn resume() {
        assert_eq!(uid_owner("root:x:0:0\nuser:x:1000:1000"), Some("user"));
        assert_eq!(uid_owner("test:x:1001:1000"), None);
    }
}
