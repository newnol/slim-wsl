use std::{env, fs, net::IpAddr, path::Path};
fn dns(text: &str) -> bool {
    text.lines().any(|line| {
        let mut words = line.split_whitespace();
        words.next() == Some("nameserver")
            && words.next().is_some_and(|s| s.parse::<IpAddr>().is_ok())
    })
}
fn root_rw(text: &str) -> bool {
    text.lines().any(|line| {
        let mut f = line.split_whitespace();
        f.nth(1) == Some("/")
            && f.nth(1)
                .is_some_and(|flags| flags.split(',').any(|s| s == "rw"))
    })
}
/// The read-only environment checks, shared with `slim report` (report.rs).
/// Each entry is `(name, passed, hint)`; `hint` explains how to fix a failure.
pub(crate) fn checks() -> [(&'static str, bool, &'static str); 5] {
    let read = |p| fs::read_to_string(p).unwrap_or_default();
    [
        (
            "WSL kernel",
            read("/proc/sys/kernel/osrelease")
                .to_lowercase()
                .contains("microsoft"),
            "Run inside WSL 2",
        ),
        (
            "DNS configuration",
            dns(&read("/etc/resolv.conf")),
            "Review /etc/resolv.conf and WSL DNS settings",
        ),
        (
            "APT and dpkg",
            Path::new("/usr/bin/apt-get").is_file() && Path::new("/var/lib/dpkg/status").is_file(),
            "Check Debian package management files",
        ),
        (
            "Command path",
            env::split_paths(&env::var_os("PATH").unwrap_or_default())
                .any(|p| p == Path::new("/usr/local/bin")),
            "Add /usr/local/bin to PATH",
        ),
        (
            "Root filesystem",
            root_rw(&read("/proc/mounts")),
            "Check root mount options and disk health",
        ),
    ]
}

pub fn run() -> Result<(), String> {
    let mut failed = 0;
    for (name, ok, hint) in checks() {
        if ok {
            println!("  [ok] {name}")
        } else {
            failed += 1;
            println!("  [!]  {name}: {hint}")
        }
    }
    if failed > 0 {
        Err(format!("{failed} checks need attention"))
    } else {
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nameservers() {
        assert!(dns("nameserver ::1\n"));
        assert!(dns("nameserver 10.0.0.1 # ok"));
        assert!(!dns("# nameserver 1.1.1.1\nnameserver bad"));
    }
    #[test]
    fn mount() {
        assert!(root_rw("/dev/sda / ext4 rw,relatime 0 0"));
        assert!(!root_rw("/dev/sda / ext4 ro 0 0\ntmpfs /mnt tmpfs rw 0 0"));
    }
}
