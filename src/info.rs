//! Compact, human readable summary of a Slim WSL (by newnol) install.

use std::fs;

const SLIM_RELEASE: &str = "/etc/slim-release";
const OS_RELEASE: &str = "/etc/os-release";
const DPKG_STATUS: &str = "/var/lib/dpkg/status";
const KERNEL_RELEASE: &str = "/proc/sys/kernel/osrelease";

/// System summary, shared with `slim report` (report.rs).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct SystemInfo {
    pub(crate) edition: String,
    pub(crate) version: String,
    pub(crate) base: String,
    pub(crate) kernel: String,
    pub(crate) arch: String,
    pub(crate) packages: usize,
}

/// Collects edition, base system, kernel, architecture and package count.
pub(crate) fn system_info() -> SystemInfo {
    let (edition, version) = edition();
    SystemInfo {
        edition,
        version,
        base: base_system(),
        kernel: kernel(),
        arch: arch().to_string(),
        packages: packages(),
    }
}

/// Print edition, base system, kernel and installed package count.
pub fn show() {
    let info = system_info();
    println!(
        ">>>_ Slim WSL {} ({})  /  by newnol",
        info.version, info.edition
    );
    println!("{} · {}", info.base, info.arch);
    println!("Kernel {}", info.kernel);
    println!("{} packages installed", info.packages);
}

fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

fn field(text: &str, key: &str) -> Option<String> {
    text.lines()
        .filter_map(|line| line.split_once('='))
        .find(|(k, _)| k.trim() == key)
        .map(|(_, v)| v.trim().trim_matches('"').to_string())
        .filter(|v| !v.is_empty())
}

fn slim(raw: &str) -> (String, String) {
    let edition = field(raw, "EDITION").unwrap_or_else(|| "Core".to_string());
    let version = field(raw, "VERSION").unwrap_or_else(|| "unknown".to_string());
    (edition, version)
}

fn edition() -> (String, String) {
    slim(&read(SLIM_RELEASE))
}

fn parse_base(raw: &str) -> String {
    let name = field(raw, "NAME")
        .unwrap_or_else(|| "Debian".to_string())
        .replace(" GNU/Linux", "");
    match (field(raw, "VERSION_ID"), field(raw, "VERSION_CODENAME")) {
        (Some(id), Some(code)) => format!("{name} {id} ({code})"),
        (Some(id), None) => format!("{name} {id}"),
        _ => name,
    }
}

fn base_system() -> String {
    parse_base(&read(OS_RELEASE))
}

fn arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        other => other,
    }
}

fn kernel() -> String {
    let release = read(KERNEL_RELEASE);
    let trimmed = release.trim();
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed.to_string()
    }
}

fn packages() -> usize {
    count_packages(&read(DPKG_STATUS))
}

fn count_packages(status: &str) -> usize {
    status
        .lines()
        .filter(|line| line.starts_with("Status: ") && line.ends_with(" ok installed"))
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_edition_and_version() {
        let raw = "NAME=\"Slim WSL\"\nEDITION=Core\nVERSION=0.3.0\n";
        assert_eq!(slim(raw), ("Core".to_string(), "0.3.0".to_string()));
    }

    #[test]
    fn falls_back_when_release_file_is_missing() {
        assert_eq!(slim(""), ("Core".to_string(), "unknown".to_string()));
    }

    #[test]
    fn ignores_commented_fields_and_reads_quoted_values() {
        let raw = "# EDITION=Nope\nEDITION=\"Full\"\nVERSION=1.2.3\n";
        assert_eq!(slim(raw), ("Full".to_string(), "1.2.3".to_string()));
    }

    #[test]
    fn formats_debian_base_system() {
        let raw = "NAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n";
        assert_eq!(parse_base(raw), "Debian 12 (bookworm)");
    }

    #[test]
    fn counts_package_stanzas() {
        let status = "Package: bash\nStatus: install ok installed\n\nPackage: coreutils\n";
        assert_eq!(count_packages(status), 1);
    }
}
