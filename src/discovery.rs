//! Discovers community-contributed profiles from standard directories.
//!
//! Profile files are plain text: one APT package name per line, `#` starts a comment.
//! The file stem (without `.profile`) becomes the profile name.
//!
//! Search order (later sources override earlier ones with the same name):
//!   1. Built-in profiles (compiled into the binary)
//!   2. /usr/share/slim/profiles/       (distro-packaged)
//!   3. /usr/local/share/slim/profiles/ (local administrator)
//!   4. $XDG_CONFIG_HOME/slim/profiles/ or ~/.config/slim/profiles/
//!   5. $XDG_DATA_HOME/slim/profiles/   or ~/.local/share/slim/profiles/

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

/// A profile discovered from a file on disk.
#[derive(Debug, Clone, PartialEq)]
pub struct DiscoveredProfile {
    pub name: String,
    pub packages: Vec<String>,
    pub source: PathBuf,
}

/// Returns the list of directories to scan, in override order.
fn search_paths() -> Vec<PathBuf> {
    let mut paths = vec![
        PathBuf::from("/usr/share/slim/profiles"),
        PathBuf::from("/usr/local/share/slim/profiles"),
    ];
    // Security: reject empty or non-absolute XDG values (S8 fix).
    // An empty XDG_CONFIG_HOME would produce a CWD-relative path.
    if let Some(config) = env::var_os("XDG_CONFIG_HOME") {
        let p = PathBuf::from(&config);
        if !config.is_empty() && p.is_absolute() {
            paths.push(p.join("slim/profiles"));
        } else {
            eprintln!("slim: ignoring invalid XDG_CONFIG_HOME (must be non-empty absolute path)");
        }
    } else if let Some(home) = env::var_os("HOME") {
        paths.push(PathBuf::from(home).join(".config/slim/profiles"));
    }
    if let Some(data) = env::var_os("XDG_DATA_HOME") {
        let p = PathBuf::from(&data);
        if !data.is_empty() && p.is_absolute() {
            paths.push(p.join("slim/profiles"));
        } else {
            eprintln!("slim: ignoring invalid XDG_DATA_HOME (must be non-empty absolute path)");
        }
    } else if let Some(home) = env::var_os("HOME") {
        paths.push(PathBuf::from(home).join(".local/share/slim/profiles"));
    }
    paths
}

/// Validates a profile name: lowercase alphanumeric, dash, underscore; max 31 chars.
/// Shared with export.rs so exported/imported profiles follow the same rules.
pub(crate) fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 31
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Validates an APT package name per Debian policy (simplified).
/// Shared with export.rs: all imported content is validated with this before any install.
pub(crate) fn valid_package(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
}

/// Parses a profile file's contents into a list of package names.
/// Returns Err with a message if any line is invalid.
/// Shared with export.rs so imported profiles are validated with the exact same rules.
pub(crate) fn parse_profile(content: &str, source: &Path) -> Result<Vec<String>, String> {
    let mut packages = Vec::new();
    for (lineno, line) in content.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Strip inline comments: "git # version control" -> "git"
        let pkg = line.split('#').next().unwrap_or("").trim();
        if pkg.is_empty() {
            continue;
        }
        if !valid_package(pkg) {
            return Err(format!(
                "{}:{}: invalid package name: {pkg:?}",
                source.display(),
                lineno + 1
            ));
        }
        if !packages.iter().any(|p| p == pkg) {
            packages.push(pkg.to_string());
        }
    }
    if packages.is_empty() {
        return Err(format!("{}: no packages listed", source.display()));
    }
    Ok(packages)
}

/// Scans a single directory for `.profile` files.
fn scan_dir(dir: &Path, profiles: &mut BTreeMap<String, DiscoveredProfile>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        // Security: use file_type() which does NOT follow symlinks (R2 fix).
        // Skip symlinks entirely — a .profile symlink could point anywhere.
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_file() {
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("profile") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if !valid_name(stem) {
            eprintln!("slim: skipping {}: invalid profile name", path.display());
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            eprintln!("slim: skipping {}: cannot read file", path.display());
            continue;
        };
        match parse_profile(&content, &path) {
            Ok(packages) => {
                profiles.insert(
                    stem.to_string(),
                    DiscoveredProfile {
                        name: stem.to_string(),
                        packages,
                        source: path,
                    },
                );
            }
            Err(e) => eprintln!("slim: skipping {e}"),
        }
    }
}

/// Discovers all community profiles from the standard search paths.
/// Returns a map of profile name -> DiscoveredProfile.
/// Later directories override earlier ones.
pub fn discover() -> BTreeMap<String, DiscoveredProfile> {
    let mut profiles = BTreeMap::new();
    for dir in search_paths() {
        scan_dir(&dir, &mut profiles);
    }
    profiles
}

/// Returns the search paths for display purposes.
pub fn paths() -> Vec<PathBuf> {
    search_paths()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_names() {
        assert!(valid_name("my-stack"));
        assert!(valid_name("python_ml"));
        assert!(valid_name("a"));
        assert!(!valid_name(""));
        assert!(!valid_name("My-Stack"));
        assert!(!valid_name("-lead"));
        assert!(!valid_name("a".repeat(32).as_str()));
        assert!(!valid_name("has space"));
    }

    #[test]
    fn valid_packages() {
        assert!(valid_package("git"));
        assert!(valid_package("libssl-dev"));
        assert!(valid_package("g++"));
        assert!(valid_package("python3.11"));
        assert!(!valid_package(""));
        assert!(!valid_package("-git"));
        assert!(!valid_package("has space"));
        assert!(!valid_package("slash/name"));
    }

    #[test]
    fn parses_simple_profile() {
        let content = "# My tools\ngit\ncurl\n\n# comment\nwget\n";
        let pkgs = parse_profile(content, Path::new("test.profile")).unwrap();
        assert_eq!(pkgs, vec!["git", "curl", "wget"]);
    }

    #[test]
    fn strips_inline_comments() {
        let content = "git # version control\ncurl # http client\n";
        let pkgs = parse_profile(content, Path::new("test.profile")).unwrap();
        assert_eq!(pkgs, vec!["git", "curl"]);
    }

    #[test]
    fn deduplicates_packages() {
        let content = "git\ncurl\ngit\n";
        let pkgs = parse_profile(content, Path::new("test.profile")).unwrap();
        assert_eq!(pkgs, vec!["git", "curl"]);
    }

    #[test]
    fn rejects_empty_profile() {
        assert!(parse_profile("# only comments\n\n", Path::new("empty.profile")).is_err());
    }

    #[test]
    fn rejects_invalid_package() {
        let content = "git\ninvalid package!\n";
        assert!(parse_profile(content, Path::new("bad.profile")).is_err());
    }

    #[test]
    fn search_paths_include_standard_locations() {
        let paths = search_paths();
        assert!(paths.iter().any(|p| p.ends_with("slim/profiles")));
        assert!(paths.len() >= 2);
    }
}
