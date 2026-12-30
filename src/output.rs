//! Atomic text-file output shared by commands that write user-requested files.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

/// Writes `content` via a temp file in the target directory plus rename, so
/// readers never observe a partial file and a failed write cannot truncate an
/// existing target. The temp file uses create_new to avoid planted symlinks.
/// Callers remain responsible for validating the target and its parent.
pub(crate) fn write_atomic(target: &Path, content: &str) -> Result<(), String> {
    let parent = target
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    let pid = std::process::id();
    for i in 0..1000u32 {
        let tmp = parent.join(format!(".slim-output-{pid}-{i}.tmp"));
        match OpenOptions::new().write(true).create_new(true).open(&tmp) {
            Ok(mut file) => {
                if let Err(e) = file.write_all(content.as_bytes()) {
                    let _ = fs::remove_file(&tmp);
                    return Err(format!("cannot write {}: {e}", tmp.display()));
                }
                if let Err(e) = fs::rename(&tmp, target) {
                    let _ = fs::remove_file(&tmp);
                    return Err(format!("cannot replace {}: {e}", target.display()));
                }
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("cannot create {}: {e}", tmp.display())),
        }
    }
    Err("could not allocate a unique temporary file name".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path =
                std::env::temp_dir().join(format!("slim-output-{}-{nanos}", std::process::id()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn replaces_without_partial_content_and_leaves_no_temp_file() {
        let tmp = TempDir::new();
        let target = tmp.0.join("nested/report.txt");
        write_atomic(&target, "old\n").unwrap();
        write_atomic(&target, "new\n").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "new\n");
        for entry in fs::read_dir(target.parent().unwrap()).unwrap().flatten() {
            assert!(!entry
                .file_name()
                .to_string_lossy()
                .starts_with(".slim-output-"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn replacement_does_not_clobber_other_hard_links() {
        let tmp = TempDir::new();
        let target = tmp.0.join("report.txt");
        let other = tmp.0.join("other-name.txt");
        write_atomic(&target, "old\n").unwrap();
        fs::hard_link(&target, &other).unwrap();
        write_atomic(&target, "new\n").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "new\n");
        assert_eq!(fs::read_to_string(&other).unwrap(), "old\n");
    }

    #[test]
    fn failed_rename_cleans_up_temp_file() {
        let tmp = TempDir::new();
        let target = tmp.0.join("directory");
        fs::create_dir(&target).unwrap();
        assert!(write_atomic(&target, "content\n").is_err());
        for entry in fs::read_dir(&tmp.0).unwrap().flatten() {
            assert!(!entry
                .file_name()
                .to_string_lossy()
                .starts_with(".slim-output-"));
        }
    }
}
