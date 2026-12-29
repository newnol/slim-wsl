use std::{env, fs, path::PathBuf, process::Command};

pub const VERSION: &str = "0.46.2";
fn destination() -> Result<PathBuf, String> {
    let home = PathBuf::from(env::var_os("HOME").ok_or("HOME is unset")?);
    if !home.is_absolute() {
        return Err("HOME must be absolute".into());
    }
    Ok(home.join(".local/bin"))
}
pub fn present() -> bool {
    destination().is_ok_and(|p| p.join("zellij").is_file())
}
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn check(cmd: &mut Command) -> Result<(), String> {
    let status = cmd.status().map_err(|e| e.to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("Zellij: {:?} failed ({status})", cmd.get_program()))
    }
}
pub fn install() -> Result<(), String> {
    let arch = env::consts::ARCH;
    let expected = match arch {
        "aarch64" => "41684daf7323b9912507081ad39b25217a255d2e0113e65da6f04c8b33143d76",
        "x86_64" => "f2b958c18cbb44dd05b6bc470e49fa96e1e20954de2b7c6436f9e8f2afc0e838",
        _ => return Err("Unsupported Zellij architecture".into()),
    };
    let dir = destination()?;
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let tmp = Command::new("/usr/bin/mktemp")
        .current_dir(&dir)
        .args(["-d", ".slim.XXXXXXXXXX"])
        .output()
        .map_err(|e| e.to_string())?;
    let name = String::from_utf8_lossy(&tmp.stdout);
    let name = name.trim();
    if !tmp.status.success() || !name.starts_with(".slim.") || name.contains('/') {
        return Err("Cannot create staging directory".into());
    }
    let scratch = Scratch(dir.join(name));
    let url=format!("https://github.com/zellij-org/zellij/releases/download/v{VERSION}/zellij-{arch}-unknown-linux-musl.tar.gz");
    check(Command::new("/usr/bin/curl").current_dir(&scratch.0).args([
        "-q",
        "-fL",
        "--proto",
        "=https",
        "--retry",
        "2",
        "--max-time",
        "600",
        "-o",
        "app.tar.gz",
        &url,
    ]))?;
    let digest = Command::new("/usr/bin/sha256sum")
        .current_dir(&scratch.0)
        .arg("app.tar.gz")
        .output()
        .map_err(|e| e.to_string())?;
    if !digest.status.success()
        || String::from_utf8_lossy(&digest.stdout)
            .split_whitespace()
            .next()
            != Some(expected)
    {
        return Err("Zellij SHA256 mismatch; download discarded".into());
    }
    check(
        Command::new("/usr/bin/tar")
            .env_remove("TAR_OPTIONS")
            .current_dir(&scratch.0)
            .args(["--no-same-owner", "-xzf", "app.tar.gz", "zellij"]),
    )?;
    fs::hard_link(scratch.0.join("zellij"), dir.join("zellij"))
        .map_err(|e| format!("Cannot install Zellij without overwriting existing files: {e}"))?;
    println!("Installed ~/.local/bin/zellij. Run it directly or add ~/.local/bin to PATH.");
    Ok(())
}
