use crate::{profiles, zellij};
use std::{
    collections::BTreeSet,
    env,
    fs::{self, OpenOptions},
    io::{self, IsTerminal, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, String>;
struct Item {
    name: &'static str,
    group: &'static str,
    lang: &'static str,
    description: &'static str,
    example: &'static str,
    package: &'static str,
}
fn item(
    name: &'static str,
    group: &'static str,
    lang: &'static str,
    description: &'static str,
    example: &'static str,
    package: &'static str,
) -> Item {
    Item {
        name,
        group,
        lang,
        description,
        example,
        package,
    }
}
fn catalog() -> Vec<Item> {
    vec![
item("Atuin","Shell","Rust","Search shell history by command, directory or session. For Bash, run the hook below. Sync is optional.","eval \"$(atuin init bash)\"","atuin"),
item("Zellij","Sessions","Rust","Split a terminal into panes and tabs. Detach and return to a named workspace later.","~/.local/bin/zellij -s work","zellij"),
item("tmux","Sessions","C","Keep jobs running when you detach. Press Ctrl-b then d, and return with tmux attach.","tmux new -s work","tmux"),
item("zoxide","Shell","Rust","Jump to frequently visited directories. Run the Bash hook below, then use z with a folder name.","eval \"$(zoxide init bash)\"","zoxide"),
item("fzf","Search","Go","Filter files or command output interactively with fuzzy matching.","find . -type f | fzf","fzf"),
item("ripgrep","Search","Rust","Search source trees recursively while respecting .gitignore.","rg TODO src/","ripgrep"),
item("fd","Search","Rust","Find files by name or extension. Debian calls the executable fdfind.","fdfind -e rs","fd-find"),
item("bat","Files","Rust","Read files with line numbers and syntax highlighting. Debian uses batcat.","batcat ~/.bashrc","bat"),
item("Neovim","Editor","C + Lua","Edit code in the terminal with Vim key bindings and built-in language server support.","nvim README.md","neovim"),
item("btop","Monitor","C++","Inspect CPU, memory, disks and running processes in a live dashboard.","btop","btop"),
item("jq","Data","C","Filter, reshape and pretty-print JSON from files or pipelines.","jq . data.json","jq"),
item("Dev stack","Stack","Mixed","Build native code and work with Git, Python and Node.js. Includes search and JSON tools.","git --version","dev"),
item("AI stack","Stack","Python + C","Work with arrays, scientific computing and classical machine learning in Python.","python3 -c 'import sklearn'","ai"),
item("Rust stack","Stack","Rust","Build Rust projects with the Debian compiler, Cargo and native build tools.","cargo new hello","rust"),
item("Go stack","Stack","Go","Build and test Go modules with the Debian Go toolchain.","go version","go"),
item("Python stack","Stack","Python","Create isolated environments and install Python packages inside them.","python3 -m venv .venv","python"),
item("Node stack","Stack","JS + C++","Run JavaScript and manage dependencies with Node.js and npm.","node --version","node"),
item("Git stack","Stack","C","Track changes and use SSH to collaborate with remote repositories.","git status","git"),
]
}
impl Item {
    fn packages(&self) -> Vec<String> {
        if self.group == "Stack" {
            profiles::profile(self.package).unwrap_or_default()
        } else {
            vec![self.package.to_string()]
        }
    }
}
fn stty(args: &[&str]) -> Result<String> {
    let out = Command::new("/usr/bin/stty")
        .args(args)
        .stdin(Stdio::inherit())
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err("Cannot configure terminal".into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}
struct Screen(String);
impl Drop for Screen {
    fn drop(&mut self) {
        let _ = stty(&[&self.0]);
        let _ = io::stdout().write_all(b"\x1b[0m\x1b[?25h\x1b[?1049l");
        let _ = io::stdout().flush();
    }
}
fn byte() -> Result<Option<u8>> {
    let mut buf = [0];
    match io::stdin().read(&mut buf) {
        Ok(0) => Ok(None),
        Ok(_) => Ok(Some(buf[0])),
        Err(e) => Err(e.to_string()),
    }
}
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        if !line.is_empty() && line.len() + 1 + word.len() > width {
            lines.push(std::mem::take(&mut line))
        }
        if !line.is_empty() {
            line.push(' ')
        }
        line.push_str(word)
    }
    lines.push(line);
    lines
}
const MINT: &str = "\x1b[1;38;2;95;235;190m";
const CYAN: &str = "\x1b[1;38;2;98;211;255m";
const BASE: &str = "\x1b[0;38;2;216;231;245;48;2;10;19;35m";
const ACTIVE: &str = "\x1b[1;38;2;10;19;35;48;2;95;235;190m";
fn draw(
    items: &[Item],
    cursor: usize,
    selected: &BTreeSet<usize>,
    ready: &[bool],
    rows: usize,
    cols: usize,
) -> Result<()> {
    let current = &items[cursor];
    let width = cols - 29;
    let mut details = vec![
        format!("{}  /  {}", current.name, current.group),
        format!("Language: {}", current.lang),
        String::new(),
    ];
    details.extend(wrap(current.description, width));
    details.push(String::new());
    let source = if current.package == "zellij" {
        format!("GitHub / zellij-org v{} (SHA256)", zellij::VERSION)
    } else {
        format!("Debian APT: {}", current.packages().join(", "))
    };
    details.extend(wrap(&source, width));
    details.push(String::new());
    details.push(format!("$ {}", current.example));
    let visible = rows - 6;
    let first = cursor
        .saturating_sub(visible / 2)
        .min(items.len().saturating_sub(visible));
    let mut frame=format!("{BASE}\x1b[H\x1b[J  {MINT}>>>_ SLIM WSL{BASE}   by newnol      {CYAN}{} selected\r\n\r\n  TOOLS + STACKS          |  DETAILS{BASE}\r\n",selected.len());
    for row in 0..visible {
        let index = first + row;
        let left = if let Some(tool) = items.get(index) {
            let mark = if ready[index] {
                " + "
            } else if selected.contains(&index) {
                "[x]"
            } else {
                "[ ]"
            };
            format!(
                " {} {} {:<16} ",
                if index == cursor { ">" } else { " " },
                mark,
                tool.name
            )
        } else {
            " ".repeat(24)
        };
        let color = if index == cursor {
            ACTIVE
        } else if selected.contains(&index) {
            MINT
        } else {
            BASE
        };
        let detail = details.get(row).map(String::as_str).unwrap_or("");
        let accent = if row == 0 || detail.starts_with('$') {
            MINT
        } else {
            BASE
        };
        frame.push_str(&format!(
            " {color}{left}{BASE} |  {accent}{detail}{BASE}\r\n"
        ));
    }
    frame.push_str(&format!("\r\n  {CYAN}Up/Down{BASE} move   {CYAN}Space{BASE} select   {CYAN}Enter{BASE} review   {CYAN}q{BASE} exit   + installed"));
    let mut out = io::stdout().lock();
    out.write_all(frame.as_bytes())
        .and_then(|_| out.flush())
        .map_err(|e| e.to_string())
}
fn choose(items: &[Item], ready: &[bool]) -> Result<BTreeSet<usize>> {
    let _screen = Screen(stty(&["-g"])?);
    stty(&[
        "-icanon", "-echo", "-isig", "-ixon", "min", "0", "time", "1",
    ])?;
    print!("\x1b[?1049h\x1b[?25l");
    let mut cursor = 0;
    let mut selected = BTreeSet::new();
    loop {
        let size = stty(&["size"])?;
        let mut nums = size
            .split_whitespace()
            .filter_map(|x| x.parse::<usize>().ok());
        let rows = nums.next().unwrap_or(0);
        let cols = nums.next().unwrap_or(0);
        if rows < 20 || cols < 72 {
            return Err(
                "Menu needs at least 72 columns and 20 rows. Enlarge the terminal and retry."
                    .into(),
            );
        }
        draw(items, cursor, &selected, ready, rows, cols)?;
        let mut key = loop {
            if let Some(b) = byte()? {
                break b;
            }
        };
        if key == 27 {
            if !matches!(byte()?, Some(b'[' | b'O')) {
                return Ok(BTreeSet::new());
            }
            key = match byte()? {
                Some(b'A') => b'k',
                Some(b'B') => b'j',
                _ => continue,
            }
        }
        match key {
            b'q' | 3 | 4 => return Ok(BTreeSet::new()),
            b'j' => cursor = (cursor + 1) % items.len(),
            b'k' => cursor = (cursor + items.len() - 1) % items.len(),
            b' ' if !ready[cursor] => {
                if !selected.remove(&cursor) {
                    selected.insert(cursor);
                }
            }
            b'\r' | b'\n' if !selected.is_empty() => return Ok(selected),
            _ => {}
        }
    }
}
fn hook_line(package: &str) -> Option<&'static str> {
    match package {
        "atuin" => Some("eval \"$(atuin init bash)\""),
        "zoxide" => Some("eval \"$(zoxide init bash)\""),
        _ => None,
    }
}
fn has_hook(text: &str, line: &str) -> bool {
    text.lines().any(|l| l.trim() == line)
}
/// Appends the hook to ~/.bashrc, keeping a timestamped backup that is never overwritten.
/// Returns the backup path when ~/.bashrc already existed.
/// Security: rejects symlinked .bashrc and uses O_EXCL for backup creation (R1 fix).
fn append_hook(home: &Path, name: &str, line: &str) -> Result<Option<PathBuf>> {
    let bashrc = home.join(".bashrc");

    // Security: reject symlinked .bashrc — don't follow it (R1 fix)
    if let Ok(meta) = fs::symlink_metadata(&bashrc) {
        if meta.file_type().is_symlink() {
            return Err("Refusing to modify symlinked ~/.bashrc".into());
        }
    }

    let backup = if bashrc.is_file() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut n = 0;
        loop {
            let suffix = if n == 0 {
                String::new()
            } else {
                format!("-{n}")
            };
            let candidate = home.join(format!(".bashrc.slim-backup-{stamp}{suffix}"));
            // Security: use symlink_metadata to detect dangling symlinks too (R1 fix)
            if fs::symlink_metadata(&candidate).is_err() {
                break Some(candidate);
            }
            n += 1;
        }
    } else {
        None
    };
    if let Some(path) = &backup {
        // Security: create_new(true) = O_EXCL, fails if path exists (incl. symlinks) (R1 fix)
        let mut backup_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| format!("Cannot create backup {}: {e}", path.display()))?;
        let content = fs::read(&bashrc).map_err(|e| format!("Cannot read ~/.bashrc: {e}"))?;
        io::Write::write_all(&mut backup_file, &content)
            .map_err(|e| format!("Cannot write backup: {e}"))?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&bashrc)
        .map_err(|e| format!("Cannot open ~/.bashrc: {e}"))?;
    writeln!(file, "\n# slim: {name}\n{line}").map_err(|e| e.to_string())?;
    Ok(backup)
}
fn offer_hook(name: &str, line: &str) -> Result<()> {
    let Some(home) = env::var_os("HOME").map(PathBuf::from) else {
        return Ok(());
    };
    let existing = fs::read_to_string(home.join(".bashrc")).unwrap_or_default();
    if has_hook(&existing, line) {
        return Ok(());
    }
    print!("\nAdd `{line}` to ~/.bashrc for {name}? [y/N] ");
    io::stdout().flush().map_err(|e| e.to_string())?;
    let mut answer = String::new();
    io::stdin()
        .read_line(&mut answer)
        .map_err(|e| e.to_string())?;
    if !answer.trim().eq_ignore_ascii_case("y") {
        return Ok(());
    }
    if let Some(backup) = append_hook(&home, name, line)? {
        println!("Backed up ~/.bashrc to {}", backup.display());
    }
    println!("Added the hook to ~/.bashrc. Run source ~/.bashrc or reopen the terminal.");
    Ok(())
}
pub fn run() -> Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err("Open slim menu in an interactive terminal".into());
    }
    let items = catalog();
    let mut present = profiles::installed()?;
    if zellij::present() {
        present.insert("zellij".into());
    }
    let ready: Vec<_> = items
        .iter()
        .map(|i| i.packages().iter().all(|p| present.contains(p.as_str())))
        .collect();
    let selected = choose(&items, &ready)?;
    if selected.is_empty() {
        return Ok(());
    }
    let mut plan: BTreeSet<String> = selected
        .iter()
        .flat_map(|i| items[*i].packages())
        .filter(|p| !present.contains(p.as_str()))
        .collect();
    println!("\n>>>_ Review installation");
    let external = plan.remove("zellij");
    if external {
        println!(
            "  Zellij {} from GitHub -> ~/.local/bin/zellij (SHA256 verified before extraction)",
            zellij::VERSION
        )
    }
    let packages: Vec<_> = plan.into_iter().collect();
    if !packages.is_empty() {
        println!(
            "  sudo apt-get update\n  sudo apt-get install --no-remove {}",
            packages.join(" ")
        )
    }
    print!("\nInstall now? [y/N] ");
    io::stdout().flush().map_err(|e| e.to_string())?;
    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    if !line.trim().eq_ignore_ascii_case("y") {
        println!("Cancelled.");
        return Ok(());
    }
    if !packages.is_empty() {
        profiles::apply_packages(&packages)?
    }
    if external {
        zellij::install()?
    }
    for index in &selected {
        let item = &items[*index];
        if let Some(line) = hook_line(item.package) {
            offer_hook(item.name, line)?;
        }
    }
    println!("\nTry these commands:");
    for i in selected {
        println!("  {:<15} {}", items[i].name, items[i].example)
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn entries_fit() {
        for i in catalog() {
            assert!(!i.packages().is_empty());
            assert!(i.name.len() <= 16);
            assert!(i.example.len() < 40);
            assert!(wrap(i.description, 43).len() <= 4)
        }
    }

    #[test]
    fn hooks_are_opt_in_and_detected() {
        assert_eq!(hook_line("atuin"), Some("eval \"$(atuin init bash)\""));
        assert_eq!(hook_line("zoxide"), Some("eval \"$(zoxide init bash)\""));
        assert_eq!(hook_line("tmux"), None);
        assert_eq!(hook_line("zellij"), None);
        let line = hook_line("atuin").unwrap();
        assert!(has_hook(
            "# comment\n  eval \"$(atuin init bash)\"  \n",
            line
        ));
        assert!(!has_hook("# eval \"$(atuin init bash)\"\n", line));
        assert!(!has_hook("", line));
    }

    #[test]
    fn append_hook_backs_up_and_appends() {
        let home = env::temp_dir().join(format!("slim-hook-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        let original = "alias ll='ls -l'\n";
        fs::write(home.join(".bashrc"), original).unwrap();
        let line = hook_line("atuin").unwrap();
        let backup = append_hook(&home, "Atuin", line).unwrap().expect("backup");
        assert_eq!(fs::read_to_string(&backup).unwrap(), original);
        let updated = fs::read_to_string(home.join(".bashrc")).unwrap();
        assert!(updated.starts_with(original));
        assert!(updated.contains("# slim: Atuin"));
        assert!(has_hook(&updated, line));
        // A second hook must never clobber the first backup.
        let line2 = hook_line("zoxide").unwrap();
        let backup2 = append_hook(&home, "zoxide", line2)
            .unwrap()
            .expect("backup");
        assert_ne!(backup, backup2);
        assert_eq!(fs::read_to_string(&backup).unwrap(), original);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn append_hook_creates_bashrc_when_missing() {
        let home = env::temp_dir().join(format!("slim-hook-test-missing-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        let line = hook_line("zoxide").unwrap();
        assert_eq!(append_hook(&home, "zoxide", line).unwrap(), None);
        let created = fs::read_to_string(home.join(".bashrc")).unwrap();
        assert!(has_hook(&created, line));
        let _ = fs::remove_dir_all(&home);
    }
}
