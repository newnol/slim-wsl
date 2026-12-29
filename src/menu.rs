use crate::{profiles, zellij};
use std::{
    collections::BTreeSet,
    io::{self, IsTerminal, Read, Write},
    process::{Command, Stdio},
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
    fn packages(&self) -> &[&'static str] {
        if self.group == "Stack" {
            profiles::profile(self.package).expect("known profile")
        } else {
            std::slice::from_ref(&self.package)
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
        .map(|i| i.packages().iter().all(|p| present.contains(*p)))
        .collect();
    let selected = choose(&items, &ready)?;
    if selected.is_empty() {
        return Ok(());
    }
    let mut plan: BTreeSet<_> = selected
        .iter()
        .flat_map(|i| items[*i].packages().iter().copied())
        .filter(|p| !present.contains(*p))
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
}
