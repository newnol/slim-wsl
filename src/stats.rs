//! `slim stats [--json] [--watch N]` — read-only system dashboard.
//!
//! Sources (std-only; external commands use absolute paths, cf. zellij.rs):
//!   CPU      /proc/cpuinfo (model, cores) + /proc/stat (usage from a 200 ms
//!            two-sample delta of the aggregate "cpu" line)
//!   RAM      /proc/meminfo — used = total - available (same rule as modern
//!            free(1)); buff/cache = Buffers + Cached
//!   Disk     /proc/mounts (root device + fstype) and /usr/bin/df -B1 for bytes
//!   Network  /proc/net/dev (per-interface rx/tx bytes; per-second rates are
//!            shown in --watch mode, computed against the previous frame)
//!   Uptime   /proc/uptime        Load     /proc/loadavg
//!   Distro   /etc/os-release     Kernel   /proc/sys/kernel/osrelease
//!   Packages /usr/bin/dpkg-query (falls back to /var/lib/dpkg/status)
//!
//! Read-only: nothing is written, no network access, no destructive operations.
//! Colors reuse the menu.rs palette (mint/cyan/BASE foreground); they are
//! disabled when stdout is not a terminal, when NO_COLOR is set, and always
//! for --json.

use std::{
    env, fs,
    io::{self, IsTerminal, Write},
    process::Command,
    time::{Duration, Instant},
};

const RESET: &str = "\x1b[0m";
/// Visible width of the box content (between "│ " and " │").
const CONTENT_W: usize = 62;
/// Total visible width of every box line.
const BOX_W: usize = CONTENT_W + 4;
const CPU_SAMPLE: Duration = Duration::from_millis(200);

const HELP: &str = "usage: slim stats [--json] [--watch N]\n\
     Read-only system dashboard: CPU, RAM, disk, network, load and packages.\n\
     --json     machine-readable output (NDJSON when combined with --watch)\n\
     --watch N  refresh every N seconds, 1..=86400 (Ctrl+C to exit)";

// ---------------------------------------------------------------------------
// Palette (menu.rs colors: mint 95;235;190, cyan 98;211;255, BASE fg 216;231;245)
// ---------------------------------------------------------------------------

struct Palette {
    mint: &'static str,
    cyan: &'static str,
    dim: &'static str,
    faint: &'static str,
    warn: &'static str,
    crit: &'static str,
    on: bool,
}

impl Palette {
    fn new(on: bool) -> Palette {
        if on {
            Palette {
                mint: "\x1b[1;38;2;95;235;190m",
                cyan: "\x1b[1;38;2;98;211;255m",
                dim: "\x1b[0;38;2;216;231;245m",
                faint: "\x1b[0;38;2;110;130;150m",
                warn: "\x1b[1;38;2;255;200;90m",
                crit: "\x1b[1;38;2;255;110;110m",
                on: true,
            }
        } else {
            Palette {
                mint: "",
                cyan: "",
                dim: "",
                faint: "",
                warn: "",
                crit: "",
                on: false,
            }
        }
    }

    fn paint(&self, color: &str, text: &str) -> String {
        if self.on && !color.is_empty() {
            format!("{color}{text}{RESET}")
        } else {
            text.to_string()
        }
    }
}

fn pct_color(pal: &Palette, pct: f64) -> &'static str {
    if pct >= 90.0 {
        pal.crit
    } else if pct >= 70.0 {
        pal.warn
    } else {
        pal.mint
    }
}

// ---------------------------------------------------------------------------
// Parsers (pure functions, unit-tested below)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Copy, PartialEq)]
struct CpuTimes {
    user: u64,
    nice: u64,
    system: u64,
    idle: u64,
    iowait: u64,
    irq: u64,
    softirq: u64,
    steal: u64,
}

impl CpuTimes {
    fn total(self) -> u64 {
        self.user
            + self.nice
            + self.system
            + self.idle
            + self.iowait
            + self.irq
            + self.softirq
            + self.steal
    }
    fn idle_all(self) -> u64 {
        self.idle + self.iowait
    }
}

/// Parses the aggregate "cpu ..." line of /proc/stat. Per-core "cpuN" lines
/// and anything else return None.
fn parse_stat_cpu(line: &str) -> Option<CpuTimes> {
    let mut f = line.split_whitespace();
    if f.next()? != "cpu" {
        return None;
    }
    let n: Vec<u64> = f.map(|v| v.parse().unwrap_or(0)).collect();
    if n.len() < 4 {
        return None;
    }
    let g = |i: usize| n.get(i).copied().unwrap_or(0);
    Some(CpuTimes {
        user: g(0),
        nice: g(1),
        system: g(2),
        idle: g(3),
        iowait: g(4),
        irq: g(5),
        softirq: g(6),
        steal: g(7),
    })
}

/// Busy percentage between two samples of the aggregate cpu line.
fn cpu_usage_pct(prev: &CpuTimes, next: &CpuTimes) -> f64 {
    let total = next.total().saturating_sub(prev.total());
    let idle = next.idle_all().saturating_sub(prev.idle_all());
    if total == 0 {
        0.0
    } else {
        total.saturating_sub(idle) as f64 / total as f64 * 100.0
    }
}

fn count_stat_cores(stat: &str) -> usize {
    stat.lines()
        .filter(|line| {
            line.strip_prefix("cpu")
                .is_some_and(|rest| rest.chars().next().is_some_and(|c| c.is_ascii_digit()))
        })
        .count()
}

/// Returns (model name, core count) from /proc/cpuinfo. Model falls back
/// through "model name" (x86), "Model" and "Hardware" (ARM).
fn parse_cpuinfo(text: &str) -> (Option<String>, usize) {
    let mut model = None;
    let mut cores = 0;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "processor" => cores += 1,
            "model name" | "Model" | "Hardware" if model.is_none() && !value.is_empty() => {
                model = Some(value.to_string())
            }
            _ => {}
        }
    }
    (model, cores)
}

#[derive(Debug, Default, Clone, Copy, PartialEq)]
struct MemInfo {
    total_kb: u64,
    free_kb: u64,
    available_kb: u64,
    buffers_kb: u64,
    cached_kb: u64,
}

impl MemInfo {
    fn used_kb(&self) -> u64 {
        self.total_kb.saturating_sub(self.available_kb)
    }
    fn used_pct(&self) -> f64 {
        if self.total_kb == 0 {
            0.0
        } else {
            self.used_kb() as f64 / self.total_kb as f64 * 100.0
        }
    }
}

fn parse_meminfo(text: &str) -> MemInfo {
    let mut m = MemInfo::default();
    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let kb = rest
            .split_whitespace()
            .next()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        match key.trim() {
            "MemTotal" => m.total_kb = kb,
            "MemFree" => m.free_kb = kb,
            "MemAvailable" => m.available_kb = kb,
            "Buffers" => m.buffers_kb = kb,
            "Cached" => m.cached_kb = kb,
            _ => {}
        }
    }
    m
}

fn parse_uptime(text: &str) -> Option<f64> {
    text.split_whitespace().next()?.parse().ok()
}

fn parse_loadavg(text: &str) -> Option<(f64, f64, f64)> {
    let mut f = text.split_whitespace();
    Some((
        f.next()?.parse().ok()?,
        f.next()?.parse().ok()?,
        f.next()?.parse().ok()?,
    ))
}

#[derive(Debug, Clone, PartialEq)]
struct NetIf {
    name: String,
    rx_bytes: u64,
    tx_bytes: u64,
}

/// Parses /proc/net/dev. Header lines carry no ':' and are skipped; an
/// interface needs at least 9 counters (8 receive + first transmit).
fn parse_net_dev(text: &str) -> Vec<NetIf> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let nums: Vec<u64> = rest
            .split_whitespace()
            .map(|v| v.parse().unwrap_or(0))
            .collect();
        if nums.len() < 9 {
            continue;
        }
        out.push(NetIf {
            name: name.trim().to_string(),
            rx_bytes: nums[0],
            tx_bytes: nums[8],
        });
    }
    out
}

fn field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines()
        .filter_map(|line| line.split_once('='))
        .find(|(k, _)| k.trim() == key)
        .map(|(_, v)| v.trim().trim_matches('"'))
        .filter(|v| !v.is_empty())
}

fn distro_name(text: &str) -> String {
    field(text, "PRETTY_NAME")
        .or_else(|| field(text, "NAME"))
        .unwrap_or("unknown")
        .to_string()
}

/// Finds the root mount in /proc/mounts, returning (device, fstype).
fn parse_root_mount(text: &str) -> Option<(String, String)> {
    text.lines().find_map(|line| {
        let mut f = line.split_whitespace();
        let device = f.next()?;
        if f.next()? != "/" {
            return None;
        }
        let fstype = f.next().unwrap_or("?").to_string();
        Some((device.replace("\\040", " "), fstype))
    })
}

#[derive(Debug, Clone, PartialEq)]
struct Disk {
    total: u64,
    used: u64,
    avail: u64,
    target: String,
}

impl Disk {
    /// Used percentage of the total size; matches the "used / total (pct%)"
    /// text and bar so the dashboard stays internally consistent.
    fn used_pct(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            self.used as f64 / self.total as f64 * 100.0
        }
    }
}

/// Parses `df -B1 --output=size,used,avail,target /`: header line plus one
/// data line; the last line must start with three numbers.
fn parse_df(text: &str) -> Option<Disk> {
    let line = text.lines().last()?;
    let mut f = line.split_whitespace();
    let total = f.next()?.parse().ok()?;
    let used = f.next()?.parse().ok()?;
    let avail = f.next()?.parse().ok()?;
    let target = f.next().unwrap_or("/").to_string();
    Some(Disk {
        total,
        used,
        avail,
        target,
    })
}

/// Counts installed packages in dpkg-query "${Package}\\t${Status}" output or
/// in /var/lib/dpkg/status (same rule as info.rs: "... ok installed").
fn count_dpkg_installed(text: &str) -> usize {
    text.lines()
        .filter(|l| l.ends_with(" ok installed"))
        .count()
}

// ---------------------------------------------------------------------------
// Formatting helpers
// ---------------------------------------------------------------------------

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

fn format_uptime(secs: f64) -> String {
    let s = secs as u64;
    let (d, h, m) = (s / 86400, (s % 86400) / 3600, (s % 3600) / 60);
    if d > 0 {
        format!("{d}d {h}h {m}m")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else if m > 0 {
        format!("{m}m {}s", s % 60)
    } else {
        format!("{s}s")
    }
}

/// Renders a fixed-width bar; filled portion is mint (yellow >= 70%, red >= 90%).
fn bar(pct: f64, width: usize, pal: &Palette) -> String {
    let pct = pct.clamp(0.0, 100.0);
    let filled = ((pct / 100.0) * width as f64).round() as usize;
    let filled = filled.min(width);
    let mut s = pal.paint(pct_color(pal, pct), &"█".repeat(filled));
    s.push_str(&pal.paint(pal.faint, &"░".repeat(width - filled)));
    s
}

/// Character count excluding ANSI CSI ... m sequences.
fn visible_len(s: &str) -> usize {
    let mut len = 0;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for c in chars.by_ref() {
                if c == 'm' {
                    break;
                }
            }
        } else {
            len += 1;
        }
    }
    len
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn json_str(s: &str) -> String {
    format!("\"{}\"", json_escape(s))
}

// ---------------------------------------------------------------------------
// Live collection
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct Stats {
    distro: String,
    kernel: String,
    cpu_model: String,
    cpu_cores: usize,
    cpu_usage: f64,
    mem: MemInfo,
    disk: Option<Disk>,
    root_fs: Option<String>,
    net: Vec<NetIf>,
    /// (name, rx bytes/s, tx bytes/s); empty outside --watch mode.
    net_rates: Vec<(String, f64, f64)>,
    load: Option<(f64, f64, f64)>,
    uptime_secs: f64,
    packages: Option<usize>,
}

fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

fn read_disk() -> Option<Disk> {
    let out = Command::new("/usr/bin/df")
        .args(["-B1", "--output=size,used,avail,target", "/"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_df(&String::from_utf8_lossy(&out.stdout))
}

fn count_installed_packages() -> Option<usize> {
    if let Ok(out) = Command::new("/usr/bin/dpkg-query")
        .args(["-W", "-f=${Package}\\t${Status}\\n"])
        .output()
    {
        if out.status.success() {
            return Some(count_dpkg_installed(&String::from_utf8_lossy(&out.stdout)));
        }
    }
    let status = fs::read_to_string("/var/lib/dpkg/status").ok()?;
    Some(count_dpkg_installed(&status))
}

fn collect(prev_net: Option<&[NetIf]>, prev_time: Option<Instant>) -> Stats {
    let cpuinfo = read("/proc/cpuinfo");
    let stat = read("/proc/stat");
    let (model, cores) = parse_cpuinfo(&cpuinfo);
    let cores = if cores > 0 {
        cores
    } else {
        count_stat_cores(&stat).max(1)
    };
    let cpu_usage = match stat.lines().find_map(parse_stat_cpu) {
        Some(a) => {
            std::thread::sleep(CPU_SAMPLE);
            let stat2 = read("/proc/stat");
            match stat2.lines().find_map(parse_stat_cpu) {
                Some(b) => cpu_usage_pct(&a, &b),
                None => 0.0,
            }
        }
        None => 0.0,
    };
    let mem = parse_meminfo(&read("/proc/meminfo"));
    let root = parse_root_mount(&read("/proc/mounts"));
    let disk = read_disk();
    let net: Vec<NetIf> = parse_net_dev(&read("/proc/net/dev"))
        .into_iter()
        .filter(|i| i.name != "lo")
        .collect();
    let net_rates: Vec<(String, f64, f64)> = match (prev_net, prev_time) {
        (Some(prev), Some(t)) => {
            let elapsed = t.elapsed().as_secs_f64();
            if elapsed > 0.0 {
                net.iter()
                    .map(|i| {
                        let old = prev.iter().find(|p| p.name == i.name);
                        let rx = old.map_or(0.0, |p| {
                            i.rx_bytes.saturating_sub(p.rx_bytes) as f64 / elapsed
                        });
                        let tx = old.map_or(0.0, |p| {
                            i.tx_bytes.saturating_sub(p.tx_bytes) as f64 / elapsed
                        });
                        (i.name.clone(), rx, tx)
                    })
                    .collect()
            } else {
                Vec::new()
            }
        }
        _ => Vec::new(),
    };
    let load = parse_loadavg(&read("/proc/loadavg"));
    let uptime_secs = parse_uptime(&read("/proc/uptime")).unwrap_or(0.0);
    let packages = count_installed_packages();
    let kernel_raw = read("/proc/sys/kernel/osrelease");
    let kernel = if kernel_raw.trim().is_empty() {
        "unknown".to_string()
    } else {
        kernel_raw.trim().to_string()
    };
    Stats {
        distro: distro_name(&read("/etc/os-release")),
        kernel,
        cpu_model: model.unwrap_or_else(|| "unknown".to_string()),
        cpu_cores: cores,
        cpu_usage,
        mem,
        disk,
        root_fs: root.map(|(_, fstype)| fstype),
        net,
        net_rates,
        load,
        uptime_secs,
        packages,
    }
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

fn top_border(pal: &Palette, title: &str) -> String {
    let label = format!("─ {title} ");
    let fill = BOX_W.saturating_sub(2 + label.chars().count());
    format!(
        "{}{}{}{}",
        pal.paint(pal.faint, "┌"),
        pal.paint(pal.mint, &label),
        pal.paint(pal.faint, &"─".repeat(fill)),
        pal.paint(pal.faint, "┐")
    )
}

fn hborder(pal: &Palette, left: &str, right: &str) -> String {
    format!(
        "{}{}{}",
        pal.paint(pal.faint, left),
        pal.paint(pal.faint, &"─".repeat(CONTENT_W + 2)),
        pal.paint(pal.faint, right)
    )
}

/// One content row: "│ " + segments padded to CONTENT_W + " │".
/// Padding uses visible_len so pre-colored segments (bars) align correctly.
fn row(pal: &Palette, segs: &[(String, &'static str)]) -> String {
    let mut content = String::new();
    for (text, color) in segs {
        content.push_str(&pal.paint(color, text));
    }
    let pad = " ".repeat(CONTENT_W.saturating_sub(visible_len(&content)));
    format!(
        "{} {}{} {}",
        pal.paint(pal.faint, "│"),
        content,
        pad,
        pal.paint(pal.faint, "│")
    )
}

fn render_dashboard(s: &Stats, pal: &Palette, watch: Option<u64>) -> String {
    let mut lines = vec![
        top_border(pal, "SLIM STATS"),
        row(pal, &[(s.distro.clone(), pal.cyan)]),
        row(
            pal,
            &[("kernel ".into(), pal.mint), (s.kernel.clone(), pal.dim)],
        ),
        hborder(pal, "├", "┤"),
    ];

    let model = truncate(
        &format!("{} · {} cores", s.cpu_model, s.cpu_cores),
        CONTENT_W - 5,
    );
    lines.push(row(pal, &[("CPU  ".into(), pal.mint), (model, pal.dim)]));
    lines.push(row(
        pal,
        &[
            ("      ".into(), ""),
            (
                format!("{:5.1}% ", s.cpu_usage),
                pct_color(pal, s.cpu_usage),
            ),
            (bar(s.cpu_usage, 28, pal), ""),
        ],
    ));

    let m = &s.mem;
    let pct = m.used_pct();
    lines.push(row(
        pal,
        &[
            ("MEM  ".into(), pal.mint),
            (
                format!(
                    "{} / {} ",
                    format_bytes(m.used_kb() * 1024),
                    format_bytes(m.total_kb * 1024)
                ),
                pal.dim,
            ),
            (format!("({:.1}%)", pct), pct_color(pal, pct)),
        ],
    ));
    let detail = truncate(
        &format!(
            "free {} · available {}",
            format_bytes(m.free_kb * 1024),
            format_bytes(m.available_kb * 1024)
        ),
        CONTENT_W - 28,
    );
    lines.push(row(
        pal,
        &[
            ("      ".into(), ""),
            (bar(pct, 20, pal), ""),
            (" ".into(), ""),
            (detail, pal.faint),
        ],
    ));

    match &s.disk {
        Some(d) => {
            let fs = s.root_fs.as_deref().unwrap_or("?");
            let info = truncate(
                &format!(
                    "{} ({}) {} / {} ({:.1}%)",
                    d.target,
                    fs,
                    format_bytes(d.used),
                    format_bytes(d.total),
                    d.used_pct()
                ),
                CONTENT_W - 5,
            );
            lines.push(row(pal, &[("DISK ".into(), pal.mint), (info, pal.dim)]));
            lines.push(row(
                pal,
                &[("      ".into(), ""), (bar(d.used_pct(), 28, pal), "")],
            ));
        }
        None => lines.push(row(
            pal,
            &[
                ("DISK ".into(), pal.mint),
                ("/ unavailable (df failed)".into(), pal.faint),
            ],
        )),
    }

    if s.net.is_empty() {
        lines.push(row(
            pal,
            &[
                ("NET  ".into(), pal.mint),
                ("no external interfaces".into(), pal.faint),
            ],
        ));
    } else {
        for (i, iface) in s.net.iter().enumerate() {
            let label = if i == 0 { "NET  " } else { "     " };
            let (rx, tx) = match s.net_rates.iter().find(|(n, _, _)| n == &iface.name) {
                Some((_, rx, tx)) => (
                    format!("{}/s", format_bytes(*rx as u64)),
                    format!("{}/s", format_bytes(*tx as u64)),
                ),
                None => (format_bytes(iface.rx_bytes), format_bytes(iface.tx_bytes)),
            };
            lines.push(row(
                pal,
                &[
                    (label.into(), pal.mint),
                    (format!("{} ", iface.name), pal.cyan),
                    (format!("↓ {} ", rx), pal.dim),
                    (format!("↑ {}", tx), pal.dim),
                ],
            ));
        }
    }

    match s.load {
        Some((a, b, c)) => lines.push(row(
            pal,
            &[
                ("LOAD ".into(), pal.mint),
                (format!("{a:.2} {b:.2} {c:.2}"), pal.dim),
                (" · UP ".into(), pal.faint),
                (format_uptime(s.uptime_secs), pal.cyan),
            ],
        )),
        None => lines.push(row(
            pal,
            &[
                ("LOAD ".into(), pal.mint),
                (
                    format!("unknown · UP {}", format_uptime(s.uptime_secs)),
                    pal.faint,
                ),
            ],
        )),
    }

    match s.packages {
        Some(n) => lines.push(row(
            pal,
            &[
                ("PKGS ".into(), pal.mint),
                (format!("{n} installed"), pal.dim),
            ],
        )),
        None => lines.push(row(
            pal,
            &[
                ("PKGS ".into(), pal.mint),
                ("unknown (dpkg-query failed)".into(), pal.faint),
            ],
        )),
    }

    lines.push(hborder(pal, "└", "┘"));
    let mut out = lines.join("\n");
    out.push('\n');
    if let Some(n) = watch {
        out.push_str(&pal.paint(pal.faint, &format!("refresh every {n}s · Ctrl+C to exit")));
        out.push('\n');
    }
    out
}

fn render_json(s: &Stats) -> String {
    let mut j = String::from("{\n");
    j.push_str(&format!("  \"distro\": {},\n", json_str(&s.distro)));
    j.push_str(&format!("  \"kernel\": {},\n", json_str(&s.kernel)));
    j.push_str(&format!(
        "  \"cpu\": {{\"model\": {}, \"cores\": {}, \"usage_percent\": {:.1}}},\n",
        json_str(&s.cpu_model),
        s.cpu_cores,
        s.cpu_usage
    ));
    let m = &s.mem;
    j.push_str(&format!(
        "  \"memory\": {{\"total_bytes\": {}, \"used_bytes\": {}, \"free_bytes\": {}, \"available_bytes\": {}, \"buffers_bytes\": {}, \"cached_bytes\": {}}},\n",
        m.total_kb * 1024,
        m.used_kb() * 1024,
        m.free_kb * 1024,
        m.available_kb * 1024,
        m.buffers_kb * 1024,
        m.cached_kb * 1024
    ));
    match &s.disk {
        Some(d) => {
            let fstype = s
                .root_fs
                .as_deref()
                .map(json_str)
                .unwrap_or_else(|| "null".to_string());
            j.push_str(&format!(
                "  \"disk\": {{\"mount\": {}, \"fstype\": {}, \"total_bytes\": {}, \"used_bytes\": {}, \"available_bytes\": {}, \"usage_percent\": {:.1}}},\n",
                json_str(&d.target),
                fstype,
                d.total,
                d.used,
                d.avail,
                d.used_pct()
            ));
        }
        None => j.push_str("  \"disk\": null,\n"),
    }
    j.push_str("  \"network\": [");
    for (i, iface) in s.net.iter().enumerate() {
        if i > 0 {
            j.push_str(", ");
        }
        j.push_str(&format!(
            "{{\"name\": {}, \"rx_bytes\": {}, \"tx_bytes\": {}",
            json_str(&iface.name),
            iface.rx_bytes,
            iface.tx_bytes
        ));
        if let Some((_, rx, tx)) = s.net_rates.iter().find(|(n, _, _)| n == &iface.name) {
            j.push_str(&format!(
                ", \"rx_bytes_per_sec\": {:.1}, \"tx_bytes_per_sec\": {:.1}",
                rx, tx
            ));
        }
        j.push('}');
    }
    j.push_str("],\n");
    match s.load {
        Some((a, b, c)) => j.push_str(&format!(
            "  \"load_average\": {{\"1m\": {:.2}, \"5m\": {:.2}, \"15m\": {:.2}}},\n",
            a, b, c
        )),
        None => j.push_str("  \"load_average\": null,\n"),
    }
    j.push_str(&format!(
        "  \"uptime_seconds\": {},\n",
        s.uptime_secs as u64
    ));
    match s.packages {
        Some(n) => j.push_str(&format!("  \"packages\": {n}\n")),
        None => j.push_str("  \"packages\": null\n"),
    }
    j.push_str("}\n");
    j
}

/// One compact JSON object per line for `--json --watch` (NDJSON). Literal
/// newlines inside strings are already escaped by `json_escape`, so removing
/// formatter newlines cannot change any string value.
fn render_json_line(s: &Stats) -> String {
    let mut line = render_json(s).lines().collect::<String>();
    line.push('\n');
    line
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

#[derive(Debug, Default, PartialEq)]
struct Opts {
    json: bool,
    watch: Option<u64>,
}

fn parse_args(args: &[String]) -> Result<Opts, String> {
    let mut opts = Opts::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => opts.json = true,
            "--watch" => {
                i += 1;
                let raw = args.get(i).ok_or_else(|| HELP.to_string())?;
                let n = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --watch interval '{raw}'\n{HELP}"))?;
                if !(1..=86400).contains(&n) {
                    return Err(format!("--watch needs 1..=86400 seconds\n{HELP}"));
                }
                opts.watch = Some(n);
            }
            other => return Err(format!("unknown argument '{other}'\n{HELP}")),
        }
        i += 1;
    }
    Ok(opts)
}

pub fn run(args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{HELP}");
        return Ok(());
    }
    let opts = parse_args(args)?;
    let pal =
        Palette::new(!opts.json && io::stdout().is_terminal() && env::var_os("NO_COLOR").is_none());
    let mut prev_net: Option<Vec<NetIf>> = None;
    let mut prev_time: Option<Instant> = None;
    loop {
        let stats = collect(prev_net.as_deref(), prev_time);
        if opts.json {
            if opts.watch.is_some() {
                print!("{}", render_json_line(&stats));
            } else {
                print!("{}", render_json(&stats));
            }
        } else {
            if opts.watch.is_some() && io::stdout().is_terminal() {
                print!("\x1b[2J\x1b[H");
            }
            print!("{}", render_dashboard(&stats, &pal, opts.watch));
        }
        io::stdout().flush().map_err(|e| e.to_string())?;
        let Some(n) = opts.watch else {
            return Ok(());
        };
        prev_net = Some(stats.net.clone());
        prev_time = Some(Instant::now());
        std::thread::sleep(Duration::from_secs(n));
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_stats() -> Stats {
        Stats {
            distro: "Debian GNU/Linux 13 (trixie)".into(),
            kernel: "5.15.167.4-microsoft-standard-WSL2".into(),
            cpu_model: "Intel(R) Core(TM) 5 210H".into(),
            cpu_cores: 4,
            cpu_usage: 12.3,
            mem: MemInfo {
                total_kb: 5_925_456,
                free_kb: 554_068,
                available_kb: 2_613_648,
                buffers_kb: 508_456,
                cached_kb: 1_598_560,
            },
            disk: Some(Disk {
                total: 263_882_752,
                used: 126_000_000,
                avail: 137_882_752,
                target: "/".into(),
            }),
            root_fs: Some("ext4".into()),
            net: vec![NetIf {
                name: "eth0".into(),
                rx_bytes: 876_645_811,
                tx_bytes: 249_009_431,
            }],
            net_rates: Vec::new(),
            load: Some((8.33, 7.58, 6.79)),
            uptime_secs: 17_338.59,
            packages: Some(1234),
        }
    }

    #[test]
    fn stat_cpu_parses_aggregate_and_skips_per_core() {
        let t = parse_stat_cpu("cpu  3809746 0 660168 2294193 7536 0 251844 0 0 0").unwrap();
        assert_eq!(t.user, 3_809_746);
        assert_eq!(t.idle, 2_294_193);
        assert_eq!(t.iowait, 7536);
        assert_eq!(t.softirq, 251_844);
        assert_eq!(t.steal, 0);
        assert_eq!(t.total(), 3_809_746 + 660_168 + 2_294_193 + 7536 + 251_844);
        assert_eq!(t.idle_all(), 2_294_193 + 7536);
        assert!(parse_stat_cpu("cpu0 934892 0 169630 573042 1985 0 94027 0 0 0").is_none());
        assert!(parse_stat_cpu("intr 123").is_none());
        assert!(parse_stat_cpu("cpu  1 2").is_none());
    }

    #[test]
    fn cpu_usage_computes_delta() {
        let a = CpuTimes {
            user: 100,
            system: 100,
            idle: 800,
            ..CpuTimes::default()
        };
        let b = CpuTimes {
            user: 150,
            system: 150,
            idle: 1700,
            ..CpuTimes::default()
        };
        // delta total = 1000, delta idle = 900 -> 10% busy
        assert_eq!(cpu_usage_pct(&a, &b), 10.0);
        assert_eq!(cpu_usage_pct(&a, &a), 0.0);
        let busy = CpuTimes {
            user: 1100,
            system: 100,
            idle: 800,
            ..CpuTimes::default()
        };
        assert_eq!(cpu_usage_pct(&a, &busy), 100.0);
    }

    #[test]
    fn meminfo_parses_and_computes_used() {
        let text = "MemTotal:        5925456 kB\nMemFree:          554068 kB\nMemAvailable:    2613648 kB\nBuffers:          508456 kB\nCached:          1598560 kB\nSwapCached:            0 kB\n";
        let m = parse_meminfo(text);
        assert_eq!(m.total_kb, 5_925_456);
        assert_eq!(m.free_kb, 554_068);
        assert_eq!(m.available_kb, 2_613_648);
        assert_eq!(m.buffers_kb, 508_456);
        assert_eq!(m.cached_kb, 1_598_560);
        assert_eq!(m.used_kb(), 5_925_456 - 2_613_648);
        assert!((m.used_pct() - 55.89).abs() < 0.01);
        let empty = parse_meminfo("");
        assert_eq!(empty, MemInfo::default());
        assert_eq!(empty.used_pct(), 0.0);
    }

    #[test]
    fn uptime_and_loadavg_parse() {
        assert_eq!(parse_uptime("17338.59 22941.93\n"), Some(17338.59));
        assert_eq!(parse_uptime(""), None);
        assert_eq!(
            parse_loadavg("8.33 7.58 6.79 5/402 55617\n"),
            Some((8.33, 7.58, 6.79))
        );
        assert_eq!(parse_loadavg("8.33 7.58\n"), None);
        assert_eq!(format_uptime(17338.0), "4h 48m");
        assert_eq!(format_uptime(90061.0), "1d 1h 1m");
        assert_eq!(format_uptime(305.0), "5m 5s");
        assert_eq!(format_uptime(45.0), "45s");
    }

    #[test]
    fn net_dev_parses_interfaces() {
        let text = "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo: 144217843  146500    0    0    0     0          0         0 144217843  146500    0    0    0     0       0          0\n  eth0: 876645811  713547    0    0    0     0          0       926 249009431  161651    0   11    0     0       0          0\nbroken line\n";
        let ifs = parse_net_dev(text);
        assert_eq!(ifs.len(), 2);
        assert_eq!(ifs[0].name, "lo");
        assert_eq!(ifs[0].rx_bytes, 144_217_843);
        assert_eq!(ifs[1].name, "eth0");
        assert_eq!(ifs[1].rx_bytes, 876_645_811);
        assert_eq!(ifs[1].tx_bytes, 249_009_431);
        assert!(parse_net_dev("").is_empty());
    }

    #[test]
    fn cpuinfo_model_and_cores() {
        let x86 = "processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Core(TM) 5 210H\n\nprocessor\t: 1\nmodel name\t: Intel(R) Core(TM) 5 210H\n";
        let (model, cores) = parse_cpuinfo(x86);
        assert_eq!(model.as_deref(), Some("Intel(R) Core(TM) 5 210H"));
        assert_eq!(cores, 2);
        let arm = "processor\t: 0\nModel\t\t: Raspberry Pi 5\n";
        assert_eq!(parse_cpuinfo(arm).0.as_deref(), Some("Raspberry Pi 5"));
        let hw = "processor\t: 0\nHardware\t: BCM2835\n";
        assert_eq!(parse_cpuinfo(hw).0.as_deref(), Some("BCM2835"));
        assert_eq!(parse_cpuinfo(""), (None, 0));
    }

    #[test]
    fn stat_cores_counts_per_cpu_lines() {
        let stat = "cpu  1 2 3 4\ncpu0 1 2 3 4\ncpu1 1 2 3 4\ncpu2 1 2 3 4\ncpu3 1 2 3 4\nintr 5\n";
        assert_eq!(count_stat_cores(stat), 4);
        assert_eq!(count_stat_cores("cpu  1 2 3 4\n"), 0);
    }

    #[test]
    fn distro_name_prefers_pretty_and_falls_back() {
        let raw = "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"13\"\n";
        assert_eq!(distro_name(raw), "Debian GNU/Linux 13 (trixie)");
        assert_eq!(
            distro_name("NAME=\"Debian GNU/Linux\"\n"),
            "Debian GNU/Linux"
        );
        assert_eq!(distro_name(""), "unknown");
    }

    #[test]
    fn root_mount_found_in_mounts() {
        let mounts = "proc /proc proc rw,nosuid,nodev,noexec 0 0\n/dev/sdb / ext4 rw,relatime 0 0\ntmpfs /mnt tmpfs rw 0 0\n";
        assert_eq!(
            parse_root_mount(mounts),
            Some(("/dev/sdb".to_string(), "ext4".to_string()))
        );
        assert_eq!(parse_root_mount("proc /proc proc rw 0 0\n"), None);
    }

    #[test]
    fn df_output_parses() {
        let text = "     Size       Used      Avail Target\n263882752  126000000  137882752 /\n";
        let d = parse_df(text).unwrap();
        assert_eq!(d.total, 263_882_752);
        assert_eq!(d.used, 126_000_000);
        assert_eq!(d.avail, 137_882_752);
        assert_eq!(d.target, "/");
        assert!((d.used_pct() - 47.75).abs() < 0.01);
        assert!(parse_df("").is_none());
        assert!(parse_df("     Size       Used      Avail Target\n").is_none());
    }

    #[test]
    fn dpkg_count_filters_installed() {
        let text = "bash\tinstall ok installed\nold\tdeinstall ok config-files\ncoreutils\tinstall ok installed\n";
        assert_eq!(count_dpkg_installed(text), 2);
        let status = "Package: bash\nStatus: install ok installed\n\nPackage: old\nStatus: deinstall ok config-files\n";
        assert_eq!(count_dpkg_installed(status), 1);
    }

    #[test]
    fn bytes_formatting() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(5_925_456u64 * 1024), "5.7 GiB");
        assert_eq!(format_bytes(1u64 << 40), "1.0 TiB");
    }

    #[test]
    fn bar_fill_and_width() {
        let pal = Palette::new(true);
        let b = bar(50.0, 10, &pal);
        assert_eq!(visible_len(&b), 10);
        assert_eq!(b.matches('█').count(), 5);
        assert_eq!(b.matches('░').count(), 5);
        assert_eq!(visible_len(&bar(150.0, 10, &pal)), 10);
        assert_eq!(visible_len(&bar(0.0, 10, &pal)), 10);
        let plain = Palette::new(false);
        assert_eq!(
            bar(50.0, 10, &plain),
            format!("{}{}", "█".repeat(5), "░".repeat(5))
        );
        assert!(!bar(95.0, 10, &pal).contains(pal.mint));
        assert!(bar(95.0, 10, &pal).contains(pal.crit));
        assert!(bar(75.0, 10, &pal).contains(pal.warn));
    }

    #[test]
    fn visible_len_strips_ansi() {
        assert_eq!(visible_len("\x1b[1;38;2;95;235;190mhi\x1b[0m"), 2);
        assert_eq!(visible_len("plain"), 5);
        assert_eq!(visible_len(""), 0);
        assert_eq!(visible_len("\x1b[0m\x1b[1m█░"), 2);
    }

    #[test]
    fn truncate_adds_ellipsis() {
        assert_eq!(truncate("short", 10), "short");
        assert_eq!(truncate("abcdefghij", 10), "abcdefghij");
        assert_eq!(truncate("abcdefghijk", 10), "abcdefghi…");
        assert_eq!(truncate("abcdefghijk", 10).chars().count(), 10);
    }

    #[test]
    fn json_escape_special_chars() {
        assert_eq!(json_escape("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
        assert_eq!(json_escape("tab\there"), "tab\\there");
        assert_eq!(json_escape("\u{1}"), "\\u0001");
        assert_eq!(json_str("ok"), "\"ok\"");
    }

    #[test]
    fn parse_args_variants() {
        assert_eq!(parse_args(&[]), Ok(Opts::default()));
        assert_eq!(
            parse_args(&["--json".to_string()]),
            Ok(Opts {
                json: true,
                watch: None
            })
        );
        assert_eq!(
            parse_args(&["--watch".to_string(), "5".to_string()]),
            Ok(Opts {
                json: false,
                watch: Some(5)
            })
        );
        assert_eq!(
            parse_args(&["--json".to_string(), "--watch".to_string(), "2".to_string()]),
            Ok(Opts {
                json: true,
                watch: Some(2)
            })
        );
        assert!(parse_args(&["--watch".to_string()]).is_err());
        assert!(parse_args(&["--watch".to_string(), "0".to_string()]).is_err());
        assert!(parse_args(&["--watch".to_string(), "abc".to_string()]).is_err());
        assert!(parse_args(&["--watch".to_string(), "99999".to_string()]).is_err());
        assert!(parse_args(&["--bogus".to_string()]).is_err());
    }

    #[test]
    fn dashboard_lines_have_uniform_width() {
        for on in [true, false] {
            let pal = Palette::new(on);
            let out = render_dashboard(&sample_stats(), &pal, None);
            let lines: Vec<&str> = out.lines().collect();
            assert!(!lines.is_empty());
            for line in &lines {
                assert_eq!(visible_len(line), BOX_W, "line: {line:?}");
            }
            let watched = render_dashboard(&sample_stats(), &pal, Some(5));
            let wlines: Vec<&str> = watched.lines().collect();
            for line in &wlines[..wlines.len() - 1] {
                assert_eq!(visible_len(line), BOX_W, "line: {line:?}");
            }
            assert!(wlines[wlines.len() - 1].contains("Ctrl+C"));
        }
    }

    #[test]
    fn dashboard_handles_missing_data() {
        let mut s = sample_stats();
        s.disk = None;
        s.root_fs = None;
        s.net = Vec::new();
        s.load = None;
        s.packages = None;
        let pal = Palette::new(false);
        let out = render_dashboard(&s, &pal, None);
        assert!(out.contains("unavailable (df failed)"));
        assert!(out.contains("no external interfaces"));
        assert!(out.contains("unknown · UP"));
        assert!(out.contains("unknown (dpkg-query failed)"));
        for line in out.lines() {
            assert_eq!(visible_len(line), BOX_W, "line: {line:?}");
        }
    }

    #[test]
    fn json_output_is_clean_and_complete() {
        let mut s = sample_stats();
        s.cpu_model = "Weird \"Model\" \\ Name".into();
        s.net_rates = vec![("eth0".into(), 1024.0, 512.0)];
        let j = render_json(&s);
        assert!(!j.contains('\x1b'));
        assert_eq!(j.matches('{').count(), j.matches('}').count());
        assert_eq!(j.matches('[').count(), j.matches(']').count());
        assert!(j.contains("\"distro\": \"Debian GNU/Linux 13 (trixie)\""));
        assert!(j.contains("\"model\": \"Weird \\\"Model\\\" \\\\ Name\""));
        assert!(j.contains("\"cores\": 4"));
        assert!(j.contains("\"usage_percent\": 12.3"));
        assert!(j.contains(&format!("\"total_bytes\": {}", 5_925_456u64 * 1024)));
        assert!(j.contains("\"fstype\": \"ext4\""));
        assert!(j.contains("\"name\": \"eth0\""));
        assert!(j.contains("\"rx_bytes_per_sec\": 1024.0"));
        assert!(j.contains("\"load_average\": {\"1m\": 8.33, \"5m\": 7.58, \"15m\": 6.79}"));
        assert!(j.contains("\"uptime_seconds\": 17338"));
        assert!(j.contains("\"packages\": 1234"));
        assert!(!j.contains("\"audit\""));
        let line = render_json_line(&s);
        assert_eq!(line.lines().count(), 1);
        assert!(line.ends_with("}\n"));
        assert_eq!(line, j.replace('\n', "") + "\n");
        let no_rates = render_json(&sample_stats());
        assert!(!no_rates.contains("rx_bytes_per_sec"));
    }
}
