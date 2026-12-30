//! `slim report [--format markdown|html|json] [--output <path>] [--title <name>]`
//! `            [--no-cve] [--force]` — comprehensive security report.
//!
//! Read-only: collects system info (`info::system_info`), installed packages
//! per profile (`profiles::all_profiles` + `profiles::installed`), a CVE scan
//! (`audit::scan`, the same OSV.dev scan `slim audit` runs), doctor checks
//! (`doctor::checks`), snapshot history (`rollback::list_snapshots`) and
//! community profiles in use, then renders one document.
//!
//! Formats: GitHub-flavored markdown (default, to stdout), a styled dark-theme
//! HTML report with embedded CSS, and machine-readable JSON. `--output` writes
//! to a file instead; like `slim export`, an existing file is only overwritten
//! with `--force` (dry-run by default for destructive ops). Symlink targets and
//! parents are refused, and output is replaced atomically. `--no-cve` skips the
//! network CVE scan for a fast
//! local report. All dynamic content is escaped per format (HTML entities,
//! JSON strings, markdown table pipes).

use crate::{audit, doctor, info, profiles, rollback, zellij};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const HELP: &str =
    "usage: slim report [--format markdown|html|json] [--output <path>] [--title <name>]\n\
     \n\
     Generate a security report: system info, packages by profile, CVE scan\n\
     (OSV.dev), doctor checks, snapshot history and community profiles.\n\
     Default: markdown to stdout. --output writes a file (existing files need\n\
     --force). --no-cve skips the network CVE scan. Read-only; exit code is 0\n\
     unless the report itself could not be generated.";

const DEFAULT_TITLE: &str = "Slim Security Report";
const MAX_TITLE_LEN: usize = 200;

/// Output format; markdown is the default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Markdown,
    Html,
    Json,
}

impl Format {
    fn from_arg(s: &str) -> Option<Format> {
        match s.to_ascii_lowercase().as_str() {
            "markdown" | "md" => Some(Format::Markdown),
            "html" => Some(Format::Html),
            "json" => Some(Format::Json),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Format::Markdown => "markdown",
            Format::Html => "html",
            Format::Json => "json",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Options {
    format: Format,
    output: Option<String>,
    title: Option<String>,
    no_cve: bool,
    force: bool,
}

/// Splits argv into options; `Ok(None)` means help was requested.
fn parse_args(args: &[String]) -> Result<Option<Options>, String> {
    let mut opts = Options {
        format: Format::Markdown,
        output: None,
        title: None,
        no_cve: false,
        force: false,
    };
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--no-cve" => opts.no_cve = true,
            "--force" => opts.force = true,
            "--format" => {
                let value = iter.next().ok_or("missing value for --format")?;
                opts.format = Format::from_arg(value).ok_or_else(|| {
                    format!("unknown format: {value:?} (expected markdown|html|json)")
                })?;
            }
            "--output" => {
                let value = iter.next().ok_or("missing value for --output")?;
                if value.is_empty() || value.starts_with('-') {
                    return Err("missing value for --output".into());
                }
                opts.output = Some(value.clone());
            }
            "--title" => {
                let value = iter.next().ok_or("missing value for --title")?;
                if value.is_empty() || value.starts_with('-') {
                    return Err("missing value for --title".into());
                }
                opts.title = Some(value.clone());
            }
            flag if flag.starts_with("--format=") => {
                let value = &flag["--format=".len()..];
                opts.format = Format::from_arg(value).ok_or_else(|| {
                    format!("unknown format: {value:?} (expected markdown|html|json)")
                })?;
            }
            flag if flag.starts_with("--output=") => {
                let value = &flag["--output=".len()..];
                if value.is_empty() {
                    return Err("missing value for --output".into());
                }
                opts.output = Some(value.to_string());
            }
            flag if flag.starts_with("--title=") => {
                let value = &flag["--title=".len()..];
                if value.is_empty() {
                    return Err("missing value for --title".into());
                }
                opts.title = Some(value.to_string());
            }
            flag if flag.starts_with('-') => return Err(format!("unknown flag: {flag}")),
            other => return Err(format!("unexpected argument: {other:?}\n{HELP}")),
        }
    }
    Ok(Some(opts))
}

/// A report title must be non-empty, short and free of control characters.
/// (Output escaping handles markup; this only rejects unusable titles.)
fn valid_title(title: &str) -> bool {
    !title.is_empty()
        && title.chars().count() <= MAX_TITLE_LEN
        && !title.chars().any(|c| c.is_control())
}

// ---- Data model (pure data: collection and rendering are separate so the
// ---- renderers are unit-testable without touching the system) ----

#[derive(Debug, Clone, PartialEq)]
struct ProfileRow {
    name: String,
    builtin: bool,
    /// Filesystem path for community profiles, None for built-ins.
    source: Option<String>,
    installed: Vec<String>,
    missing: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
struct ZellijRow {
    installed: bool,
    version: Option<String>,
    pinned: String,
    status: String,
}

#[derive(Debug, Clone, PartialEq)]
struct DoctorRow {
    name: String,
    ok: bool,
    hint: String,
}

#[derive(Debug, Clone, PartialEq)]
struct SnapshotRow {
    name: String,
    slim_version: String,
    trigger: String,
}

#[derive(Debug, Clone, PartialEq)]
struct CveData {
    scanned: usize,
    unique_sources: usize,
    errors: usize,
    /// All findings, sorted by severity (desc) then package then CVE.
    findings: Vec<audit::Finding>,
}

#[derive(Debug, Clone, PartialEq)]
struct Report {
    title: String,
    slim_version: String,
    /// `YYYY-MM-DD HH:MM:SS UTC` generation timestamp.
    generated: String,
    system: info::SystemInfo,
    profiles: Vec<ProfileRow>,
    zellij: ZellijRow,
    doctor: Vec<DoctorRow>,
    snapshots: Vec<SnapshotRow>,
    /// None when the scan was skipped with --no-cve.
    cve: Option<CveData>,
}

impl Report {
    fn profiles_ready(&self) -> usize {
        self.profiles
            .iter()
            .filter(|p| p.missing.is_empty())
            .count()
    }

    fn doctor_ok(&self) -> usize {
        self.doctor.iter().filter(|d| d.ok).count()
    }

    fn cve_total(&self) -> usize {
        self.cve.as_ref().map_or(0, |c| c.findings.len())
    }

    fn cve_critical_high(&self) -> usize {
        self.cve.as_ref().map_or(0, |c| {
            c.findings
                .iter()
                .filter(|f| f.severity >= audit::Severity::High)
                .count()
        })
    }

    fn community(&self) -> Vec<&ProfileRow> {
        self.profiles.iter().filter(|p| !p.builtin).collect()
    }
}

fn count_severity(findings: &[audit::Finding], severity: audit::Severity) -> usize {
    findings.iter().filter(|f| f.severity == severity).count()
}

// ---- Collection (the only part that touches the system) ----

/// Splits a profile's package list into installed and missing packages.
fn split_packages(packages: &[String], installed: &BTreeSet<String>) -> (Vec<String>, Vec<String>) {
    let mut has = Vec::new();
    let mut missing = Vec::new();
    for package in packages {
        if installed.contains(package.as_str()) {
            has.push(package.clone());
        } else {
            missing.push(package.clone());
        }
    }
    (has, missing)
}

fn collect_profiles(installed: &BTreeSet<String>) -> Vec<ProfileRow> {
    profiles::all_profiles()
        .iter()
        .map(|(name, profile)| {
            let (has, missing) = split_packages(&profile.packages, installed);
            ProfileRow {
                name: name.clone(),
                builtin: profile.builtin,
                source: profile.source.as_ref().map(|p| p.display().to_string()),
                installed: has,
                missing,
            }
        })
        .collect()
}

fn collect_zellij() -> ZellijRow {
    let installed = zellij::present();
    let version = if installed {
        zellij::installed_version()
    } else {
        None
    };
    let status = match (installed, version.as_deref()) {
        (false, _) => format!("not installed (pinned {})", zellij::VERSION),
        (true, Some(v)) if v == zellij::VERSION => format!("{v} (pinned, up to date)"),
        (true, Some(v)) => format!("{v} installed, {} pinned (slim update)", zellij::VERSION),
        (true, None) => format!("installed, version unreadable (pinned {})", zellij::VERSION),
    };
    ZellijRow {
        installed,
        version,
        pinned: zellij::VERSION.to_string(),
        status,
    }
}

fn collect_snapshots() -> Result<Vec<SnapshotRow>, String> {
    let paths = rollback::list_snapshots()?;
    // Newest first, matching `slim rollback list`.
    Ok(paths
        .iter()
        .rev()
        .map(|path| {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("?")
                .to_string();
            let meta = fs::read_to_string(path.join("meta.json")).unwrap_or_default();
            SnapshotRow {
                name,
                slim_version: rollback::json_field(&meta, "slim_version")
                    .unwrap_or_else(|| "?".to_string()),
                trigger: rollback::json_field(&meta, "trigger").unwrap_or_else(|| "?".to_string()),
            }
        })
        .collect())
}

fn collect_cve() -> Result<CveData, String> {
    let scan = audit::scan()?;
    Ok(CveData {
        scanned: scan.total,
        unique_sources: scan.unique_sources,
        errors: scan.failed,
        findings: scan.findings,
    })
}

/// Formats a time as `YYYY-MM-DD HH:MM:SS UTC` for the report header/footer.
fn format_utc(t: SystemTime) -> String {
    let secs = t
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86400);
    let sod = secs.rem_euclid(86400);
    let (y, m, d) = rollback::civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

fn collect(title: String, no_cve: bool) -> Result<Report, String> {
    let system = info::system_info();
    let installed = profiles::installed()?;
    let profile_rows = collect_profiles(&installed);
    let doctor_rows = doctor::checks()
        .iter()
        .map(|(name, ok, hint)| DoctorRow {
            name: name.to_string(),
            ok: *ok,
            hint: hint.to_string(),
        })
        .collect();
    let snapshots = collect_snapshots()?;
    let cve = if no_cve { None } else { Some(collect_cve()?) };
    Ok(Report {
        title,
        slim_version: env!("CARGO_PKG_VERSION").to_string(),
        generated: format_utc(SystemTime::now()),
        system,
        profiles: profile_rows,
        zellij: collect_zellij(),
        doctor: doctor_rows,
        snapshots,
        cve,
    })
}

// ---- Escaping (per format; every dynamic string passes through these) ----

/// Escapes a string for inclusion in a JSON string literal.
fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    for c in text.chars() {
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

/// Escapes a string for HTML text and attribute content.
fn html_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Escapes dynamic text for GitHub-flavored markdown. Pipes and newlines
/// would break tables, raw HTML must stay inert, and backticks/backslashes
/// must not change the surrounding markup.
fn md_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '`' => out.push_str("\\`"),
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\n' | '\r' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn json_string_array(items: &[String]) -> String {
    let inner: Vec<String> = items
        .iter()
        .map(|s| format!("\"{}\"", json_escape(s)))
        .collect();
    format!("[{}]", inner.join(", "))
}

// ---- Markdown renderer (GitHub-flavored) ----

fn render_markdown(r: &Report) -> String {
    let mut out = String::new();
    out.push_str(&format!("# {}\n\n", md_escape(&r.title)));
    out.push_str(&format!(
        "> Generated by slim {} · {} · >>>_ Slim WSL / by newnol\n\n",
        r.slim_version, r.generated
    ));

    out.push_str("## Summary\n\n");
    out.push_str(
        "| Packages | Profiles ready | CVE findings (CRIT/HIGH) | Doctor checks | Snapshots |\n",
    );
    out.push_str("| --- | --- | --- | --- | --- |\n");
    let cve_cell = match &r.cve {
        None => "skipped (--no-cve)".to_string(),
        Some(_) => format!("{} ({} crit/high)", r.cve_total(), r.cve_critical_high()),
    };
    out.push_str(&format!(
        "| {} | {}/{} | {} | {}/{} | {} |\n\n",
        r.system.packages,
        r.profiles_ready(),
        r.profiles.len(),
        cve_cell,
        r.doctor_ok(),
        r.doctor.len(),
        r.snapshots.len()
    ));

    out.push_str("## System\n\n");
    out.push_str("| | |\n| --- | --- |\n");
    out.push_str(&format!(
        "| Edition | Slim WSL {} ({}) |\n",
        md_escape(&r.system.version),
        md_escape(&r.system.edition)
    ));
    out.push_str(&format!("| Base | {} |\n", md_escape(&r.system.base)));
    out.push_str(&format!("| Kernel | {} |\n", md_escape(&r.system.kernel)));
    out.push_str(&format!(
        "| Architecture | {} |\n",
        md_escape(&r.system.arch)
    ));
    out.push_str(&format!(
        "| Packages installed | {} |\n\n",
        r.system.packages
    ));

    out.push_str("## Packages by profile\n\n");
    out.push_str("| Profile | Origin | Installed | Missing |\n| --- | --- | --- | --- |\n");
    for p in &r.profiles {
        let origin = match &p.source {
            Some(src) => format!("community: {}", md_escape(src)),
            None => "built-in".to_string(),
        };
        let missing = if p.missing.is_empty() {
            "—".to_string()
        } else {
            md_escape(&p.missing.join(", "))
        };
        out.push_str(&format!(
            "| {} | {} | {}/{} | {} |\n",
            md_escape(&p.name),
            origin,
            p.installed.len(),
            p.installed.len() + p.missing.len(),
            missing
        ));
    }
    out.push_str(&format!("\nZellij: {}\n\n", md_escape(&r.zellij.status)));

    out.push_str("## CVE scan (OSV.dev)\n\n");
    match &r.cve {
        None => out.push_str("_Skipped (--no-cve)._\n\n"),
        Some(cve) => {
            out.push_str(&format!(
                "Scanned {} installed packages ({} unique sources",
                cve.scanned, cve.unique_sources
            ));
            if cve.errors > 0 {
                out.push_str(&format!(
                    ", **{} query error(s)** — scan incomplete",
                    cve.errors
                ));
            }
            out.push_str(").\n\n");
            if cve.findings.is_empty() {
                out.push_str("No vulnerabilities found.\n\n");
            } else {
                out.push_str("| Severity | CVE | Package | Source | Version | Summary |\n");
                out.push_str("| --- | --- | --- | --- | --- | --- |\n");
                for f in &cve.findings {
                    out.push_str(&format!(
                        "| {} | {} | {} | {} | {} | {} |\n",
                        f.severity.as_str(),
                        md_escape(&f.cve),
                        md_escape(&f.package),
                        md_escape(&f.source),
                        md_escape(&f.version),
                        md_escape(&f.summary)
                    ));
                }
                out.push_str(&format!(
                    "\nTotals: {} finding(s) — {} critical, {} high, {} medium, {} low, {} unknown.\n\n",
                    cve.findings.len(),
                    count_severity(&cve.findings, audit::Severity::Critical),
                    count_severity(&cve.findings, audit::Severity::High),
                    count_severity(&cve.findings, audit::Severity::Medium),
                    count_severity(&cve.findings, audit::Severity::Low),
                    count_severity(&cve.findings, audit::Severity::Unknown)
                ));
            }
        }
    }

    out.push_str("## Doctor checks\n\n");
    for d in &r.doctor {
        if d.ok {
            out.push_str(&format!("- [x] {}\n", md_escape(&d.name)));
        } else {
            out.push_str(&format!(
                "- [ ] {} — {}\n",
                md_escape(&d.name),
                md_escape(&d.hint)
            ));
        }
    }
    out.push('\n');

    out.push_str("## Snapshot history\n\n");
    if r.snapshots.is_empty() {
        out.push_str("No snapshots yet (saved automatically before package operations).\n\n");
    } else {
        out.push_str("| Snapshot | slim | Trigger |\n| --- | --- | --- |\n");
        for s in &r.snapshots {
            out.push_str(&format!(
                "| {} | {} | {} |\n",
                md_escape(&s.name),
                md_escape(&s.slim_version),
                md_escape(&s.trigger)
            ));
        }
        out.push('\n');
    }

    out.push_str("## Community profiles\n\n");
    let community = r.community();
    if community.is_empty() {
        out.push_str("No community profiles found.\n");
    } else {
        out.push_str("| Profile | Source | Packages | Status |\n| --- | --- | --- | --- |\n");
        for p in community {
            let status = if p.missing.is_empty() {
                "ready".to_string()
            } else {
                format!("missing: {}", md_escape(&p.missing.join(", ")))
            };
            out.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                md_escape(&p.name),
                md_escape(p.source.as_deref().unwrap_or("?")),
                p.installed.len() + p.missing.len(),
                status
            ));
        }
    }
    out
}

// ---- HTML renderer (dark theme, embedded CSS) ----

const HTML_CSS: &str = "\
:root{\n\
  --bg:#0d1117;--panel:#161b22;--border:#30363d;--text:#e6edf3;--muted:#8b949e;\n\
  --accent:#58a6ff;--critical:#f85149;--high:#db6d28;--medium:#d29922;\n\
  --low:#58a6ff;--unknown:#8b949e;--ok:#3fb950;\n\
}\n\
*{box-sizing:border-box}\n\
body{margin:0;background:var(--bg);color:var(--text);\n\
  font:15px/1.6 -apple-system,BlinkMacSystemFont,\"Segoe UI\",Helvetica,Arial,sans-serif}\n\
header{background:linear-gradient(135deg,#161b22 0%,#0d1117 100%);\n\
  border-bottom:1px solid var(--border);padding:36px 24px;text-align:center}\n\
.logo{display:inline-block;color:var(--accent);text-align:left;margin:0 0 18px;\n\
  font:13px/1.25 \"SFMono-Regular\",Consolas,\"Liberation Mono\",Menlo,monospace;\n\
  filter:drop-shadow(0 0 14px rgba(88,166,255,.35))}\n\
h1{margin:0 0 8px;font-size:28px;font-weight:600}\n\
.muted{color:var(--muted)}\n\
main{max-width:1100px;margin:0 auto;padding:24px}\n\
section{background:var(--panel);border:1px solid var(--border);border-radius:8px;\n\
  padding:20px 24px;margin-bottom:24px}\n\
h2{margin:0 0 16px;font-size:19px;font-weight:600;\n\
  border-bottom:1px solid var(--border);padding-bottom:10px}\n\
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));\n\
  gap:16px;margin-bottom:24px}\n\
.card{background:var(--panel);border:1px solid var(--border);border-radius:8px;\n\
  padding:18px;text-align:center}\n\
.card .num{font-size:30px;font-weight:700;line-height:1.15}\n\
.card .label{color:var(--muted);font-size:12px;margin-top:6px;\n\
  text-transform:uppercase;letter-spacing:.06em}\n\
.card .sub{font-size:12px;margin-top:4px;color:var(--muted)}\n\
.card.good .num{color:var(--ok)}\n\
.card.bad .num{color:var(--critical)}\n\
.card.warn .num{color:var(--high)}\n\
.card.info .num{color:var(--accent)}\n\
table{width:100%;border-collapse:collapse;font-size:14px}\n\
th,td{text-align:left;padding:8px 12px;border-bottom:1px solid var(--border);\n\
  vertical-align:top}\n\
th{color:var(--muted);font-weight:600;text-transform:uppercase;\n\
  font-size:12px;letter-spacing:.05em}\n\
tr:last-child td{border-bottom:none}\n\
.mono{font-family:\"SFMono-Regular\",Consolas,\"Liberation Mono\",Menlo,monospace;\n\
  font-size:13px}\n\
.badge{display:inline-block;padding:2px 10px;border-radius:12px;\n\
  font-size:12px;font-weight:700;white-space:nowrap}\n\
.sev-critical{background:rgba(248,81,73,.15);color:var(--critical)}\n\
.sev-high{background:rgba(219,109,40,.15);color:var(--high)}\n\
.sev-medium{background:rgba(210,153,34,.15);color:var(--medium)}\n\
.sev-low{background:rgba(88,166,255,.15);color:var(--low)}\n\
.sev-unknown{background:rgba(139,148,158,.15);color:var(--unknown)}\n\
tr.sev-critical{background:rgba(248,81,73,.06)}\n\
tr.sev-high{background:rgba(219,109,40,.05)}\n\
ul.checks{list-style:none;margin:0;padding:0}\n\
ul.checks li{padding:6px 0 6px 28px;position:relative}\n\
ul.checks li::before{position:absolute;left:0;font-weight:700}\n\
li.ok::before{content:\"\\2713\";color:var(--ok)}\n\
li.fail::before{content:\"\\2717\";color:var(--critical)}\n\
li .hint{color:var(--muted);font-size:13px}\n\
.empty{color:var(--muted);font-style:italic}\n\
footer{text-align:center;color:var(--muted);font-size:13px;\n\
  padding:24px;border-top:1px solid var(--border)}\n";

/// ANSI-shadow ASCII art of "SLIM", shown in the HTML report header.
const LOGO: &str = "\
███████╗██╗     ██╗███╗   ███╗\n\
██╔════╝██║     ██║████╗ ████║\n\
███████╗██║     ██║██╔████╔██║\n\
╚════██║██║     ██║██║╚██╔╝██║\n\
███████║███████╗██║██║ ╚═╝ ██║\n\
╚══════╝╚══════╝╚═╝╚═╝     ╚═╝";

fn severity_class(severity: audit::Severity) -> &'static str {
    match severity {
        audit::Severity::Unknown => "sev-unknown",
        audit::Severity::Low => "sev-low",
        audit::Severity::Medium => "sev-medium",
        audit::Severity::High => "sev-high",
        audit::Severity::Critical => "sev-critical",
    }
}

fn render_html(r: &Report) -> String {
    let mut out = String::new();
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    out.push_str(&format!("<title>{}</title>\n", html_escape(&r.title)));
    out.push_str("<style>\n");
    out.push_str(HTML_CSS);
    out.push_str("</style>\n</head>\n<body>\n");

    out.push_str("<header>\n<pre class=\"logo\">");
    out.push_str(LOGO);
    out.push_str("\n&gt;&gt;&gt;_  Slim WSL  /  by newnol</pre>\n");
    out.push_str(&format!("<h1>{}</h1>\n", html_escape(&r.title)));
    out.push_str(&format!(
        "<p class=\"muted\">Generated by slim {} · {}</p>\n",
        html_escape(&r.slim_version),
        html_escape(&r.generated)
    ));
    out.push_str("</header>\n<main>\n");

    // Summary cards.
    let crit_high = r.cve_critical_high();
    let (cve_num, cve_class, cve_sub) = match &r.cve {
        None => ("—".to_string(), "", "skipped (--no-cve)".to_string()),
        Some(cve) => {
            let class = if cve.errors > 0 {
                "warn"
            } else if crit_high > 0 {
                "bad"
            } else if cve.findings.is_empty() {
                "good"
            } else {
                "warn"
            };
            let sub = if cve.errors > 0 {
                format!("{} query error(s)", cve.errors)
            } else {
                format!("{crit_high} critical/high")
            };
            (cve.findings.len().to_string(), class, sub)
        }
    };
    let doctor_class = if r.doctor_ok() == r.doctor.len() {
        "good"
    } else {
        "bad"
    };
    let profiles_class = if r.profiles_ready() == r.profiles.len() {
        "good"
    } else {
        "warn"
    };
    out.push_str("<div class=\"cards\">\n");
    out.push_str(&format!(
        "<div class=\"card info\"><div class=\"num\">{}</div><div class=\"label\">Packages</div></div>\n",
        r.system.packages
    ));
    out.push_str(&format!(
        "<div class=\"card {profiles_class}\"><div class=\"num\">{}/{}</div><div class=\"label\">Profiles ready</div></div>\n",
        r.profiles_ready(),
        r.profiles.len()
    ));
    out.push_str(&format!(
        "<div class=\"card {cve_class}\"><div class=\"num\">{cve_num}</div><div class=\"label\">CVE findings</div><div class=\"sub\">{}</div></div>\n",
        html_escape(&cve_sub)
    ));
    out.push_str(&format!(
        "<div class=\"card {doctor_class}\"><div class=\"num\">{}/{}</div><div class=\"label\">Doctor checks</div></div>\n",
        r.doctor_ok(),
        r.doctor.len()
    ));
    out.push_str(&format!(
        "<div class=\"card info\"><div class=\"num\">{}</div><div class=\"label\">Snapshots</div></div>\n",
        r.snapshots.len()
    ));
    out.push_str("</div>\n");

    // System.
    out.push_str("<section>\n<h2>System</h2>\n<table>\n");
    let system_rows = [
        (
            "Edition",
            format!("Slim WSL {} ({})", r.system.version, r.system.edition),
        ),
        ("Base", r.system.base.clone()),
        ("Kernel", r.system.kernel.clone()),
        ("Architecture", r.system.arch.clone()),
        ("Packages installed", r.system.packages.to_string()),
    ];
    for (key, value) in system_rows {
        out.push_str(&format!(
            "<tr><th>{}</th><td class=\"mono\">{}</td></tr>\n",
            html_escape(key),
            html_escape(&value)
        ));
    }
    out.push_str("</table>\n</section>\n");

    // Packages by profile.
    out.push_str("<section>\n<h2>Packages by profile</h2>\n<table>\n");
    out.push_str("<tr><th>Profile</th><th>Origin</th><th>Installed</th><th>Missing</th></tr>\n");
    for p in &r.profiles {
        let origin = match &p.source {
            Some(src) => format!(
                "community: <span class=\"mono\">{}</span>",
                html_escape(src)
            ),
            None => "built-in".to_string(),
        };
        let missing = if p.missing.is_empty() {
            "—".to_string()
        } else {
            html_escape(&p.missing.join(", "))
        };
        out.push_str(&format!(
            "<tr><td class=\"mono\">{}</td><td>{}</td><td>{}/{}</td><td>{}</td></tr>\n",
            html_escape(&p.name),
            origin,
            p.installed.len(),
            p.installed.len() + p.missing.len(),
            missing
        ));
    }
    out.push_str("</table>\n");
    out.push_str(&format!(
        "<p class=\"muted\">Zellij: {}</p>\n</section>\n",
        html_escape(&r.zellij.status)
    ));

    // CVE scan.
    out.push_str("<section>\n<h2>CVE scan (OSV.dev)</h2>\n");
    match &r.cve {
        None => out.push_str("<p class=\"empty\">Skipped (--no-cve).</p>\n"),
        Some(cve) => {
            out.push_str(&format!(
                "<p class=\"muted\">Scanned {} installed packages ({} unique sources{}).</p>\n",
                cve.scanned,
                cve.unique_sources,
                if cve.errors > 0 {
                    format!(", {} query error(s) — scan incomplete", cve.errors)
                } else {
                    String::new()
                }
            ));
            if cve.findings.is_empty() {
                out.push_str("<p class=\"empty\">No vulnerabilities found.</p>\n");
            } else {
                out.push_str("<table>\n<tr><th>Severity</th><th>CVE</th><th>Package</th><th>Source</th><th>Version</th><th>Summary</th></tr>\n");
                for f in &cve.findings {
                    let class = severity_class(f.severity);
                    out.push_str(&format!(
                        "<tr class=\"{class}\"><td><span class=\"badge {class}\">{}</span></td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td></tr>\n",
                        f.severity.as_str(),
                        html_escape(&f.cve),
                        html_escape(&f.package),
                        html_escape(&f.source),
                        html_escape(&f.version),
                        html_escape(&f.summary)
                    ));
                }
                out.push_str("</table>\n");
                out.push_str(&format!(
                    "<p class=\"muted\">Totals: {} finding(s) — {} critical, {} high, {} medium, {} low, {} unknown.</p>\n",
                    cve.findings.len(),
                    count_severity(&cve.findings, audit::Severity::Critical),
                    count_severity(&cve.findings, audit::Severity::High),
                    count_severity(&cve.findings, audit::Severity::Medium),
                    count_severity(&cve.findings, audit::Severity::Low),
                    count_severity(&cve.findings, audit::Severity::Unknown)
                ));
            }
        }
    }
    out.push_str("</section>\n");

    // Doctor checks.
    out.push_str("<section>\n<h2>Doctor checks</h2>\n<ul class=\"checks\">\n");
    for d in &r.doctor {
        if d.ok {
            out.push_str(&format!("<li class=\"ok\">{}</li>\n", html_escape(&d.name)));
        } else {
            out.push_str(&format!(
                "<li class=\"fail\">{} <span class=\"hint\">— {}</span></li>\n",
                html_escape(&d.name),
                html_escape(&d.hint)
            ));
        }
    }
    out.push_str("</ul>\n</section>\n");

    // Snapshot history.
    out.push_str("<section>\n<h2>Snapshot history</h2>\n");
    if r.snapshots.is_empty() {
        out.push_str("<p class=\"empty\">No snapshots yet (saved automatically before package operations).</p>\n");
    } else {
        out.push_str("<table>\n<tr><th>Snapshot</th><th>slim</th><th>Trigger</th></tr>\n");
        for s in &r.snapshots {
            out.push_str(&format!(
                "<tr><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td></tr>\n",
                html_escape(&s.name),
                html_escape(&s.slim_version),
                html_escape(&s.trigger)
            ));
        }
        out.push_str("</table>\n");
    }
    out.push_str("</section>\n");

    // Community profiles.
    out.push_str("<section>\n<h2>Community profiles</h2>\n");
    let community = r.community();
    if community.is_empty() {
        out.push_str("<p class=\"empty\">No community profiles found.</p>\n");
    } else {
        out.push_str(
            "<table>\n<tr><th>Profile</th><th>Source</th><th>Packages</th><th>Status</th></tr>\n",
        );
        for p in community {
            let status = if p.missing.is_empty() {
                "ready".to_string()
            } else {
                format!("missing: {}", html_escape(&p.missing.join(", ")))
            };
            out.push_str(&format!(
                "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td></tr>\n",
                html_escape(&p.name),
                html_escape(p.source.as_deref().unwrap_or("?")),
                p.installed.len() + p.missing.len(),
                status
            ));
        }
        out.push_str("</table>\n");
    }
    out.push_str("</section>\n");

    out.push_str("</main>\n");
    out.push_str(&format!(
        "<footer>Generated by slim {} · {} · slim report</footer>\n",
        html_escape(&r.slim_version),
        html_escape(&r.generated)
    ));
    out.push_str("</body>\n</html>\n");
    out
}

// ---- JSON renderer (machine-readable) ----

fn render_json(r: &Report) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!("  \"title\": \"{}\",\n", json_escape(&r.title)));
    out.push_str(&format!(
        "  \"slim_version\": \"{}\",\n",
        json_escape(&r.slim_version)
    ));
    out.push_str(&format!(
        "  \"generated\": \"{}\",\n",
        json_escape(&r.generated)
    ));

    let s = &r.system;
    out.push_str("  \"system\": {\n");
    out.push_str(&format!(
        "    \"edition\": \"{}\",\n",
        json_escape(&s.edition)
    ));
    out.push_str(&format!(
        "    \"version\": \"{}\",\n",
        json_escape(&s.version)
    ));
    out.push_str(&format!("    \"base\": \"{}\",\n", json_escape(&s.base)));
    out.push_str(&format!(
        "    \"kernel\": \"{}\",\n",
        json_escape(&s.kernel)
    ));
    out.push_str(&format!("    \"arch\": \"{}\",\n", json_escape(&s.arch)));
    out.push_str(&format!("    \"packages\": {}\n", s.packages));
    out.push_str("  },\n");

    out.push_str("  \"profiles\": [");
    for (i, p) in r.profiles.iter().enumerate() {
        out.push_str(if i == 0 { "\n" } else { ",\n" });
        out.push_str("    {\n");
        out.push_str(&format!("      \"name\": \"{}\",\n", json_escape(&p.name)));
        out.push_str(&format!("      \"builtin\": {},\n", p.builtin));
        match &p.source {
            Some(src) => out.push_str(&format!("      \"source\": \"{}\",\n", json_escape(src))),
            None => out.push_str("      \"source\": null,\n"),
        }
        out.push_str(&format!(
            "      \"installed\": {},\n",
            json_string_array(&p.installed)
        ));
        out.push_str(&format!(
            "      \"missing\": {}\n",
            json_string_array(&p.missing)
        ));
        out.push_str("    }");
    }
    out.push_str(if r.profiles.is_empty() {
        "],\n"
    } else {
        "\n  ],\n"
    });

    out.push_str("  \"zellij\": {\n");
    out.push_str(&format!("    \"installed\": {},\n", r.zellij.installed));
    match &r.zellij.version {
        Some(v) => out.push_str(&format!("    \"version\": \"{}\",\n", json_escape(v))),
        None => out.push_str("    \"version\": null,\n"),
    }
    out.push_str(&format!(
        "    \"pinned\": \"{}\",\n",
        json_escape(&r.zellij.pinned)
    ));
    out.push_str(&format!(
        "    \"status\": \"{}\"\n",
        json_escape(&r.zellij.status)
    ));
    out.push_str("  },\n");

    out.push_str("  \"doctor\": [");
    for (i, d) in r.doctor.iter().enumerate() {
        out.push_str(if i == 0 { "\n" } else { ",\n" });
        out.push_str(&format!(
            "    {{\"name\": \"{}\", \"ok\": {}, \"hint\": \"{}\"}}",
            json_escape(&d.name),
            d.ok,
            json_escape(&d.hint)
        ));
    }
    out.push_str(if r.doctor.is_empty() {
        "],\n"
    } else {
        "\n  ],\n"
    });

    match &r.cve {
        None => out.push_str("  \"cve\": null,\n"),
        Some(cve) => {
            out.push_str("  \"cve\": {\n");
            out.push_str(&format!("    \"scanned\": {},\n", cve.scanned));
            out.push_str(&format!(
                "    \"unique_sources\": {},\n",
                cve.unique_sources
            ));
            out.push_str(&format!("    \"errors\": {},\n", cve.errors));
            out.push_str("    \"counts\": {\n");
            out.push_str(&format!(
                "      \"critical\": {},\n",
                count_severity(&cve.findings, audit::Severity::Critical)
            ));
            out.push_str(&format!(
                "      \"high\": {},\n",
                count_severity(&cve.findings, audit::Severity::High)
            ));
            out.push_str(&format!(
                "      \"medium\": {},\n",
                count_severity(&cve.findings, audit::Severity::Medium)
            ));
            out.push_str(&format!(
                "      \"low\": {},\n",
                count_severity(&cve.findings, audit::Severity::Low)
            ));
            out.push_str(&format!(
                "      \"unknown\": {}\n",
                count_severity(&cve.findings, audit::Severity::Unknown)
            ));
            out.push_str("    },\n");
            out.push_str("    \"findings\": [");
            for (i, f) in cve.findings.iter().enumerate() {
                out.push_str(if i == 0 { "\n" } else { ",\n" });
                out.push_str("      {\n");
                out.push_str(&format!(
                    "        \"package\": \"{}\",\n",
                    json_escape(&f.package)
                ));
                out.push_str(&format!(
                    "        \"source\": \"{}\",\n",
                    json_escape(&f.source)
                ));
                out.push_str(&format!(
                    "        \"version\": \"{}\",\n",
                    json_escape(&f.version)
                ));
                out.push_str(&format!("        \"id\": \"{}\",\n", json_escape(&f.id)));
                out.push_str(&format!("        \"cve\": \"{}\",\n", json_escape(&f.cve)));
                out.push_str(&format!(
                    "        \"severity\": \"{}\",\n",
                    f.severity.as_str()
                ));
                out.push_str(&format!(
                    "        \"summary\": \"{}\"\n",
                    json_escape(&f.summary)
                ));
                out.push_str("      }");
            }
            out.push_str(if cve.findings.is_empty() {
                "]\n"
            } else {
                "\n    ]\n"
            });
            out.push_str("  },\n");
        }
    }

    out.push_str("  \"snapshots\": [");
    for (i, snap) in r.snapshots.iter().enumerate() {
        out.push_str(if i == 0 { "\n" } else { ",\n" });
        out.push_str(&format!(
            "    {{\"name\": \"{}\", \"slim_version\": \"{}\", \"trigger\": \"{}\"}}",
            json_escape(&snap.name),
            json_escape(&snap.slim_version),
            json_escape(&snap.trigger)
        ));
    }
    out.push_str(if r.snapshots.is_empty() {
        "],\n"
    } else {
        "\n  ],\n"
    });

    let community = r.community();
    out.push_str("  \"community_profiles\": [");
    for (i, p) in community.iter().enumerate() {
        out.push_str(if i == 0 { "\n" } else { ",\n" });
        out.push_str(&format!(
            "    {{\"name\": \"{}\", \"source\": \"{}\", \"packages\": {}, \"installed\": {}, \"missing\": {}}}",
            json_escape(&p.name),
            json_escape(p.source.as_deref().unwrap_or("?")),
            p.installed.len() + p.missing.len(),
            p.installed.len(),
            p.missing.len()
        ));
    }
    out.push_str(if community.is_empty() {
        "],\n"
    } else {
        "\n  ],\n"
    });

    out.push_str("  \"summary\": {\n");
    out.push_str(&format!("    \"packages\": {},\n", r.system.packages));
    out.push_str(&format!(
        "    \"profiles_ready\": {},\n",
        r.profiles_ready()
    ));
    out.push_str(&format!("    \"profiles_total\": {},\n", r.profiles.len()));
    out.push_str(&format!("    \"cve_findings\": {},\n", r.cve_total()));
    out.push_str(&format!(
        "    \"cve_critical_high\": {},\n",
        r.cve_critical_high()
    ));
    out.push_str(&format!("    \"doctor_ok\": {},\n", r.doctor_ok()));
    out.push_str(&format!("    \"doctor_total\": {},\n", r.doctor.len()));
    out.push_str(&format!("    \"snapshots\": {}\n", r.snapshots.len()));
    out.push_str("  }\n}\n");
    out
}

// ---- Output target safety (same rules as `slim export`) ----

/// Refuses symlinks, non-regular files and (without --force) existing files.
/// Every existing parent must be a real directory, not a symlink. This runs
/// before data collection and again immediately before the atomic write.
fn check_output_target(path: &str, force: bool) -> Result<(), String> {
    let target = Path::new(path);
    if target.as_os_str().is_empty() {
        return Err("output path is empty".into());
    }
    match fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "{} is a symlink; refusing to write through it",
                    target.display()
                ));
            }
            if meta.is_dir() {
                return Err(format!("{} is a directory", target.display()));
            }
            if !meta.is_file() {
                return Err(format!("{} is not a regular file", target.display()));
            }
            if !force {
                return Err(format!(
                    "{} already exists; pass --force to overwrite",
                    target.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("cannot inspect {}: {e}", target.display())),
    }
    let parent = target
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    for ancestor in parent.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        let meta = fs::symlink_metadata(ancestor)
            .map_err(|e| format!("cannot access parent {}: {e}", ancestor.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing symlinked parent directory: {}",
                ancestor.display()
            ));
        }
        if !meta.is_dir() {
            return Err(format!("parent {} is not a directory", ancestor.display()));
        }
    }
    Ok(())
}

pub fn run(args: &[String]) -> Result<(), String> {
    let Some(opts) = parse_args(args)? else {
        println!("{HELP}");
        return Ok(());
    };
    let title = opts
        .title
        .clone()
        .unwrap_or_else(|| DEFAULT_TITLE.to_string());
    if !valid_title(&title) {
        return Err(format!("invalid report title: {title:?}"));
    }
    // Refuse destructive overwrites up front, before touching the system.
    if let Some(path) = &opts.output {
        check_output_target(path, opts.force)?;
    }
    let report = collect(title, opts.no_cve)?;
    let text = match opts.format {
        Format::Markdown => render_markdown(&report),
        Format::Html => render_html(&report),
        Format::Json => render_json(&report),
    };
    match &opts.output {
        None => print!("{text}"),
        Some(path) => {
            let target = Path::new(path);
            // Narrow the check/write race; rename itself never follows a
            // destination symlink and cannot truncate an existing inode.
            check_output_target(path, opts.force)?;
            crate::output::write_atomic(target, &text)?;
            println!(
                "wrote {} report to {}",
                opts.format.as_str(),
                target.display()
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "slim-report-{}-{tag}-{nanos}-{unique}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            TempDir(path)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn finding(
        severity: audit::Severity,
        package: &str,
        cve: &str,
        summary: &str,
    ) -> audit::Finding {
        audit::Finding {
            package: package.to_owned(),
            source: package.to_owned(),
            version: "1.0".to_owned(),
            id: format!("DEBIAN-{cve}"),
            cve: cve.to_owned(),
            severity,
            summary: summary.to_owned(),
        }
    }

    /// A fully synthetic report: no system access needed to test renderers.
    fn sample_report() -> Report {
        Report {
            title: "Test Report".to_string(),
            slim_version: "0.5.0".to_string(),
            generated: "2026-01-01 00:00:00 UTC".to_string(),
            system: info::SystemInfo {
                edition: "Core".to_string(),
                version: "0.5.0".to_string(),
                base: "Debian 13 (trixie)".to_string(),
                kernel: "5.15.167.4-microsoft-standard-WSL2".to_string(),
                arch: "amd64".to_string(),
                packages: 42,
            },
            profiles: vec![
                ProfileRow {
                    name: "git".to_string(),
                    builtin: true,
                    source: None,
                    installed: vec!["git".to_string(), "openssh-client".to_string()],
                    missing: vec![],
                },
                ProfileRow {
                    name: "my-stack".to_string(),
                    builtin: false,
                    source: Some("/home/user/.config/slim/profiles/my-stack.profile".to_string()),
                    installed: vec!["curl".to_string()],
                    missing: vec!["wget".to_string()],
                },
            ],
            zellij: ZellijRow {
                installed: true,
                version: Some("0.46.2".to_string()),
                pinned: "0.46.2".to_string(),
                status: "0.46.2 (pinned, up to date)".to_string(),
            },
            doctor: vec![
                DoctorRow {
                    name: "WSL kernel".to_string(),
                    ok: true,
                    hint: "Run inside WSL 2".to_string(),
                },
                DoctorRow {
                    name: "DNS configuration".to_string(),
                    ok: false,
                    hint: "Review /etc/resolv.conf and WSL DNS settings".to_string(),
                },
            ],
            snapshots: vec![SnapshotRow {
                name: "20251230-034900".to_string(),
                slim_version: "0.5.0".to_string(),
                trigger: "slim install git --apply".to_string(),
            }],
            cve: Some(CveData {
                scanned: 42,
                unique_sources: 40,
                errors: 0,
                findings: vec![
                    finding(
                        audit::Severity::Critical,
                        "libssl3t64",
                        "CVE-2024-0001",
                        "bad <bug> & \"features\"",
                    ),
                    finding(
                        audit::Severity::High,
                        "curl",
                        "CVE-2024-0002",
                        "pipe | inside",
                    ),
                    finding(
                        audit::Severity::Medium,
                        "git",
                        "CVE-2024-0003",
                        "medium one",
                    ),
                ],
            }),
        }
    }

    // ---- Argument parsing ----

    #[test]
    fn parse_args_defaults() {
        assert_eq!(
            parse_args(&args(&[])).unwrap(),
            Some(Options {
                format: Format::Markdown,
                output: None,
                title: None,
                no_cve: false,
                force: false,
            })
        );
    }

    #[test]
    fn parse_args_flags() {
        assert_eq!(
            parse_args(&args(&[
                "--format",
                "html",
                "--output",
                "/tmp/r.html",
                "--title",
                "Monthly",
                "--no-cve",
                "--force"
            ]))
            .unwrap(),
            Some(Options {
                format: Format::Html,
                output: Some("/tmp/r.html".to_string()),
                title: Some("Monthly".to_string()),
                no_cve: true,
                force: true,
            })
        );
        assert_eq!(
            parse_args(&args(&[
                "--format=json",
                "--output=/tmp/r.json",
                "--title=Q4"
            ]))
            .unwrap(),
            Some(Options {
                format: Format::Json,
                output: Some("/tmp/r.json".to_string()),
                title: Some("Q4".to_string()),
                no_cve: false,
                force: false,
            })
        );
        assert_eq!(parse_args(&args(&["--help"])).unwrap(), None);
        assert_eq!(parse_args(&args(&["-h"])).unwrap(), None);
    }

    #[test]
    fn parse_args_rejects_bad_input() {
        assert!(parse_args(&args(&["--format"])).is_err());
        assert!(parse_args(&args(&["--format", "pdf"])).is_err());
        assert!(parse_args(&args(&["--format="])).is_err());
        assert!(parse_args(&args(&["--output"])).is_err());
        assert!(parse_args(&args(&["--output="])).is_err());
        assert!(parse_args(&args(&["--output", "--no-cve"])).is_err());
        assert!(parse_args(&args(&["--title"])).is_err());
        assert!(parse_args(&args(&["--title="])).is_err());
        assert!(parse_args(&args(&["--bogus"])).is_err());
        assert!(parse_args(&args(&["extra"])).is_err());
    }

    #[test]
    fn format_names() {
        assert_eq!(Format::from_arg("markdown"), Some(Format::Markdown));
        assert_eq!(Format::from_arg("md"), Some(Format::Markdown));
        assert_eq!(Format::from_arg("HTML"), Some(Format::Html));
        assert_eq!(Format::from_arg("Json"), Some(Format::Json));
        assert_eq!(Format::from_arg("pdf"), None);
        assert_eq!(Format::from_arg(""), None);
        assert_eq!(Format::Markdown.as_str(), "markdown");
        assert_eq!(Format::Html.as_str(), "html");
        assert_eq!(Format::Json.as_str(), "json");
    }

    #[test]
    fn title_validation() {
        assert!(valid_title("Monthly Report"));
        assert!(valid_title("x"));
        assert!(!valid_title(""));
        assert!(!valid_title(&"x".repeat(MAX_TITLE_LEN + 1)));
        assert!(!valid_title("bad\ntitle"));
        assert!(!valid_title("tab\ttitle"));
    }

    // ---- Escaping ----

    #[test]
    fn escaping() {
        assert_eq!(json_escape("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
        assert_eq!(json_escape("\u{1}"), "\\u0001");
        assert_eq!(json_escape("héllo"), "héllo");
        assert_eq!(
            html_escape("<a href=\"x\">&'"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;"
        );
        assert_eq!(html_escape("plain"), "plain");
        assert_eq!(md_escape("a|b\nc"), "a\\|b c");
        assert_eq!(md_escape("<b>&`"), "&lt;b&gt;&amp;\\`");
        assert_eq!(md_escape("a\\b"), "a\\\\b");
        assert_eq!(
            json_string_array(&["a".to_string(), "b\"c".to_string()]),
            "[\"a\", \"b\\\"c\"]"
        );
        assert_eq!(json_string_array(&[]), "[]");
    }

    // ---- Timestamp ----

    #[test]
    fn utc_timestamps() {
        assert_eq!(format_utc(UNIX_EPOCH), "1970-01-01 00:00:00 UTC");
        // 2026-01-01 00:00:00 UTC
        assert_eq!(
            format_utc(UNIX_EPOCH + Duration::from_secs(1_767_225_600)),
            "2026-01-01 00:00:00 UTC"
        );
        // 2025-12-30 03:49:00 UTC (matches rollback's snapshot naming test vector)
        assert_eq!(
            format_utc(UNIX_EPOCH + Duration::from_secs(1_767_066_540)),
            "2025-12-30 03:49:00 UTC"
        );
        // Before the epoch clamps to the epoch rather than panicking.
        assert_eq!(
            format_utc(UNIX_EPOCH - Duration::from_secs(5)),
            "1970-01-01 00:00:00 UTC"
        );
    }

    // ---- Collection helpers ----

    #[test]
    fn split_installed_and_missing() {
        let installed = BTreeSet::from(["git".to_string(), "curl".to_string()]);
        let packages = vec!["git".to_string(), "wget".to_string(), "curl".to_string()];
        let (has, missing) = split_packages(&packages, &installed);
        assert_eq!(has, vec!["git".to_string(), "curl".to_string()]);
        assert_eq!(missing, vec!["wget".to_string()]);
        let (has, missing) = split_packages(&[], &installed);
        assert!(has.is_empty() && missing.is_empty());
    }

    #[test]
    fn severity_counting() {
        let findings = vec![
            finding(audit::Severity::Critical, "a", "CVE-2024-0001", "s"),
            finding(audit::Severity::High, "b", "CVE-2024-0002", "s"),
            finding(audit::Severity::High, "c", "CVE-2024-0003", "s"),
            finding(audit::Severity::Unknown, "d", "CVE-2024-0004", "s"),
        ];
        assert_eq!(count_severity(&findings, audit::Severity::Critical), 1);
        assert_eq!(count_severity(&findings, audit::Severity::High), 2);
        assert_eq!(count_severity(&findings, audit::Severity::Medium), 0);
        assert_eq!(count_severity(&findings, audit::Severity::Unknown), 1);
    }

    #[test]
    fn report_summary_helpers() {
        let r = sample_report();
        assert_eq!(r.profiles_ready(), 1);
        assert_eq!(r.doctor_ok(), 1);
        assert_eq!(r.cve_total(), 3);
        assert_eq!(r.cve_critical_high(), 2);
        assert_eq!(r.community().len(), 1);
        assert_eq!(r.community()[0].name, "my-stack");
        let mut no_cve = sample_report();
        no_cve.cve = None;
        assert_eq!(no_cve.cve_total(), 0);
        assert_eq!(no_cve.cve_critical_high(), 0);
    }

    // ---- Markdown rendering ----

    #[test]
    fn markdown_report_structure() {
        let md = render_markdown(&sample_report());
        assert!(md.starts_with("# Test Report\n"));
        assert!(md.contains("> Generated by slim 0.5.0 · 2026-01-01 00:00:00 UTC"));
        assert!(md.contains("## Summary"));
        assert!(md.contains("| 42 | 1/2 | 3 (2 crit/high) | 1/2 | 1 |"));
        assert!(md.contains("## System"));
        assert!(md.contains("| Base | Debian 13 (trixie) |"));
        assert!(md.contains("| Kernel | 5.15.167.4-microsoft-standard-WSL2 |"));
        assert!(md.contains("## Packages by profile"));
        assert!(md.contains("| git | built-in | 2/2 | — |"));
        assert!(md.contains(
            "| my-stack | community: /home/user/.config/slim/profiles/my-stack.profile | 1/2 | wget |"
        ));
        assert!(md.contains("Zellij: 0.46.2 (pinned, up to date)"));
        assert!(md.contains("## CVE scan (OSV.dev)"));
        assert!(md.contains("Scanned 42 installed packages (40 unique sources)."));
        assert!(md.contains("| CRITICAL | CVE-2024-0001 | libssl3t64 |"));
        assert!(
            md.contains("Totals: 3 finding(s) — 1 critical, 1 high, 1 medium, 0 low, 0 unknown.")
        );
        assert!(md.contains("## Doctor checks"));
        assert!(md.contains("- [x] WSL kernel"));
        assert!(
            md.contains("- [ ] DNS configuration — Review /etc/resolv.conf and WSL DNS settings")
        );
        assert!(md.contains("## Snapshot history"));
        assert!(md.contains("| 20251230-034900 | 0.5.0 | slim install git --apply |"));
        assert!(md.contains("## Community profiles"));
        assert!(md.contains(
            "| my-stack | /home/user/.config/slim/profiles/my-stack.profile | 2 | missing: wget |"
        ));
    }

    #[test]
    fn markdown_escapes_table_breakers() {
        let md = render_markdown(&sample_report());
        // A pipe inside a summary must not break the table row.
        assert!(md.contains("pipe \\| inside"));
        // Network-provided HTML is escaped rather than passed through.
        assert!(md.contains("bad &lt;bug&gt; &amp; \"features\""));
        assert!(!md.contains("bad <bug>"));
    }

    #[test]
    fn markdown_escapes_titles_and_former_code_spans() {
        let mut r = sample_report();
        r.title = "<img src=x> `title`".into();
        r.system.kernel = "kernel` | <script>".into();
        let md = render_markdown(&r);
        assert!(md.starts_with("# &lt;img src=x&gt; \\`title\\`\n"));
        assert!(md.contains("| Kernel | kernel\\` \\| &lt;script&gt; |"));
        assert!(!md.contains("<img src=x>"));
        assert!(!md.contains("<script>"));
    }

    #[test]
    fn markdown_no_cve_and_empty_sections() {
        let mut r = sample_report();
        r.cve = None;
        r.snapshots = vec![];
        r.profiles = vec![];
        r.doctor = vec![];
        let md = render_markdown(&r);
        assert!(md.contains("_Skipped (--no-cve)._"));
        assert!(md.contains("skipped (--no-cve)"));
        assert!(md.contains("No snapshots yet"));
        assert!(md.contains("No community profiles found."));
    }

    #[test]
    fn markdown_cve_errors_and_no_findings() {
        let mut r = sample_report();
        r.cve = Some(CveData {
            scanned: 10,
            unique_sources: 9,
            errors: 2,
            findings: vec![],
        });
        let md = render_markdown(&r);
        assert!(md.contains("**2 query error(s)** — scan incomplete"));
        assert!(md.contains("No vulnerabilities found."));
    }

    // ---- HTML rendering ----

    #[test]
    fn html_report_structure() {
        let html = render_html(&sample_report());
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("<html lang=\"en\">"));
        assert!(html.contains("<meta charset=\"utf-8\">"));
        assert!(html.contains("<style>"));
        assert!(html.contains(":root{"));
        assert!(html.contains("<title>Test Report</title>"));
        // ASCII logo header.
        assert!(html.contains("<pre class=\"logo\">"));
        assert!(html.contains("&gt;&gt;&gt;_  Slim WSL  /  by newnol"));
        assert!(html.contains("<h1>Test Report</h1>"));
        // Summary cards.
        assert!(html.contains("<div class=\"cards\">"));
        assert!(html.contains("<div class=\"num\">42</div><div class=\"label\">Packages</div>"));
        assert!(
            html.contains("<div class=\"num\">1/2</div><div class=\"label\">Profiles ready</div>")
        );
        assert!(html.contains("<div class=\"label\">CVE findings</div>"));
        assert!(html.contains("2 critical/high"));
        assert!(html.contains("<div class=\"label\">Snapshots</div>"));
        // Severity-colored CVE table.
        assert!(html.contains("<tr class=\"sev-critical\">"));
        assert!(html.contains("<span class=\"badge sev-critical\">CRITICAL</span>"));
        assert!(html.contains("<span class=\"badge sev-high\">HIGH</span>"));
        assert!(html.contains("<span class=\"badge sev-medium\">MEDIUM</span>"));
        // Doctor checks.
        assert!(html.contains("<li class=\"ok\">WSL kernel</li>"));
        assert!(html.contains("<li class=\"fail\">DNS configuration"));
        // Snapshots and community profiles.
        assert!(html.contains("20251230-034900"));
        assert!(html.contains("<h2>Community profiles</h2>"));
        assert!(html.contains("my-stack.profile"));
        // Footer with generation timestamp.
        assert!(html.contains(
            "<footer>Generated by slim 0.5.0 · 2026-01-01 00:00:00 UTC · slim report</footer>"
        ));
        assert!(html.ends_with("</body>\n</html>\n"));
    }

    #[test]
    fn html_escapes_dynamic_content() {
        let mut r = sample_report();
        r.title = "<script>alert(1)</script>".to_string();
        let html = render_html(&r);
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        // The CVE summary with markup is escaped too.
        assert!(html.contains("bad &lt;bug&gt; &amp; &quot;features&quot;"));
        assert!(!html.contains("bad <bug>"));
    }

    #[test]
    fn html_no_cve_and_empty_sections() {
        let mut r = sample_report();
        r.cve = None;
        r.snapshots = vec![];
        r.profiles = vec![];
        let html = render_html(&r);
        assert!(html.contains("<p class=\"empty\">Skipped (--no-cve).</p>"));
        assert!(html.contains("skipped (--no-cve)"));
        assert!(html.contains("No snapshots yet"));
        assert!(html.contains("No community profiles found."));
        // CVE card shows a dash rather than a bogus zero.
        assert!(html.contains("<div class=\"num\">—</div>"));
    }

    #[test]
    fn html_cve_error_state() {
        let mut r = sample_report();
        r.cve = Some(CveData {
            scanned: 10,
            unique_sources: 9,
            errors: 3,
            findings: vec![],
        });
        let html = render_html(&r);
        assert!(html.contains("3 query error(s) — scan incomplete"));
        assert!(html.contains("<p class=\"empty\">No vulnerabilities found.</p>"));
    }

    // ---- JSON rendering ----

    #[test]
    fn json_report_structure() {
        let json = render_json(&sample_report());
        assert!(json.starts_with("{\n"));
        assert!(json.ends_with("}\n"));
        assert!(json.contains("\"title\": \"Test Report\""));
        assert!(json.contains("\"slim_version\": \"0.5.0\""));
        assert!(json.contains("\"generated\": \"2026-01-01 00:00:00 UTC\""));
        assert!(json.contains("\"system\": {"));
        assert!(json.contains("\"edition\": \"Core\""));
        assert!(json.contains("\"base\": \"Debian 13 (trixie)\""));
        assert!(json.contains("\"packages\": 42"));
        assert!(json.contains("\"name\": \"git\""));
        assert!(json.contains("\"builtin\": true"));
        assert!(json.contains("\"source\": null"));
        assert!(json.contains("\"builtin\": false"));
        assert!(json.contains("\"installed\": [\"git\", \"openssh-client\"]"));
        assert!(json.contains("\"missing\": [\"wget\"]"));
        assert!(json.contains("\"zellij\": {"));
        assert!(json.contains("\"installed\": true"));
        assert!(json.contains("\"version\": \"0.46.2\""));
        assert!(json.contains("\"pinned\": \"0.46.2\""));
        assert!(json
            .contains("{\"name\": \"WSL kernel\", \"ok\": true, \"hint\": \"Run inside WSL 2\"}"));
        assert!(json.contains("{\"name\": \"DNS configuration\", \"ok\": false"));
        assert!(json.contains("\"cve\": {"));
        assert!(json.contains("\"scanned\": 42"));
        assert!(json.contains("\"unique_sources\": 40"));
        assert!(json.contains("\"errors\": 0"));
        assert!(json.contains("\"critical\": 1"));
        assert!(json.contains("\"high\": 1"));
        assert!(json.contains("\"medium\": 1"));
        assert!(json.contains("\"low\": 0"));
        assert!(json.contains("\"unknown\": 0"));
        assert!(json.contains("\"severity\": \"CRITICAL\""));
        assert!(json.contains("\"cve\": \"CVE-2024-0001\""));
        assert!(json.contains(
            "{\"name\": \"20251230-034900\", \"slim_version\": \"0.5.0\", \"trigger\": \"slim install git --apply\"}"
        ));
        assert!(json.contains("\"community_profiles\": ["));
        assert!(json.contains(
            "{\"name\": \"my-stack\", \"source\": \"/home/user/.config/slim/profiles/my-stack.profile\", \"packages\": 2, \"installed\": 1, \"missing\": 1}"
        ));
        assert!(json.contains("\"summary\": {"));
        assert!(json.contains("\"profiles_ready\": 1"));
        assert!(json.contains("\"profiles_total\": 2"));
        assert!(json.contains("\"cve_findings\": 3"));
        assert!(json.contains("\"cve_critical_high\": 2"));
        assert!(json.contains("\"doctor_ok\": 1"));
        assert!(json.contains("\"doctor_total\": 2"));
        assert!(json.contains("\"snapshots\": 1"));
        // Braces and brackets stay balanced.
        assert_eq!(json.matches('{').count(), json.matches('}').count());
        assert_eq!(json.matches('[').count(), json.matches(']').count());
    }

    #[test]
    fn json_escapes_and_null_cve() {
        let mut r = sample_report();
        r.title = "quote \" and \\ slash".to_string();
        r.cve = None;
        r.snapshots = vec![];
        r.profiles = vec![];
        r.doctor = vec![];
        let json = render_json(&r);
        assert!(json.contains("\"title\": \"quote \\\" and \\\\ slash\""));
        assert!(json.contains("\"cve\": null"));
        assert!(json.contains("\"profiles\": [],"));
        assert!(json.contains("\"doctor\": [],"));
        assert!(json.contains("\"snapshots\": [],"));
        assert!(json.contains("\"community_profiles\": [],"));
        assert!(json.contains("\"cve_findings\": 0"));
        assert_eq!(json.matches('{').count(), json.matches('}').count());
        assert_eq!(json.matches('[').count(), json.matches(']').count());
    }

    #[test]
    fn json_findings_round_trip_escaping() {
        let mut r = sample_report();
        r.cve = Some(CveData {
            scanned: 1,
            unique_sources: 1,
            errors: 0,
            findings: vec![finding(
                audit::Severity::Low,
                "p\"q",
                "CVE-2024-0009",
                "line1\nline2 \\ end",
            )],
        });
        let json = render_json(&r);
        assert!(json.contains("\"package\": \"p\\\"q\""));
        assert!(json.contains("\"summary\": \"line1\\nline2 \\\\ end\""));
        assert_eq!(json.matches('{').count(), json.matches('}').count());
        assert_eq!(json.matches('[').count(), json.matches(']').count());
    }

    // ---- Output target safety ----

    #[test]
    fn output_target_rules() {
        let tmp = TempDir::new("output");
        let new_file = tmp.path().join("report.md");
        assert!(check_output_target(new_file.to_str().unwrap(), false).is_ok());

        let existing = tmp.path().join("existing.md");
        fs::write(&existing, "old").unwrap();
        assert!(check_output_target(existing.to_str().unwrap(), false).is_err());
        assert!(check_output_target(existing.to_str().unwrap(), true).is_ok());

        let dir = tmp.path().join("dir");
        fs::create_dir_all(&dir).unwrap();
        assert!(check_output_target(dir.to_str().unwrap(), true).is_err());

        #[cfg(unix)]
        {
            let link = tmp.path().join("link.md");
            std::os::unix::fs::symlink(&existing, &link).unwrap();
            let err = check_output_target(link.to_str().unwrap(), true).unwrap_err();
            assert!(err.contains("symlink"), "{err}");

            let real_dir = tmp.path().join("real-dir");
            fs::create_dir(&real_dir).unwrap();
            let link_dir = tmp.path().join("link-dir");
            std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
            let through_parent = link_dir.join("report.md");
            let err = check_output_target(through_parent.to_str().unwrap(), false).unwrap_err();
            assert!(err.contains("symlink"), "{err}");
        }
    }

    #[test]
    fn severity_classes_cover_all_levels() {
        assert_eq!(severity_class(audit::Severity::Critical), "sev-critical");
        assert_eq!(severity_class(audit::Severity::High), "sev-high");
        assert_eq!(severity_class(audit::Severity::Medium), "sev-medium");
        assert_eq!(severity_class(audit::Severity::Low), "sev-low");
        assert_eq!(severity_class(audit::Severity::Unknown), "sev-unknown");
    }
}
