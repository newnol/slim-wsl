//! `slim audit [--json] [--severity <level>]` — runtime CVE scan of installed packages.
//!
//! Read-only: lists installed packages via dpkg-query (same pattern as
//! `profiles::installed()`, extended with ${Version}), maps each binary package
//! to its source package by scraping packages.debian.org, then queries the
//! OSV.dev API for vulnerabilities affecting the installed version. All HTTP
//! goes through curl (absolute path, no shell, https only, cf. zellij.rs) and
//! is rate-limited to one request per 300 ms; source mappings and OSV responses
//! are cached in-memory for the duration of the run.
//!
//! Severity is derived from the CVSS vector's impact metrics (C/I/A):
//! C:H + I:H + A:H = CRITICAL, any H = HIGH, any L = MEDIUM, otherwise LOW
//! (UNKNOWN when an entry carries no usable vector).
//!
//! Exit status: `Err` (exit 1) when any discovered vulnerability is CRITICAL
//! or HIGH, `Ok` (exit 0) otherwise. `--severity` only filters what is printed.

use std::collections::{BTreeSet, HashMap};
use std::process::Command;
use std::time::{Duration, Instant};

const HELP: &str = "usage: slim audit [--json] [--severity <level>]\n\
     Scan installed Debian packages against the OSV.dev CVE database.\n\
     Levels: critical high medium low all (default: high).\n\
     Exit code is 1 when any CRITICAL or HIGH vulnerability is found.";

const OSV_QUERY_URL: &str = "https://api.osv.dev/v1/query";
const DEBIAN_PACKAGES_URL: &str = "https://packages.debian.org/trixie";
const RATE_LIMIT: Duration = Duration::from_millis(300);
const CURL_MAX_TIME: &str = "30";
const SUMMARY_MAX: usize = 160;

/// Vulnerability severity, declared in ascending order so `>=` means
/// "at least as severe as". `pub(crate)` so `slim report` (report.rs) can
/// reuse the scan results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Severity {
    Unknown,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Severity::Unknown => "UNKNOWN",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }

    /// Parses a `--severity` level; "all" lowers the threshold so that even
    /// unscored (UNKNOWN) entries are reported.
    fn from_level(level: &str) -> Option<Severity> {
        match level.to_ascii_lowercase().as_str() {
            "critical" => Some(Severity::Critical),
            "high" => Some(Severity::High),
            "medium" => Some(Severity::Medium),
            "low" => Some(Severity::Low),
            "all" => Some(Severity::Unknown),
            _ => None,
        }
    }
}

/// Maps a CVSS vector (e.g. "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
/// to a severity using only the impact metrics C/I/A: all three H -> CRITICAL,
/// any H -> HIGH, any L -> MEDIUM, metrics present but no H/L -> LOW.
/// Returns UNKNOWN when the string carries no C/I/A metrics at all.
/// Supports both CVSS v3 (C/I/A) and v4 (VC/VI/VA/SC/SI/SA) metric names.
fn severity_from_cvss(vector: &str) -> Severity {
    let (mut c, mut i, mut a) = (None, None, None);
    for part in vector.split('/') {
        let Some((key, value)) = part.split_once(':') else {
            continue;
        };
        match key {
            // CVSS v3 base metrics
            "C" => c = Some(value),
            "I" => i = Some(value),
            "A" => a = Some(value),
            // CVSS v4 vuln response metrics (VC/VI/VA) — treat as C/I/A
            "VC" => c = Some(value),
            "VI" => i = Some(value),
            "VA" => a = Some(value),
            // CVSS v4 subsequent system metrics (SC/SI/SA) — also count as impact
            "SC" => {
                if c.is_none() {
                    c = Some(value);
                }
            }
            "SI" => {
                if i.is_none() {
                    i = Some(value);
                }
            }
            "SA" => {
                if a.is_none() {
                    a = Some(value);
                }
            }
            _ => {}
        }
    }
    let impacts = [c, i, a];
    if impacts.iter().all(|v| *v == Some("H")) {
        Severity::Critical
    } else if impacts.iter().any(|v| *v == Some("H")) {
        Severity::High
    } else if impacts.iter().any(|v| *v == Some("L")) {
        Severity::Medium
    } else if impacts.iter().any(|v| v.is_some()) {
        Severity::Low
    } else {
        Severity::Unknown
    }
}

#[derive(Debug, Clone, PartialEq)]
struct InstalledPkg {
    name: String,
    version: String,
}

/// A vulnerability as reported by OSV, independent of any binary package.
#[derive(Debug, Clone, PartialEq)]
struct Vuln {
    id: String,
    cve: String,
    severity: Severity,
    summary: String,
}

/// A vulnerability attached to one installed binary package.
/// `pub(crate)` so `slim report` (report.rs) can reuse the scan results.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Finding {
    pub(crate) package: String,
    pub(crate) source: String,
    pub(crate) version: String,
    pub(crate) id: String,
    pub(crate) cve: String,
    pub(crate) severity: Severity,
    pub(crate) summary: String,
}

/// Outcome of a full CVE scan of all installed packages, shared with
/// `slim report` (report.rs). `findings` is sorted by severity (desc),
/// then package, then CVE — same order `slim audit` prints.
#[derive(Debug)]
pub(crate) struct Scan {
    /// Installed packages that were scanned.
    pub(crate) total: usize,
    /// Unique source packages behind the scanned binary packages.
    pub(crate) unique_sources: usize,
    /// OSV queries that failed (the scan is incomplete when > 0).
    pub(crate) failed: usize,
    /// All findings, unfiltered by severity.
    pub(crate) findings: Vec<Finding>,
}

#[derive(Debug, PartialEq)]
struct Options {
    json: bool,
    severity: Severity,
}

/// Splits argv into options; `Ok(None)` means help was requested.
fn parse_args(args: &[String]) -> Result<Option<Options>, String> {
    let mut opts = Options {
        json: false,
        severity: Severity::High,
    };
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" => opts.json = true,
            "--severity" => {
                let level = iter.next().ok_or("missing value for --severity")?;
                opts.severity = Severity::from_level(level).ok_or_else(|| {
                    format!(
                        "unknown severity level: {level:?} (expected critical|high|medium|low|all)"
                    )
                })?;
            }
            "-h" | "--help" => return Ok(None),
            flag if flag.starts_with("--severity=") => {
                let level = &flag["--severity=".len()..];
                opts.severity = Severity::from_level(level).ok_or_else(|| {
                    format!(
                        "unknown severity level: {level:?} (expected critical|high|medium|low|all)"
                    )
                })?;
            }
            flag if flag.starts_with('-') => return Err(format!("unknown flag: {flag}")),
            other => return Err(format!("unexpected argument: {other:?}")),
        }
    }
    Ok(Some(opts))
}

/// Installed packages (name + version) via the same dpkg-query pattern as
/// `profiles::installed()`, extended with the ${Version} field.
fn installed_packages() -> Result<Vec<InstalledPkg>, String> {
    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        _ => return Err("Unsupported architecture".into()),
    };
    let out = Command::new("/usr/bin/dpkg-query")
        .args([
            "-W",
            "-f=${Package}\\t${Architecture}\\t${Status}\\t${Version}\\n",
        ])
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err("Could not read dpkg database".into());
    }
    Ok(parse_installed(&String::from_utf8_lossy(&out.stdout), arch))
}

fn parse_installed(text: &str, arch: &str) -> Vec<InstalledPkg> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split('\t');
            let name = fields.next()?;
            let platform = fields.next()?;
            let status = fields.next()?;
            let version = fields.next().unwrap_or("");
            ((platform == arch || platform == "all") && status.ends_with(" ok installed")).then(
                || InstalledPkg {
                    name: name.to_owned(),
                    version: version.to_owned(),
                },
            )
        })
        .collect()
}

/// Debian package names are alphanumerics plus '+' '-' '.'; anything else is
/// rejected before it can reach a URL or a JSON body.
fn valid_pkg_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// Spaces outbound requests at a fixed minimum interval (OSV.dev policy:
/// at most one request per 300 ms).
struct RateLimiter {
    last: Option<Instant>,
    interval: Duration,
}

impl RateLimiter {
    fn new(interval: Duration) -> Self {
        Self {
            last: None,
            interval,
        }
    }

    fn throttle(&mut self) {
        if let Some(last) = self.last {
            let elapsed = last.elapsed();
            if elapsed < self.interval {
                std::thread::sleep(self.interval - elapsed);
            }
        }
        self.last = Some(Instant::now());
    }
}

/// Runs curl with the project-standard flags (cf. zellij.rs): absolute path,
/// no .curlrc, fail on HTTP errors, https only, bounded retries and time.
fn curl(extra: &[&str]) -> Result<String, String> {
    let out = Command::new("/usr/bin/curl")
        .args([
            "-q",
            "-sS",
            "-fL",
            "--proto",
            "=https",
            "--retry",
            "2",
            "--max-time",
            CURL_MAX_TIME,
        ])
        .args(extra)
        .output()
        .map_err(|e| format!("cannot run curl: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("curl failed ({}): {}", out.status, stderr.trim()));
    }
    String::from_utf8(out.stdout).map_err(|e| format!("curl output is not UTF-8: {e}"))
}

fn http_get(url: &str, limiter: &mut RateLimiter) -> Result<String, String> {
    limiter.throttle();
    curl(&[url])
}

fn http_post_json(url: &str, body: &str, limiter: &mut RateLimiter) -> Result<String, String> {
    limiter.throttle();
    curl(&[
        "-X",
        "POST",
        "-H",
        "Content-Type: application/json",
        "-d",
        body,
        url,
    ])
}

/// Extracts the source package name from a packages.debian.org page: the
/// `id="psource"` div links to `/source/<suite>/<name>`. Returns None when
/// the marker is absent (unknown package) or the name is malformed.
fn parse_source_package(html: &str) -> Option<String> {
    let after_marker = html.split("id=\"psource\"").nth(1)?;
    let after_href = after_marker.split("href=\"/source/").nth(1)?;
    let after_suite = after_href.split_once('/')?.1;
    let name = after_suite.split('"').next()?;
    valid_pkg_name(name).then(|| name.to_owned())
}

/// Maps a binary package to its source package via packages.debian.org,
/// cached in-memory for the run; falls back to the binary name itself when
/// the lookup fails (most packages are their own source).
fn resolve_source(
    pkg: &str,
    cache: &mut HashMap<String, String>,
    limiter: &mut RateLimiter,
) -> String {
    if let Some(source) = cache.get(pkg) {
        return source.clone();
    }
    let url = format!("{DEBIAN_PACKAGES_URL}/{pkg}");
    let source = match http_get(&url, limiter) {
        Ok(html) => parse_source_package(&html).unwrap_or_else(|| pkg.to_owned()),
        Err(e) => {
            eprintln!(
                "slim: warning: source lookup failed for {pkg} ({e}); assuming source = {pkg}"
            );
            pkg.to_owned()
        }
    };
    cache.insert(pkg.to_owned(), source.clone());
    source
}

fn osv_query_body(source: &str, version: &str) -> String {
    format!(
        "{{\"package\":{{\"name\":\"{}\",\"ecosystem\":\"Debian\"}},\"version\":\"{}\"}}",
        json_escape(source),
        json_escape(version)
    )
}

fn query_osv(source: &str, version: &str, limiter: &mut RateLimiter) -> Result<Vec<Vuln>, String> {
    let body = osv_query_body(source, version);
    let text = http_post_json(OSV_QUERY_URL, &body, limiter)?;
    parse_osv_vulns(&text)
}

/// Selects the CVSS vector of an OSV entry, preferring CVSS_V3 scores.
fn pick_cvss_vector(v: &Json) -> Option<&str> {
    let arr = v.get("severity")?.as_arr()?;
    arr.iter()
        .find(|e| e.get("type").and_then(Json::as_str) == Some("CVSS_V3"))
        .or_else(|| {
            arr.iter()
                .find(|e| e.get("score").and_then(Json::as_str).is_some())
        })
        .and_then(|e| e.get("score").and_then(Json::as_str))
}

/// Parses an OSV /v1/query response into the vulnerability fields slim needs.
fn parse_osv_vulns(text: &str) -> Result<Vec<Vuln>, String> {
    let root = parse_json(text)?;
    let mut out = Vec::new();
    let Some(vulns) = root.get("vulns").and_then(Json::as_arr) else {
        return Ok(out);
    };
    for v in vulns {
        let Some(id) = v.get("id").and_then(Json::as_str) else {
            continue;
        };
        let cve = ["aliases", "upstream"]
            .iter()
            .filter_map(|key| v.get(key))
            .filter_map(Json::as_arr)
            .flatten()
            .filter_map(Json::as_str)
            .find(|s| s.starts_with("CVE-"))
            .map(str::to_owned)
            .or_else(|| cve_from_id(id))
            .unwrap_or_else(|| id.to_owned());
        let severity = pick_cvss_vector(v)
            .map(severity_from_cvss)
            .unwrap_or(Severity::Unknown);
        let summary = v
            .get("summary")
            .and_then(Json::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .or_else(|| v.get("details").and_then(Json::as_str).map(summarize))
            .unwrap_or_default();
        out.push(Vuln {
            id: id.to_owned(),
            cve,
            severity,
            summary,
        });
    }
    Ok(out)
}

/// Finds a CVE id inside an OSV id such as "DEBIAN-CVE-2023-5363".
fn cve_from_id(id: &str) -> Option<String> {
    let start = id.find("CVE-")?;
    let rest = &id[start..];
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .unwrap_or(rest.len());
    Some(rest[..end].to_owned())
}

/// First line of a long advisory, whitespace-collapsed and truncated.
fn summarize(details: &str) -> String {
    let first = details.lines().next().unwrap_or("");
    let collapsed = first.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() > SUMMARY_MAX {
        let cut: String = collapsed.chars().take(SUMMARY_MAX).collect();
        format!("{}…", cut.trim_end())
    } else {
        collapsed
    }
}

fn filter_by_severity(findings: &[Finding], min: Severity) -> Vec<Finding> {
    findings
        .iter()
        .filter(|f| f.severity >= min)
        .cloned()
        .collect()
}

fn count_critical_high(findings: &[Finding]) -> usize {
    findings
        .iter()
        .filter(|f| f.severity >= Severity::High)
        .count()
}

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

fn print_text_report(
    total: usize,
    unique_sources: usize,
    failed: usize,
    opts: &Options,
    reported: &[Finding],
    total_found: usize,
    critical_high: usize,
) {
    println!(">>>_ Slim audit  /  by newnol\n");
    let failures = if failed > 0 {
        format!("; {failed} OSV query failure(s)")
    } else {
        String::new()
    };
    println!(
        "Scanned {total} installed packages ({unique_sources} unique sources{failures}) against OSV.dev.\n"
    );
    if reported.is_empty() {
        println!("No findings at severity >= {}.", opts.severity.as_str());
        if total_found > 0 {
            println!(
                "({total_found} lower-severity finding(s) hidden; show them with --severity low or --severity all)"
            );
        }
    } else {
        println!(
            "Findings at severity >= {} ({}):",
            opts.severity.as_str(),
            reported.len()
        );
        for f in reported {
            println!(
                "  {:8} {:15} {} ({} {})",
                f.severity.as_str(),
                f.cve,
                f.package,
                f.source,
                f.version
            );
            if !f.summary.is_empty() {
                println!("           {}", f.summary);
            }
        }
    }
    println!();
    println!("Discovered {total_found} finding(s) overall, {critical_high} at CRITICAL/HIGH.");
    if critical_high > 0 {
        println!("Result: VULNERABLE (exit 1)");
    } else {
        println!("Result: no CRITICAL/HIGH vulnerabilities (exit 0)");
    }
}

fn json_report(
    total: usize,
    unique_sources: usize,
    failed: usize,
    opts: &Options,
    reported: &[Finding],
    total_found: usize,
    critical_high: usize,
) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!("  \"scanned\": {total},\n"));
    out.push_str(&format!("  \"unique_sources\": {unique_sources},\n"));
    out.push_str(&format!("  \"errors\": {failed},\n"));
    out.push_str(&format!(
        "  \"severity_filter\": \"{}\",\n",
        opts.severity.as_str()
    ));
    out.push_str(&format!("  \"total_found\": {total_found},\n"));
    out.push_str(&format!("  \"critical_high_found\": {critical_high},\n"));
    out.push_str("  \"findings\": [");
    for (i, f) in reported.iter().enumerate() {
        out.push_str(if i == 0 { "\n" } else { ",\n" });
        out.push_str("    {\n");
        out.push_str(&format!(
            "      \"package\": \"{}\",\n",
            json_escape(&f.package)
        ));
        out.push_str(&format!(
            "      \"source\": \"{}\",\n",
            json_escape(&f.source)
        ));
        out.push_str(&format!(
            "      \"version\": \"{}\",\n",
            json_escape(&f.version)
        ));
        out.push_str(&format!("      \"id\": \"{}\",\n", json_escape(&f.id)));
        out.push_str(&format!("      \"cve\": \"{}\",\n", json_escape(&f.cve)));
        out.push_str(&format!(
            "      \"severity\": \"{}\",\n",
            f.severity.as_str()
        ));
        out.push_str(&format!(
            "      \"summary\": \"{}\"\n",
            json_escape(&f.summary)
        ));
        out.push_str("    }");
    }
    if reported.is_empty() {
        out.push_str("]\n}\n");
    } else {
        out.push_str("\n  ]\n}\n");
    }
    out
}

/// Runs the full CVE scan (dpkg-query + packages.debian.org + OSV.dev) and
/// returns the raw, unfiltered results. Shared with `slim report`
/// (report.rs); `run` below adds argument parsing, severity filtering,
/// printing and the exit code. Progress goes to stderr so callers can
/// capture or redirect stdout cleanly.
pub(crate) fn scan() -> Result<Scan, String> {
    let pkgs = installed_packages()?;
    let mut limiter = RateLimiter::new(RATE_LIMIT);
    let mut source_cache: HashMap<String, String> = HashMap::new();
    let mut osv_cache: HashMap<(String, String), Vec<Vuln>> = HashMap::new();
    let mut findings: Vec<Finding> = Vec::new();
    let mut failed = 0usize;
    let total = pkgs.len();

    for (i, pkg) in pkgs.iter().enumerate() {
        eprintln!(
            "slim: audit [{}/{total}] {} {}",
            i + 1,
            pkg.name,
            pkg.version
        );
        if !valid_pkg_name(&pkg.name) {
            eprintln!(
                "slim: warning: skipping package with invalid name {:?}",
                pkg.name
            );
            continue;
        }
        let source = resolve_source(&pkg.name, &mut source_cache, &mut limiter);
        let key = (source.clone(), pkg.version.clone());
        if !osv_cache.contains_key(&key) {
            match query_osv(&source, &pkg.version, &mut limiter) {
                Ok(vulns) => {
                    osv_cache.insert(key.clone(), vulns);
                }
                Err(e) => {
                    failed += 1;
                    eprintln!(
                        "slim: warning: OSV query failed for {source} {} ({e})",
                        pkg.version
                    );
                    osv_cache.insert(key.clone(), Vec::new());
                }
            }
        }
        for v in osv_cache.get(&key).into_iter().flatten() {
            findings.push(Finding {
                package: pkg.name.clone(),
                source: source.clone(),
                version: pkg.version.clone(),
                id: v.id.clone(),
                cve: v.cve.clone(),
                severity: v.severity,
                summary: v.summary.clone(),
            });
        }
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.package.cmp(&b.package))
            .then_with(|| a.cve.cmp(&b.cve))
    });
    let unique_sources = source_cache.values().collect::<BTreeSet<_>>().len();
    Ok(Scan {
        total,
        unique_sources,
        failed,
        findings,
    })
}

pub fn run(args: &[String]) -> Result<(), String> {
    let Some(opts) = parse_args(args)? else {
        println!("{HELP}");
        return Ok(());
    };
    let Scan {
        total,
        unique_sources,
        failed,
        findings,
    } = scan()?;
    let reported = filter_by_severity(&findings, opts.severity);
    let critical_high = count_critical_high(&findings);

    if opts.json {
        print!(
            "{}",
            json_report(
                total,
                unique_sources,
                failed,
                &opts,
                &reported,
                findings.len(),
                critical_high,
            )
        );
    } else {
        print_text_report(
            total,
            unique_sources,
            failed,
            &opts,
            &reported,
            findings.len(),
            critical_high,
        );
    }

    // Fail closed: if any OSV query failed, the scan is incomplete.
    // Exit non-zero so CI gates don't get a false clean bill of health.
    if failed > 0 {
        return Err(format!(
            "{failed} OSV query failure(s) — scan incomplete, cannot confirm safety"
        ));
    }

    if critical_high > 0 {
        Err(format!(
            "{critical_high} CRITICAL/HIGH vulnerabilit{} found",
            if critical_high == 1 { "y" } else { "ies" }
        ))
    } else {
        Ok(())
    }
}

/// Minimal JSON value (std-only: slim has no external dependencies).
#[derive(Debug, Clone, PartialEq)]
#[allow(dead_code)] // Bool/Num payloads are parsed for completeness but never read
enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(items) => Some(items),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(text: &'a str) -> Result<Json, String> {
        let mut p = Self {
            bytes: text.as_bytes(),
            pos: 0,
        };
        let value = p.value()?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err(format!("trailing data at byte {}", p.pos));
        }
        Ok(value)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn value(&mut self) -> Result<Json, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => self.string().map(Json::Str),
            Some(b't') => self.literal("true", Json::Bool(true)),
            Some(b'f') => self.literal("false", Json::Bool(false)),
            Some(b'n') => self.literal("null", Json::Null),
            Some(c) if c == b'-' || c.is_ascii_digit() => self.number(),
            _ => Err(format!("unexpected input at byte {}", self.pos)),
        }
    }

    fn literal(&mut self, word: &str, value: Json) -> Result<Json, String> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(format!("invalid literal at byte {}", self.pos))
        }
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() || matches!(c, b'-' | b'+' | b'.' | b'e' | b'E') {
                self.pos += 1;
            } else {
                break;
            }
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|e| e.to_string())?;
        text.parse::<f64>()
            .map(Json::Num)
            .map_err(|e| format!("invalid number at byte {start}: {e}"))
    }

    fn string(&mut self) -> Result<String, String> {
        self.pos += 1; // opening quote
        let mut out = String::new();
        loop {
            let byte = self.peek().ok_or("unterminated string")?;
            self.pos += 1;
            match byte {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.peek().ok_or("unterminated escape")?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => out.push(self.unicode_escape()?),
                        _ => return Err(format!("invalid escape at byte {}", self.pos)),
                    }
                }
                0x00..=0x7f => out.push(byte as char),
                _ => {
                    // Multibyte UTF-8: the input is a valid &str, so the whole
                    // sequence is present; decode it as a slice.
                    let len = match byte {
                        0xc0..=0xdf => 2,
                        0xe0..=0xef => 3,
                        _ => 4,
                    };
                    let start = self.pos - 1;
                    let end = start + len;
                    let slice = self.bytes.get(start..end).ok_or("truncated UTF-8")?;
                    let s = std::str::from_utf8(slice).map_err(|e| e.to_string())?;
                    out.push_str(s);
                    self.pos = end;
                }
            }
        }
    }

    fn unicode_escape(&mut self) -> Result<char, String> {
        let high = self.hex4()?;
        if (0xd800..0xdc00).contains(&high) {
            // Surrogate pair: expect a following \uXXXX low surrogate.
            if self.peek() == Some(b'\\') && self.bytes.get(self.pos + 1) == Some(&b'u') {
                self.pos += 2;
                let low = self.hex4()?;
                if (0xdc00..0xe000).contains(&low) {
                    let cp = 0x10000 + ((high - 0xd800) << 10) + (low - 0xdc00);
                    return Ok(char::from_u32(cp).unwrap_or('\u{fffd}'));
                }
            }
            return Ok('\u{fffd}');
        }
        Ok(char::from_u32(high).unwrap_or('\u{fffd}'))
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or("truncated \\u escape")?;
        let text = std::str::from_utf8(slice).map_err(|e| e.to_string())?;
        let value =
            u32::from_str_radix(text, 16).map_err(|e| format!("invalid \\u escape: {e}"))?;
        self.pos += 4;
        Ok(value)
    }

    fn array(&mut self) -> Result<Json, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Json::Arr(items));
        }
        loop {
            items.push(self.value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                _ => return Err(format!("expected ',' or ']' at byte {}", self.pos)),
            }
        }
    }

    fn object(&mut self) -> Result<Json, String> {
        self.pos += 1; // '{'
        let mut pairs = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Json::Obj(pairs));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!("expected object key at byte {}", self.pos));
            }
            let key = self.string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' at byte {}", self.pos));
            }
            self.pos += 1;
            let value = self.value()?;
            pairs.push((key, value));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Json::Obj(pairs));
                }
                _ => return Err(format!("expected ',' or '}}' at byte {}", self.pos)),
            }
        }
    }
}

fn parse_json(text: &str) -> Result<Json, String> {
    JsonParser::parse(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn finding(severity: Severity, package: &str, cve: &str) -> Finding {
        Finding {
            package: package.to_owned(),
            source: package.to_owned(),
            version: "1.0".to_owned(),
            id: format!("DEBIAN-{cve}"),
            cve: cve.to_owned(),
            severity,
            summary: "summary".to_owned(),
        }
    }

    // ---- CVSS parsing (requirement: C:H/I:H/A:H = CRITICAL, any H = HIGH, any L = MEDIUM) ----

    #[test]
    fn cvss_all_impacts_high_is_critical() {
        assert_eq!(
            severity_from_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            Severity::Critical
        );
        assert_eq!(
            severity_from_cvss("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"),
            Severity::Critical
        );
    }

    #[test]
    fn cvss_any_impact_high_is_high() {
        for vector in [
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:H",
            "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        ] {
            assert_eq!(severity_from_cvss(vector), Severity::High, "{vector}");
        }
    }

    #[test]
    fn cvss_any_impact_low_is_medium() {
        for vector in [
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L",
        ] {
            assert_eq!(severity_from_cvss(vector), Severity::Medium, "{vector}");
        }
    }

    #[test]
    fn cvss_no_impact_is_low() {
        assert_eq!(
            severity_from_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
            Severity::Low
        );
    }

    #[test]
    fn cvss_ignores_non_impact_metrics() {
        // AC:H and PR:H must not raise severity; only C/I/A count.
        assert_eq!(
            severity_from_cvss("CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:C/C:N/I:N/A:N"),
            Severity::Low
        );
        assert_eq!(
            severity_from_cvss("CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N"),
            Severity::Medium
        );
    }

    #[test]
    fn cvss_unparseable_is_unknown() {
        assert_eq!(severity_from_cvss(""), Severity::Unknown);
        assert_eq!(severity_from_cvss("garbage"), Severity::Unknown);
        assert_eq!(severity_from_cvss("7.5"), Severity::Unknown);
        assert_eq!(
            severity_from_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U"),
            Severity::Unknown
        );
    }

    #[test]
    fn cvss_v2_partial_impact_maps_to_low() {
        // CVSS v2 uses P/C values; without H/L the rule yields LOW (documented).
        assert_eq!(
            severity_from_cvss("AV:N/AC:L/Au:N/C:P/I:P/A:P"),
            Severity::Low
        );
    }

    // ---- Severity levels and filtering ----

    #[test]
    fn severity_ordering() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Medium > Severity::Low);
        assert!(Severity::Low > Severity::Unknown);
    }

    #[test]
    fn severity_from_level() {
        assert_eq!(Severity::from_level("critical"), Some(Severity::Critical));
        assert_eq!(Severity::from_level("HIGH"), Some(Severity::High));
        assert_eq!(Severity::from_level("Medium"), Some(Severity::Medium));
        assert_eq!(Severity::from_level("low"), Some(Severity::Low));
        assert_eq!(Severity::from_level("all"), Some(Severity::Unknown));
        assert_eq!(Severity::from_level("bogus"), None);
        assert_eq!(Severity::from_level(""), None);
    }

    #[test]
    fn severity_filter_thresholds() {
        let findings = vec![
            finding(Severity::Critical, "a", "CVE-2024-0001"),
            finding(Severity::High, "b", "CVE-2024-0002"),
            finding(Severity::Medium, "c", "CVE-2024-0003"),
            finding(Severity::Low, "d", "CVE-2024-0004"),
            finding(Severity::Unknown, "e", "CVE-2024-0005"),
        ];
        assert_eq!(filter_by_severity(&findings, Severity::Critical).len(), 1);
        assert_eq!(filter_by_severity(&findings, Severity::High).len(), 2);
        assert_eq!(filter_by_severity(&findings, Severity::Medium).len(), 3);
        assert_eq!(filter_by_severity(&findings, Severity::Low).len(), 4);
        assert_eq!(filter_by_severity(&findings, Severity::Unknown).len(), 5);
        assert_eq!(count_critical_high(&findings), 2);
        assert_eq!(count_critical_high(&findings[2..]), 0);
    }

    #[test]
    fn default_severity_is_high() {
        let opts = parse_args(&args(&[])).unwrap().unwrap();
        assert_eq!(
            opts,
            Options {
                json: false,
                severity: Severity::High
            }
        );
    }

    // ---- Argument parsing ----

    #[test]
    fn parse_args_flags() {
        assert_eq!(
            parse_args(&args(&["--json"])).unwrap(),
            Some(Options {
                json: true,
                severity: Severity::High
            })
        );
        assert_eq!(
            parse_args(&args(&["--severity", "critical"])).unwrap(),
            Some(Options {
                json: false,
                severity: Severity::Critical
            })
        );
        assert_eq!(
            parse_args(&args(&["--severity=medium", "--json"])).unwrap(),
            Some(Options {
                json: true,
                severity: Severity::Medium
            })
        );
        assert_eq!(parse_args(&args(&["--help"])).unwrap(), None);
        assert_eq!(parse_args(&args(&["-h"])).unwrap(), None);
    }

    #[test]
    fn parse_args_rejects_bad_input() {
        assert!(parse_args(&args(&["--severity"])).is_err());
        assert!(parse_args(&args(&["--severity", "bogus"])).is_err());
        assert!(parse_args(&args(&["--severity="])).is_err());
        assert!(parse_args(&args(&["--force"])).is_err());
        assert!(parse_args(&args(&["extra"])).is_err());
    }

    // ---- dpkg-query output parsing ----

    #[test]
    fn installed_packages_parse() {
        let records = "a\tamd64\tinstall ok installed\t1.0\n\
                       b\tall\thold ok installed\t2.0\n\
                       c\tarm64\tinstall ok installed\t3.0\n\
                       d\tall\tdeinstall ok config-files\t4.0\n";
        let pkgs = parse_installed(records, "amd64");
        assert_eq!(
            pkgs,
            vec![
                InstalledPkg {
                    name: "a".to_owned(),
                    version: "1.0".to_owned()
                },
                InstalledPkg {
                    name: "b".to_owned(),
                    version: "2.0".to_owned()
                },
            ]
        );
    }

    #[test]
    fn package_name_charset() {
        assert!(valid_pkg_name("openssl"));
        assert!(valid_pkg_name("libssl3t64"));
        assert!(valid_pkg_name("g++-12"));
        assert!(valid_pkg_name("python3.11-minimal"));
        assert!(!valid_pkg_name(""));
        assert!(!valid_pkg_name("bad name"));
        assert!(!valid_pkg_name("evil;rm -rf"));
        assert!(!valid_pkg_name("$(id)"));
    }

    // ---- packages.debian.org HTML parsing ----

    #[test]
    fn source_package_from_real_html() {
        // Verbatim structure from https://packages.debian.org/trixie/libssl3t64
        let html = "<div id=\"psource\">\n  [&nbsp;Source:    <a title=\"Source package building this package\" href=\"/source/trixie/openssl\">openssl</a>  &nbsp;]\n</div>";
        assert_eq!(parse_source_package(html), Some("openssl".to_owned()));
    }

    #[test]
    fn source_package_suite_agnostic() {
        let html = "<div id=\"psource\"><a href=\"/source/bookworm/openssl\">openssl</a></div>";
        assert_eq!(parse_source_package(html), Some("openssl".to_owned()));
    }

    #[test]
    fn source_package_missing_or_malformed() {
        assert_eq!(
            parse_source_package("<html><body>Error</body></html>"),
            None
        );
        assert_eq!(
            parse_source_package("<div id=\"psource\">no link</div>"),
            None
        );
        // Invalid charset in the href must be rejected.
        let html = "<div id=\"psource\"><a href=\"/source/trixie/bad;name\">x</a></div>";
        assert_eq!(parse_source_package(html), None);
    }

    // ---- OSV response parsing ----

    const SAMPLE_OSV: &str = r#"{
        "vulns": [
            {
                "id": "DEBIAN-CVE-2023-5363",
                "details": "Issue summary: A bug has been identified.\nMore details here.",
                "upstream": ["CVE-2023-5363"],
                "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]
            },
            {
                "id": "DLA-4795-1",
                "summary": "openssl - security update",
                "aliases": ["CVE-2024-99999"]
            },
            {
                "id": "DEBIAN-CVE-2024-0727",
                "details": "Some issue",
                "severity": [
                    {"type": "CVSS_V2", "score": "AV:N/AC:L/Au:N/C:P/I:P/A:P"},
                    {"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"}
                ]
            }
        ]
    }"#;

    #[test]
    fn osv_response_parsing() {
        let vulns = parse_osv_vulns(SAMPLE_OSV).unwrap();
        assert_eq!(vulns.len(), 3);

        // CVE taken from upstream, severity from the CVSS v3 vector,
        // summary falls back to the first line of details.
        assert_eq!(vulns[0].id, "DEBIAN-CVE-2023-5363");
        assert_eq!(vulns[0].cve, "CVE-2023-5363");
        assert_eq!(vulns[0].severity, Severity::Critical);
        assert_eq!(
            vulns[0].summary,
            "Issue summary: A bug has been identified."
        );

        // CVE taken from aliases; no severity field -> UNKNOWN; summary field used.
        assert_eq!(vulns[1].id, "DLA-4795-1");
        assert_eq!(vulns[1].cve, "CVE-2024-99999");
        assert_eq!(vulns[1].severity, Severity::Unknown);
        assert_eq!(vulns[1].summary, "openssl - security update");

        // CVE derived from the id; CVSS_V3 preferred over CVSS_V2.
        assert_eq!(vulns[2].cve, "CVE-2024-0727");
        assert_eq!(vulns[2].severity, Severity::High);
        assert_eq!(vulns[2].summary, "Some issue");
    }

    #[test]
    fn osv_empty_responses() {
        assert_eq!(parse_osv_vulns("{}").unwrap(), Vec::new());
        assert_eq!(parse_osv_vulns("{\"vulns\": []}").unwrap(), Vec::new());
        assert_eq!(parse_osv_vulns("{\"vulns\": null}").unwrap(), Vec::new());
        assert!(parse_osv_vulns("not json").is_err());
    }

    #[test]
    fn osv_query_body_round_trip() {
        let body = osv_query_body("openssl", "3.0.11-1~deb12u2");
        let parsed = parse_json(&body).unwrap();
        let package = parsed.get("package").unwrap();
        assert_eq!(package.get("name").and_then(Json::as_str), Some("openssl"));
        assert_eq!(
            package.get("ecosystem").and_then(Json::as_str),
            Some("Debian")
        );
        assert_eq!(
            parsed.get("version").and_then(Json::as_str),
            Some("3.0.11-1~deb12u2")
        );
    }

    #[test]
    fn cve_extraction_from_ids() {
        assert_eq!(
            cve_from_id("DEBIAN-CVE-2023-5363"),
            Some("CVE-2023-5363".to_owned())
        );
        assert_eq!(
            cve_from_id("CVE-2024-0727"),
            Some("CVE-2024-0727".to_owned())
        );
        assert_eq!(cve_from_id("DSA-1234-1"), None);
        assert_eq!(cve_from_id("DLA-4795-1"), None);
    }

    #[test]
    fn summary_truncation() {
        let long = "x".repeat(500);
        let summarized = summarize(&long);
        assert!(summarized.ends_with('…'));
        assert!(summarized.chars().count() <= SUMMARY_MAX + 1);
        assert_eq!(summarize("short summary"), "short summary");
        assert_eq!(summarize("first line\nsecond line"), "first line");
        assert_eq!(summarize("  spaced   out  "), "spaced out");
    }

    // ---- JSON escaping and parser ----

    #[test]
    fn json_escaping() {
        assert_eq!(json_escape("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
        assert_eq!(json_escape("tab\there"), "tab\\there");
        assert_eq!(json_escape("\u{1}"), "\\u0001");
        assert_eq!(json_escape("héllo"), "héllo");
        assert_eq!(json_escape(""), "");
    }

    #[test]
    fn json_parser_values() {
        let v = parse_json(r#"{"a": 1, "b": [true, null, "x"], "c": {"d": -1.5e3}}"#).unwrap();
        assert_eq!(v.get("a"), Some(&Json::Num(1.0)));
        let b = v.get("b").and_then(Json::as_arr).unwrap();
        assert_eq!(b.len(), 3);
        assert_eq!(b[0], Json::Bool(true));
        assert_eq!(b[1], Json::Null);
        assert_eq!(b[2], Json::Str("x".to_owned()));
        assert_eq!(
            v.get("c").and_then(|c| c.get("d")),
            Some(&Json::Num(-1500.0))
        );
        // Accessors on wrong types return None.
        assert_eq!(v.get("a").and_then(Json::as_str), None);
        assert_eq!(v.get("a").and_then(Json::as_arr), None);
        assert_eq!(Json::Null.get("k"), None);
    }

    #[test]
    fn json_parser_string_escapes() {
        assert_eq!(
            parse_json(r#""a\"b\\c\nd\u0041""#).unwrap(),
            Json::Str("a\"b\\c\ndA".to_owned())
        );
        // Surrogate pair: U+1F600 grinning face.
        assert_eq!(
            parse_json(r#""\uD83D\uDE00""#).unwrap(),
            Json::Str("😀".to_owned())
        );
        // Raw UTF-8 passes through.
        assert_eq!(
            parse_json("\"héllo\"").unwrap(),
            Json::Str("héllo".to_owned())
        );
    }

    #[test]
    fn json_parser_rejects_bad_input() {
        assert!(parse_json("{\"a\":}").is_err());
        assert!(parse_json("\"unterminated").is_err());
        assert!(parse_json("{} trailing").is_err());
        assert!(parse_json("[1,]").is_err());
        assert!(parse_json("{\"a\" 1}").is_err());
        assert!(parse_json("\"bad\\x escape\"").is_err());
        assert!(parse_json("").is_err());
    }

    #[test]
    fn json_report_round_trip() {
        let opts = Options {
            json: true,
            severity: Severity::Low,
        };
        let reported = vec![
            finding(Severity::Critical, "libssl3t64", "CVE-2024-0001"),
            finding(Severity::High, "curl", "CVE-2024-0002"),
        ];
        let text = json_report(12, 11, 1, &opts, &reported, 5, 2);
        let parsed = parse_json(&text).unwrap();
        assert_eq!(parsed.get("scanned"), Some(&Json::Num(12.0)));
        assert_eq!(parsed.get("unique_sources"), Some(&Json::Num(11.0)));
        assert_eq!(parsed.get("errors"), Some(&Json::Num(1.0)));
        assert_eq!(
            parsed.get("severity_filter").and_then(Json::as_str),
            Some("LOW")
        );
        assert_eq!(parsed.get("total_found"), Some(&Json::Num(5.0)));
        assert_eq!(parsed.get("critical_high_found"), Some(&Json::Num(2.0)));
        let findings = parsed.get("findings").and_then(Json::as_arr).unwrap();
        assert_eq!(findings.len(), 2);
        let first = &findings[0];
        assert_eq!(
            first.get("package").and_then(Json::as_str),
            Some("libssl3t64")
        );
        assert_eq!(
            first.get("cve").and_then(Json::as_str),
            Some("CVE-2024-0001")
        );
        assert_eq!(
            first.get("severity").and_then(Json::as_str),
            Some("CRITICAL")
        );
        assert_eq!(first.get("version").and_then(Json::as_str), Some("1.0"));
        assert!(first.get("id").and_then(Json::as_str).is_some());
        assert!(first.get("source").and_then(Json::as_str).is_some());
        assert!(first.get("summary").and_then(Json::as_str).is_some());

        // Special characters survive the escape/parse round trip.
        let tricky = Finding {
            package: "p\"q".to_owned(),
            source: "s\\t".to_owned(),
            version: "1\n2".to_owned(),
            id: "X".to_owned(),
            cve: "CVE-2024-0003".to_owned(),
            severity: Severity::Medium,
            summary: "line1\nline2 \"quoted\"".to_owned(),
        };
        let text = json_report(1, 1, 0, &opts, &[tricky], 1, 0);
        let parsed = parse_json(&text).unwrap();
        let f = &parsed.get("findings").and_then(Json::as_arr).unwrap()[0];
        assert_eq!(f.get("package").and_then(Json::as_str), Some("p\"q"));
        assert_eq!(f.get("source").and_then(Json::as_str), Some("s\\t"));
        assert_eq!(
            f.get("summary").and_then(Json::as_str),
            Some("line1\nline2 \"quoted\"")
        );

        // Empty findings still produce valid JSON.
        let empty = json_report(3, 3, 0, &opts, &[], 0, 0);
        let parsed = parse_json(&empty).unwrap();
        assert_eq!(
            parsed.get("findings").and_then(Json::as_arr).unwrap().len(),
            0
        );
        assert_eq!(parsed.get("critical_high_found"), Some(&Json::Num(0.0)));
    }

    // ---- Rate limiter ----

    #[test]
    fn rate_limiter_first_call_is_immediate() {
        let mut rl = RateLimiter::new(Duration::from_millis(300));
        let start = Instant::now();
        rl.throttle();
        assert!(start.elapsed() < Duration::from_millis(300));
        assert!(rl.last.is_some());
    }

    #[test]
    fn rate_limiter_spaces_requests() {
        let mut rl = RateLimiter::new(Duration::from_millis(50));
        rl.throttle();
        let start = Instant::now();
        rl.throttle();
        assert!(start.elapsed() >= Duration::from_millis(50));
    }
}
