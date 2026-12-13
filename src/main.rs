// SPDX-License-Identifier: GPL-3.0-only
//! Read-only Debian package evidence collector.
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::{collections::{BTreeMap, BTreeSet}, fs, io::{self, BufRead, BufReader, Read, Write, IsTerminal}, path::{Path, PathBuf}};
use md5::{Md5, Digest};
use sha2::Sha256;
use flate2::read::MultiGzDecoder;
use chrono::{NaiveDateTime, Local, Duration};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const MAX_METADATA: u64 = 128 * 1024 * 1024;
const MAX_FILE: u64 = 512 * 1024 * 1024;

#[derive(Parser)]
#[command(version, about = "Debian package forensic engine")]
struct Cli {
    #[arg(long, global = true)] json: bool,
    #[arg(long, global = true)] jsonl: bool,
    #[arg(long, global = true, default_value = "/")] root: PathBuf,
    #[command(subcommand)] command: Command,
}
#[derive(Subcommand)]
enum Command {
    Scan,
    Audit,
    Timeline { #[arg(long, default_value_t = 30)] days: u32 },
    Verify { package: String },
    Inspect { package: String },
    Repositories,
    Owner { path: String },
    Baseline { #[arg(long)] output: PathBuf },
    Compare { baseline: PathBuf },
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Package {
    name: String, architecture: String, version: String, status: String,
    automatic: Option<bool>,
}
impl Package {
    fn key(&self) -> String { format!("{}:{}", self.name, self.architecture) }
    fn installed(&self) -> bool { self.status == "install ok installed" || self.status == "hold ok installed" }
    fn matches(&self, name: &str) -> bool { self.name == name || self.key() == name }
}
#[derive(Serialize, Deserialize)]
struct Snapshot { schema: u32, collected: String, packages: BTreeMap<String, Package> }
#[derive(Serialize)]
struct Finding { level: String, subject: String, detail: String }
#[derive(Serialize)]
struct Verification { package: String, path: String, state: String, expected_md5: String, actual_md5: Option<String>, sha256: Option<String> }
#[derive(Serialize)]
struct Event { timestamp: String, source: String, action: String, detail: String }
#[derive(Serialize)]
struct Repository { source: String, configuration: String, observations: Vec<String> }

struct Collector { root: PathBuf, warnings: Vec<String> }
impl Collector {
    fn new(root: &Path) -> Result<Self> { Ok(Self { root: root.canonicalize()?, warnings: Vec::new() }) }
    // Reject traversal and symlink escapes when inspecting an alternate root.
    fn path(&self, relative: &str) -> io::Result<PathBuf> {
        let relative = relative.trim_start_matches('/');
        if Path::new(relative).components().any(|c| !matches!(c, std::path::Component::Normal(_))) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "unsafe path"));
        }
        let p = self.root.join(relative).canonicalize()?;
        if !p.starts_with(&self.root) { return Err(io::Error::new(io::ErrorKind::PermissionDenied, "path escapes root")); }
        Ok(p)
    }
    fn read(&self, relative: &str) -> io::Result<String> { read_text(&self.path(relative)?) }
    fn warn(&mut self, message: impl Into<String>) { self.warnings.push(message.into()); }
    fn inventory(&mut self) -> Result<BTreeMap<String, Package>> {
        let status = self.read("var/lib/dpkg/status")?;
        let auto = match self.read("var/lib/apt/extended_states") {
            Ok(s) => Some(parse_control(&s)),
            Err(e) => { self.warn(format!("extended_states unavailable: {e}")); None }
        };
        let mut packages = BTreeMap::new();
        for fields in parse_control(&status) {
            let Some(name) = fields.get("Package") else { continue };
            let architecture = fields.get("Architecture").cloned().unwrap_or_default();
            let automatic = auto.as_ref().map(|records| records.iter().any(|r| {
                r.get("Package") == Some(name) && r.get("Architecture").map_or(true, |a| a == &architecture) && r.get("Auto-Installed").is_some_and(|v| v == "1")
            }));
            let p = Package { name: name.clone(), architecture, version: fields.get("Version").cloned().unwrap_or_default(), status: fields.get("Status").cloned().unwrap_or_default(), automatic };
            if packages.insert(p.key(), p).is_some() { self.warn(format!("duplicate package record: {name}")); }
        }
        Ok(packages)
    }
    fn info(&self, p: &Package, suffix: &str) -> io::Result<String> {
        match self.read(&format!("var/lib/dpkg/info/{}.{suffix}", p.key())) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => self.read(&format!("var/lib/dpkg/info/{}.{suffix}", p.name)),
            other => other,
        }
    }
    fn verify(&mut self, p: &Package) -> Vec<Verification> {
        let data = match self.info(p, "md5sums") { Ok(s) => s, Err(e) => { self.warn(format!("{}: checksum metadata unavailable: {e}", p.key())); return Vec::new(); } };
        let mut rows = Vec::new();
        for line in data.lines() {
            let Some((expected, name)) = line.split_once(char::is_whitespace) else { continue };
            if expected.len() != 32 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) { self.warn(format!("{}: malformed checksum", p.key())); continue; }
            let name = name.trim_start();
            let mut row = Verification { package: p.key(), path: format!("/{name}"), state: String::new(), expected_md5: expected.to_lowercase(), actual_md5: None, sha256: None };
            match self.path(name).and_then(|path| hash_file(&path)) {
                Ok((md5, sha)) => { row.state = if md5 == row.expected_md5 { "verified" } else { "modified" }.into(); row.actual_md5 = Some(md5); row.sha256 = Some(sha); }
                Err(e) => { row.state = if e.kind() == io::ErrorKind::NotFound { "missing" } else { "unavailable" }.into(); self.warn(format!("{}: {e}", row.path)); }
            }
            rows.push(row);
        }
        rows
    }
    fn log_paths(&mut self, directory: &str, prefix: &str) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        match self.path(directory).and_then(fs::read_dir) {
            Ok(entries) => for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name == prefix || name.starts_with(&format!("{prefix}.")) {
                    match self.path(&format!("{directory}/{name}")) { Ok(p) => paths.push(p), Err(e) => self.warn(format!("{name}: {e}")) }
                }
            },
            Err(e) => self.warn(format!("{directory}: {e}")),
        }
        paths.sort(); paths
    }
    fn timeline(&mut self, days: u32) -> Vec<Event> {
        let cutoff = Local::now().naive_local() - Duration::days(i64::from(days));
        let mut events = Vec::new();
        for (dir, prefix) in [("var/log", "dpkg.log"), ("var/log/apt", "history.log")] {
            for path in self.log_paths(dir, prefix) {
                let data = match read_text(&path) { Ok(s) => s, Err(e) => { self.warn(format!("{}: {e}", path.display())); continue; } };
                let source = path.strip_prefix(&self.root).unwrap_or(&path).display().to_string();
                if prefix == "dpkg.log" {
                    for line in data.lines() {
                        let mut parts = line.splitn(4, ' ');
                        let (Some(date), Some(time), Some(action), Some(detail)) = (parts.next(), parts.next(), parts.next(), parts.next()) else { continue };
                        let stamp = format!("{date} {time}");
                        if recent(&stamp, cutoff) { events.push(Event { timestamp: stamp, source: source.clone(), action: action.into(), detail: detail.into() }); }
                    }
                } else {
                    let mut stamp = String::new();
                    for line in data.lines() {
                        if let Some(value) = line.strip_prefix("Start-Date:") { stamp = value.split_whitespace().collect::<Vec<_>>().join(" "); }
                        else if line.starts_with("End-Date:") { stamp.clear(); }
                        else if let Some((action, detail)) = line.split_once(':') {
                            if recent(&stamp, cutoff) { events.push(Event { timestamp: stamp.clone(), source: source.clone(), action: action.into(), detail: detail.trim().into() }); }
                        }
                    }
                }
            }
        }
        events.sort_by(|a,b| a.timestamp.cmp(&b.timestamp).then(a.source.cmp(&b.source)));
        events
    }
    fn repositories(&mut self) -> Vec<Repository> {
        let mut names = vec!["etc/apt/sources.list".to_string()];
        if let Ok(entries) = self.path("etc/apt/sources.list.d").and_then(fs::read_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.ends_with(".list") || name.ends_with(".sources") { names.push(format!("etc/apt/sources.list.d/{name}")); }
            }
        }
        names.sort();
        let mut rows = Vec::new();
        for name in names {
            let data = match self.read(&name) { Ok(s) => s, Err(e) => { if e.kind() != io::ErrorKind::NotFound { self.warn(format!("{name}: {e}")); } continue; } };
            let active = data.lines().filter(|l| !l.trim_start().starts_with('#')).collect::<Vec<_>>().join("\n");
            let lower = active.to_lowercase();
            let mut observations = Vec::new();
            if lower.contains("trusted=yes") || lower.contains("trusted: yes") { observations.push("Explicit trust override present; inspect active stanza".into()); }
            if lower.contains("allow-insecure=yes") || lower.contains("allow-insecure: yes") { observations.push("Insecure repository override present".into()); }
            if lower.contains("check-valid-until=no") || lower.contains("check-valid-until: no") { observations.push("Expiry check override present".into()); }
            if lower.contains("http://") { observations.push("HTTP transport present; APT signature verification is separate".into()); }
            if !lower.contains("signed-by") { observations.push("No explicit Signed-By in this file; global trust may apply".into()); }
            rows.push(Repository { source: name, configuration: active, observations });
        }
        rows
    }
}

fn parse_control(data: &str) -> Vec<BTreeMap<String, String>> {
    let mut records = Vec::new();
    let mut fields = BTreeMap::<String,String>::new();
    let mut last = String::new();
    for line in data.lines() {
        if line.trim().is_empty() { if !fields.is_empty() { records.push(std::mem::take(&mut fields)); } last.clear(); }
        else if line.starts_with(' ') || line.starts_with('\t') { if let Some(value) = fields.get_mut(&last) { value.push('\n'); value.push_str(line.trim_start()); } }
        else if let Some((key,value)) = line.split_once(':') { last = key.into(); fields.insert(last.clone(), value.trim_start().into()); }
    }
    if !fields.is_empty() { records.push(fields); }
    records
}
fn read_text(path: &Path) -> io::Result<String> {
    if !fs::metadata(path)?.is_file() { return Err(io::Error::new(io::ErrorKind::InvalidData, "not a regular file")); }
    let file = fs::File::open(path)?;
    let reader: Box<dyn Read> = if path.extension().is_some_and(|x| x == "gz") { Box::new(MultiGzDecoder::new(file)) } else { Box::new(file) };
    let mut bytes = Vec::new(); reader.take(MAX_METADATA + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_METADATA { return Err(io::Error::new(io::ErrorKind::InvalidData, "metadata limit exceeded")); }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}
fn hash_file(path: &Path) -> io::Result<(String,String)> {
    let before = fs::metadata(path)?;
    if !before.is_file() || before.len() > MAX_FILE { return Err(io::Error::new(io::ErrorKind::InvalidData, "not regular or exceeds hash limit")); }
    let file = fs::File::open(path)?;
    let mut reader = BufReader::new(file.take(MAX_FILE + 1));
    let (mut md5, mut sha) = (Md5::new(), Sha256::new());
    let mut total = 0u64;
    loop { let bytes = reader.fill_buf()?; if bytes.is_empty() { break; } let n = bytes.len(); total += n as u64; if total > MAX_FILE { return Err(io::Error::new(io::ErrorKind::InvalidData,"hash limit exceeded")); } md5.update(bytes); sha.update(bytes); reader.consume(n); }
    let after = fs::metadata(path)?;
    if total != before.len() || before.len() != after.len() || before.modified()? != after.modified()? { return Err(io::Error::new(io::ErrorKind::InvalidData,"file changed during hashing")); }
    Ok((format!("{:x}", md5.finalize()), format!("{:x}", sha.finalize())))
}
fn recent(stamp: &str, cutoff: NaiveDateTime) -> bool { NaiveDateTime::parse_from_str(stamp, "%Y-%m-%d %H:%M:%S").is_ok_and(|t| t >= cutoff) }
fn finding(level: &str, subject: String, detail: String) -> Finding { Finding { level: level.into(), subject, detail } }
fn snapshot(packages: BTreeMap<String, Package>) -> Snapshot { Snapshot { schema: 1, collected: Local::now().to_rfc3339(), packages } }
fn compare(old: &Snapshot, new: &Snapshot) -> Vec<Finding> {
    let keys: BTreeSet<_> = old.packages.keys().chain(new.packages.keys()).collect();
    keys.into_iter().filter_map(|key| match (old.packages.get(key), new.packages.get(key)) {
        (None, Some(_)) => Some(finding("info", key.clone(), "new package record".into())),
        (Some(_), None) => Some(finding("info", key.clone(), "removed package record".into())),
        (Some(a), Some(b)) if a != b => Some(finding("info", key.clone(), format!("{} [{}] -> {} [{}]; automatic {:?} -> {:?}", a.version,a.status,b.version,b.status,a.automatic,b.automatic))),
        _ => None,
    }).collect()
}
fn save(path: &Path, data: &Snapshot) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    serde_json::to_writer_pretty(&mut file, data)?; file.write_all(b"\n")?; file.sync_all()?; Ok(())
}
fn emit<T: Serialize>(cli: &Cli, title: &str, rows: &[T], warnings: &[String]) -> Result<()> {
    if cli.jsonl { for row in rows { println!("{}", serde_json::json!({"type":"record","data":row})); } for warning in warnings { println!("{}",serde_json::json!({"type":"warning","message":warning})); } }
    else if cli.json { println!("{}", serde_json::to_string_pretty(&serde_json::json!({"section":title,"records":rows,"warnings":warnings}))?); }
    else {
        let color = io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
        let (red, reset) = if color { ("\x1b[38;5;197m", "\x1b[0m") } else { ("", "") };
        println!("\n{red}V E S T I G E{reset}  |  Debian package forensics\n{}\n{}\n", title, "─".repeat(64));
        println!("Records: {}  Warnings: {}", rows.len(), warnings.len());
        for row in rows { let value = serde_json::to_value(row)?; if let Some(obj) = value.as_object() { println!("\n{}", "─".repeat(48)); for (key,value) in obj { println!("  {:18} {}",key,value); } } else { println!("{value}"); } }
        for warning in warnings { eprintln!("[WARN] {}", serde_json::to_string(warning)?); }
    }
    Ok(())
}
fn run(cli: &Cli) -> Result<()> {
    let mut c = Collector::new(&cli.root)?;
    match &cli.command {
        Command::Timeline { days } => { let rows = c.timeline(*days); emit(cli,"Transaction timeline",&rows,&c.warnings)?; }
        Command::Repositories => { let rows = c.repositories(); emit(cli,"Repository configuration",&rows,&c.warnings)?; }
        command => {
            let packages = c.inventory()?;
            match command {
                Command::Scan => { let rows: Vec<_> = packages.values().collect(); emit(cli,"Package inventory",&rows,&c.warnings)?; }
                Command::Inspect { package } => { let rows: Vec<_> = packages.values().filter(|p| p.matches(package)).collect(); if rows.is_empty() { return Err("package not found".into()); } emit(cli,"Package inspection",&rows,&c.warnings)?; }
                Command::Verify { package } => { let mut rows = Vec::new(); let mut found = false; for p in packages.values().filter(|p| p.matches(package)) { found = true; rows.extend(c.verify(p)); } if !found { return Err("package not found".into()); } emit(cli,"File integrity",&rows,&c.warnings)?; }
                Command::Audit => { let mut findings = Vec::new(); for p in packages.values() { if !p.installed() { if !p.status.ends_with("config-files") && !p.status.ends_with("not-installed") { findings.push(finding("warning",p.key(),format!("package state: {}",p.status))); } continue; } for row in c.verify(p) { if row.state != "verified" { findings.push(finding("warning",row.package,format!("{}: {}",row.path,row.state))); } } } emit(cli,"Integrity observations",&findings,&c.warnings)?; }
                Command::Owner { path } => { let mut rows = Vec::new(); for p in packages.values() { match c.info(p,"list") { Ok(list) if list.lines().any(|l| l == path) => rows.push(p), Ok(_) => {}, Err(e) => c.warn(format!("{}: ownership metadata: {e}",p.key())) } } emit(cli,"Recorded file owners",&rows,&c.warnings)?; }
                Command::Baseline { output } => { let data = snapshot(packages); save(output,&data)?; emit(cli,"Baseline saved",&[output.display().to_string()],&c.warnings)?; }
                Command::Compare { baseline } => { let old: Snapshot = serde_json::from_str(&read_text(baseline)?)?; if old.schema != 1 { return Err("unsupported baseline schema".into()); } let rows = compare(&old,&snapshot(packages)); emit(cli,"Package drift",&rows,&c.warnings)?; }
                _ => unreachable!(),
            }
        }
    }
    Ok(())
}
fn main() { if let Err(e) = run(&Cli::parse()) { eprintln!("vestige: {e}"); std::process::exit(1); } }

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn control_records() { let rows = parse_control("Package: a\nDescription: first\n second\n\nPackage: b\n"); assert_eq!(rows.len(),2); assert_eq!(rows[0]["Description"],"first\nsecond"); }
    #[test] fn date_filter() { let cutoff = NaiveDateTime::parse_from_str("2026-01-01 00:00:00","%Y-%m-%d %H:%M:%S").unwrap(); assert!(recent("2026-01-02 00:00:00",cutoff)); assert!(!recent("invalid",cutoff)); }
    #[test] fn drift() { let a = snapshot(BTreeMap::new()); let p = Package { name:"test".into(), architecture:"amd64".into(), version:"1".into(), status:"install ok installed".into(), automatic:Some(false) }; let b = snapshot(BTreeMap::from([(p.key(),p)])); assert_eq!(compare(&a,&b).len(),1); }
    #[test] fn traversal() { let c = Collector::new(Path::new("/")).unwrap(); assert!(c.path("../etc/passwd").is_err()); }
}
