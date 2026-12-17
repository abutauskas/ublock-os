//! uBlock OS (Rust edition) - shared library.
//!
//! Core logic shared by the CLI (`src/main.rs`) and the GUI (`src/gui.rs`):
//! domain-set store, filter-list compilation, DNS sinkhole, hosts-file mode,
//! and system-DNS switching. Light on RAM, fast startup.

#![warn(missing_docs)]

use std::borrow::Cow;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

pub const VERSION: &str = "1.0.0";
pub const APP_DIR: &str = ".ublock-os";
pub const BEGIN_MARK: &str = "# === BEGIN ublock-os managed block (remove with: osblocker restore-hosts) ===";
pub const END_MARK: &str = "# === END ublock-os managed block ===";

pub const SOURCES: &[(&str, &str, Option<&str>)] = &[
    ("easylist", "https://easylist.to/easylist/easylist.txt", None),
    ("easyprivacy", "https://easylist.to/easylist/easyprivacy.txt", None),
    ("ubo-filters", "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters.txt", Some("filters.txt")),
    ("ubo-privacy", "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/privacy.txt", Some("privacy.txt")),
    ("ubo-badware", "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/badware.txt", Some("badware.txt")),
    ("ubo-resource-abuse", "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/resource-abuse.txt", Some("resource-abuse.txt")),
    ("peterlowe", "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=plain&showall=1&mimetype=plaintext", None),
];

pub const SKIP_NAMES: &[&str] = &[
    "localhost", "localhost.localdomain", "broadcasthost",
    "ip6-localhost", "ip6-loopback", "ip6-allnodes", "ip6-allrouters",
    "ip6-allhosts", "local", "home", "router", "gateway",
];

// ---------------------------------------------------------------------------
// Memory-light domain set: single arena + sorted index
// ---------------------------------------------------------------------------
#[derive(Default, Clone)]
pub struct DomainSet {
    pub arena: Vec<u8>,
    pub index: Vec<(u32, u32)>, // (offset, len), sorted by domain bytes after finish()
}

impl DomainSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, dom: &str) {
        let off = self.arena.len() as u32;
        self.arena.extend_from_slice(dom.as_bytes());
        self.index.push((off, dom.len() as u32));
    }

    fn slice<'a>(&'a self, e: &(u32, u32)) -> &'a [u8] {
        &self.arena[e.0 as usize..(e.0 + e.1) as usize]
    }

    pub fn finish(&mut self) {
        let arena: &[u8] = &self.arena;
        self.index.sort_by(|a, b| {
            arena[a.0 as usize..(a.0 + a.1) as usize]
                .cmp(&arena[b.0 as usize..(b.0 + b.1) as usize])
        });
        self.index.dedup_by(|a, b| {
            arena[a.0 as usize..(a.0 + a.1) as usize]
                == arena[b.0 as usize..(b.0 + b.1) as usize]
        });
    }

    pub fn contains(&self, needle: &str) -> bool {
        let needle = needle.as_bytes();
        self.index
            .binary_search_by(|e| self.slice(e).cmp(needle))
            .is_ok()
    }

    pub fn len(&self) -> usize {
        self.index.len()
    }

    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    pub fn retain_not_in(&mut self, other: &DomainSet) {
        let arena: &[u8] = &self.arena;
        self.index.retain(|e| {
            let s = &arena[e.0 as usize..(e.0 + e.1) as usize];
            if let Ok(s) = std::str::from_utf8(s) {
                !other.contains(s)
            } else {
                true
            }
        });
    }

    pub fn iter_str(&self) -> impl Iterator<Item = &str> {
        self.index
            .iter()
            .filter_map(move |e| std::str::from_utf8(self.slice(e)).ok())
    }

    pub fn memory_bytes(&self) -> usize {
        self.arena.capacity() + self.index.capacity() * std::mem::size_of::<(u32, u32)>()
    }
}

pub fn is_blocked(name: &str, blocked: &DomainSet, exceptions: &DomainSet) -> bool {
    // Suffix walk: full name, then after each dot. Closest match wins.
    let mut start = 0usize;
    loop {
        let suffix = &name[start..];
        if !suffix.is_empty() {
            if exceptions.contains(suffix) {
                return false;
            }
            if blocked.contains(suffix) {
                return true;
            }
        }
        match name[start..].find('.') {
            Some(off) => start += off + 1,
            None => return false,
        }
    }
}

pub fn has_exception_suffix(domain: &str, exceptions: &DomainSet) -> bool {
    let mut start = 0usize;
    loop {
        if exceptions.contains(&domain[start..]) {
            return true;
        }
        match domain[start..].find('.') {
            Some(off) => start += off + 1,
            None => return false,
        }
    }
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------
pub fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

pub fn user_dir() -> PathBuf {
    match home_dir() {
        Some(h) => h.join(APP_DIR),
        None => PathBuf::from(APP_DIR),
    }
}

pub fn lists_cache_dir() -> PathBuf {
    user_dir().join("lists")
}

pub fn vendor_filters_dir() -> Option<PathBuf> {
    let mut bases: Vec<PathBuf> = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        bases.push(cwd);
    }
    if let Ok(mut exe) = std::env::current_exe() {
        exe.pop(); // exe dir
        bases.push(exe);
    }
    if let Some(h) = home_dir() {
        bases.push(h.join("ublock-os"));
    }
    for base in &bases {
        for rel in [
            "vendor/uAssets/filters",
            "uAssets/filters",
            "../vendor/uAssets/filters",
            "../../vendor/uAssets/filters",
        ] {
            let cand = base.join(rel);
            if cand.is_dir() {
                return Some(cand);
            }
        }
    }
    None
}

pub fn hosts_path() -> PathBuf {
    if cfg!(target_os = "windows") {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        PathBuf::from(root).join(r"System32\drivers\etc\hosts")
    } else {
        PathBuf::from("/etc/hosts")
    }
}

// ---------------------------------------------------------------------------
// Filter parsing
// ---------------------------------------------------------------------------
#[derive(Default, Clone)]
pub struct Stats {
    pub domain_rules: u64,
    pub hosts_rules: u64,
    pub skipped_cosmetic: u64,
    pub skipped_path: u64,
    pub skipped_pattern: u64,
    pub skipped_option: u64,
}

/// True only if every $option is a plain resource-type/party modifier.
/// Rules restricted to specific sites ($domain=...) or that MODIFY rather
/// than block ($removeparam, $replace, $redirect, $csp, ...) are skipped.
pub fn options_are_plain_block(opts: &str) -> bool {
    const KEEP: &[&str] = &[
        "important", "third-party", "1p", "3p", "match-case", "empty",
        "popup", "popunder", "document", "script", "stylesheet", "style",
        "image", "media", "font", "xhr", "xmlhttprequest", "ping",
        "websocket", "subdocument", "frame", "object", "object-subrequest",
        "other", "bg",
    ];
    const SKIP_PREFIXES: &[&str] = &[
        "domain=", "removeparam", "redirect", "replace", "patch-js",
        "csp=", "webrtc", "header=", "denyallow", "rewrite",
    ];
    for raw in opts.split(',') {
        let opt = raw.trim().to_ascii_lowercase();
        if opt.is_empty() {
            continue;
        }
        if SKIP_PREFIXES.iter().any(|p| opt.starts_with(p)) {
            return false;
        }
        let base = opt.strip_prefix('~').unwrap_or(&opt);
        if !KEEP.contains(&base) {
            return false;
        }
    }
    true
}

pub fn valid_domain<'a>(raw: &'a str) -> Option<Cow<'a, str>> {
    let mut t = raw.trim().trim_end_matches('.');
    if let Some(rest) = t.strip_prefix("*.") {
        t = rest;
    }
    if t.is_empty() || t.len() > 253 {
        return None;
    }
    let cow: Cow<'_, str> = if t.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(t.to_ascii_lowercase())
    } else {
        Cow::Borrowed(t)
    };
    let s: &str = &cow;
    if SKIP_NAMES.contains(&s) || !s.contains('.') {
        return None;
    }
    for label in s.split('.') {
        if label.is_empty() || label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
    }
    let last = s.rsplit('.').next()?;
    if last.len() < 2 || !last.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    Some(cow)
}

pub fn is_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 3
                && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<u16>().map(|v| v <= 255).unwrap_or(false)
        })
}

pub fn parse_filter_line(
    raw: &str,
    blocked: &mut DomainSet,
    exceptions: &mut DomainSet,
    stats: &mut Stats,
) {
    let mut line = raw.trim();
    if line.is_empty() || line.starts_with('!') || line.starts_with('#') {
        return;
    }
    if line.starts_with('[') {
        stats.skipped_pattern += 1;
        return;
    }
    let exception = line.starts_with("@@");
    if exception {
        line = &line[2..];
    }
    if line.contains("##") || line.contains("#@#") || line.contains("#$#") || line.contains("#?#") {
        stats.skipped_cosmetic += 1;
        return;
    }
    let (core_raw, opts_raw) = match line.find('$') {
        Some(i) => (&line[..i], &line[i + 1..]),
        None => (line, ""),
    };
    if !opts_raw.is_empty() && !options_are_plain_block(opts_raw) {
        stats.skipped_option += 1;
        return;
    }
    let core = core_raw.trim();
    if core.is_empty() {
        return;
    }
    let target = if exception { &mut *exceptions } else { &mut *blocked };

    // hosts-style: "0.0.0.0 ads.example.com"
    {
        let mut it = core.split_whitespace();
        if let (Some(first), Some(second)) = (it.next(), it.next()) {
            if first == "::1" || is_ipv4(first) {
                if let Some(dom) = valid_domain(second) {
                    target.add(&dom);
                    stats.hosts_rules += 1;
                }
                return;
            }
        }
    }

    if let Some(rest0) = core.strip_prefix("||") {
        let rest = rest0.strip_prefix("*.").unwrap_or(rest0);
        let mut idx = rest.len();
        let mut delim = '\0';
        for ch in ['/', '^', ':', '*', '?'] {
            if let Some(j) = rest.find(ch) {
                if j < idx {
                    idx = j;
                    delim = ch;
                }
            }
        }
        if delim == '/' {
            stats.skipped_path += 1;
            return;
        }
        if delim != '\0' && delim != '^' && delim != ':' {
            stats.skipped_pattern += 1;
            return;
        }
        match valid_domain(&rest[..idx]) {
            Some(dom) => {
                target.add(&dom);
                stats.domain_rules += 1;
            }
            None => stats.skipped_pattern += 1,
        }
        return;
    }

    if core.starts_with('|') || core.starts_with('/') || core.starts_with('*') || core.starts_with('\\') {
        stats.skipped_pattern += 1;
        return;
    }

    match valid_domain(core) {
        Some(dom) => {
            target.add(&dom);
            stats.domain_rules += 1;
        }
        None => stats.skipped_pattern += 1,
    }
}

pub fn parse_list_file(
    path: &Path,
    blocked: &mut DomainSet,
    exceptions: &mut DomainSet,
) -> std::io::Result<Stats> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut stats = Stats::default();
    let mut line = String::with_capacity(256);
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        parse_filter_line(&line, blocked, exceptions, &mut stats);
    }
    Ok(stats)
}

// ---------------------------------------------------------------------------
// Fetching (curl ships with Windows 10+, macOS, mainstream Linux)
// ---------------------------------------------------------------------------
pub fn curl_fetch(url: &str, dest: &Path) -> bool {
    if let Some(parent) = dest.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let status = Command::new("curl")
        .args(["-L", "--fail", "--silent", "--show-error", "-A", "ublock-os-rust/1.0.0", "-o"])
        .arg(dest)
        .arg(url)
        .status();
    matches!(status, Ok(s) if s.success())
}

pub fn resolve_source(
    name: &str,
    url: &str,
    vendor_rel: Option<&str>,
    do_fetch: bool,
) -> Option<(PathBuf, &'static str)> {
    if let (Some(rel), Some(vdir)) = (vendor_rel, vendor_filters_dir()) {
        let p = vdir.join(rel);
        if p.is_file() {
            return Some((p, "vendored uAssets"));
        }
    }
    let cache = lists_cache_dir().join(format!("{}.txt", name));
    if cache.is_file() {
        return Some((cache, "cache"));
    }
    if do_fetch {
        if curl_fetch(url, &cache) && cache.is_file() {
            return Some((cache, "downloaded"));
        }
    }
    None
}

pub fn save_blocklist(blocked: &DomainSet, exceptions: &DomainSet) -> std::io::Result<()> {
    let dir = user_dir();
    std::fs::create_dir_all(&dir)?;
    for (set, file) in [(blocked, "blocklist.txt"), (exceptions, "exceptions.txt")] {
        let f = File::create(dir.join(file))?;
        let mut w = BufWriter::new(f);
        for d in set.iter_str() {
            writeln!(w, "{}", d)?;
        }
        w.flush()?;
    }
    Ok(())
}

fn load_set_file(path: &Path) -> Option<DomainSet> {
    let file = File::open(path).ok()?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut set = DomainSet::new();
    let mut line = String::with_capacity(128);
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                let t = line.trim();
                if !t.is_empty() {
                    set.add(t);
                }
            }
        }
    }
    set.finish();
    Some(set)
}

pub fn load_blocklist() -> Option<(DomainSet, DomainSet)> {
    let dir = user_dir();
    let blocked = load_set_file(&dir.join("blocklist.txt"))?;
    let exceptions = load_set_file(&dir.join("exceptions.txt")).unwrap_or_default();
    Some((blocked, exceptions))
}

pub fn compile_blocklist(do_fetch: bool) -> (DomainSet, DomainSet) {
    let started = Instant::now();
    let mut blocked = DomainSet::new();
    let mut exceptions = DomainSet::new();
    for (name, url, vendor_rel) in SOURCES {
        let before = blocked.len();
        match resolve_source(name, url, *vendor_rel, do_fetch) {
            Some((path, origin)) => match parse_list_file(&path, &mut blocked, &mut exceptions) {
                Ok(st) => {
                    println!(
                        "  {} ({}): +{} domains",
                        name, origin, blocked.len() - before
                    );
                }
                Err(e) => println!("  {}: cannot read {:?}: {}", name, path, e),
            },
            None => {
                println!("  {}: MISSING", name);
            }
        }
    }
    // User custom domains (~/.ublock-os/custom.txt): always applied on
    // compile so they survive list updates.
    let custom_path = user_dir().join("custom.txt");
    if custom_path.is_file() {
        if let Ok(_) = parse_list_file(&custom_path, &mut blocked, &mut exceptions) {
            // custom applied
        }
    }
    blocked.finish();
    exceptions.finish();
    blocked.retain_not_in(&exceptions);
    let _ = save_blocklist(&blocked, &exceptions);
    (blocked, exceptions)
}

// ---------------------------------------------------------------------------
// Hosts-file mode
// ---------------------------------------------------------------------------
pub fn write_hosts_preview(path: &Path, blocked: &DomainSet, exceptions: &DomainSet) -> std::io::Result<usize> {
    let f = File::create(path)?;
    let mut w = BufWriter::new(f);
    writeln!(w, "{}", BEGIN_MARK)?;
    let mut count = 0usize;
    for dom in blocked.iter_str() {
        if has_exception_suffix(dom, exceptions) {
            continue;
        }
        writeln!(w, "0.0.0.0 {}", dom)?;
        count += 1;
    }
    writeln!(w, "{}", END_MARK)?;
    w.flush()?;
    Ok(count)
}

pub fn strip_managed(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut skipping = false;
    for ln in text.split_inclusive('\n') {
        let t = ln.trim();
        if t == BEGIN_MARK {
            skipping = true;
            continue;
        }
        if t == END_MARK {
            skipping = false;
            continue;
        }
        if !skipping {
            out.push_str(ln);
        }
    }
    out
}

pub fn write_hosts_preview_to_vec(out: &mut Vec<u8>, blocked: &DomainSet, exceptions: &DomainSet) {
    let _ = writeln!(out, "{}", BEGIN_MARK);
    for dom in blocked.iter_str() {
        if !has_exception_suffix(dom, exceptions) {
            let _ = writeln!(out, "0.0.0.0 {}", dom);
        }
    }
    let _ = writeln!(out, "{}", END_MARK);
}

pub fn install_hosts_system(blocked: &DomainSet, exceptions: &DomainSet) -> std::io::Result<usize> {
    let path = hosts_path();
    let mut backup_os = path.clone().into_os_string();
    backup_os.push(".ublockos-backup");
    let backup = PathBuf::from(backup_os);
    let original = std::fs::read_to_string(&path).unwrap_or_default();
    if !original.contains(BEGIN_MARK) && !backup.exists() && path.exists() {
        std::fs::copy(&path, &backup)?;
    }
    let mut preview = Vec::new();
    write_hosts_preview_to_vec(&mut preview, blocked, exceptions);
    let block = String::from_utf8_lossy(&preview).into_owned();
    let new_text = format!("{}\n\n{}", strip_managed(&original).trim_end(), block);
    std::fs::write(&path, new_text)?;
    Ok(block.lines().filter(|l| l.starts_with("0.0.0.0 ")).count())
}

pub fn cmd_install_hosts() -> i32 {
    let (blocked, exceptions) = match load_blocklist() {
        Some(v) => v,
        None => compile_blocklist(true),
    };
    match install_hosts_system(&blocked, &exceptions) {
        Ok(n) => {
            println!("Installed {} blocked domains into {}.", n, hosts_path().display());
            0
        }
        Err(e) => {
            println!("ERROR: {} ({})", e, admin_hint());
            2
        }
    }
}

pub fn cmd_restore_hosts() -> i32 {
    let path = hosts_path();
    let mut backup_os = path.clone().into_os_string();
    backup_os.push(".ublockos-backup");
    let backup = PathBuf::from(backup_os);
    if backup.exists() {
        return match std::fs::copy(&backup, &path) {
            Ok(_) => {
                println!("Restored {} from backup {}", path.display(), backup.display());
                0
            }
            Err(e) => {
                println!("ERROR restoring hosts ({}): {}", admin_hint(), e);
                2
            }
        };
    }
    match std::fs::read_to_string(&path) {
        Ok(original) => {
            let cleaned = strip_managed(&original);
            if cleaned != original {
                match std::fs::write(&path, cleaned) {
                    Ok(()) => {
                        println!("Removed ublock-os block from {}", path.display());
                        0
                    }
                    Err(e) => {
                        println!("ERROR writing hosts ({}): {}", admin_hint(), e);
                        2
                    }
                }
            } else {
                println!("No ublock-os entries found in hosts file.");
                0
            }
        }
        Err(e) => {
            println!("Cannot read {}: {}", path.display(), e);
            2
        }
    }
}

// ---------------------------------------------------------------------------
// System DNS switching
// ---------------------------------------------------------------------------
pub fn admin_hint() -> &'static str {
    if cfg!(target_os = "windows") {
        "re-run from an elevated (Administrator) terminal"
    } else {
        "re-run with sudo"
    }
}

/// True if the current process has administrator/root privileges.
pub fn is_admin() -> bool {
    if cfg!(target_os = "windows") {
        // Windows: UAC elevation is handled at the executable level.
        // We treat --elevated as the marker that elevation was requested.
        std::env::args().any(|a| a == "--elevated")
    } else {
        std::process::id() == 0
    }
}

/// If not running as admin, relaunch the current binary with elevated
/// privileges and exit. On Linux this uses pkexec (graphical password
/// dialog) with sudo as a terminal fallback. On macOS it uses osascript
/// for a native macOS admin dialog. On Windows, UAC is handled by the
/// executable manifest / installer.
///
/// Pass --no-admin to skip elevation and run unprivileged (port 5353 only).
///
/// Returns false if the current process should exit (elevation was
/// requested and a new process will take over). Returns true if the
/// current process should continue (already admin, elevation skipped,
/// or elevation unavailable).
pub fn elevate_if_needed() -> bool {
    // User explicitly opted out of elevation.
    if std::env::args().any(|a| a == "--no-admin") {
        return true;
    }
    if is_admin() {
        return true;
    }
    // Prevent infinite loops: if --elevated was already passed, proceed anyway.
    if std::env::args().any(|a| a == "--elevated") {
        return true;
    }

    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(_) => return true,
    };

    if cfg!(target_os = "linux") {
        // pkexec shows a graphical password dialog on desktop Linux.
        if Command::new("pkexec").arg(&exe).arg("--elevated").spawn().is_ok() {
            return false;
        }
        // sudo falls back to a terminal password prompt.
        if Command::new("sudo").arg(&exe).arg("--elevated").spawn().is_ok() {
            return false;
        }
    } else if cfg!(target_os = "macos") {
        // osascript shows a native macOS administrator dialog.
        let exe_str = exe.to_string_lossy();
        let script = format!(
            "do shell script \"{} --elevated\" with administrator privileges",
            exe_str
        );
        if Command::new("osascript")
            .arg("-e")
            .arg(&script)
            .spawn()
            .is_ok()
        {
            return false;
        }
    }

    eprintln!(
        "WARNING: Could not obtain administrator rights. Port 53 and system DNS changes require admin."
    );
    eprintln!("  The blocker will run on port 5353 without admin. Use --no-admin to skip this prompt.");
    true
}

/// Apply the OS DNS to point at 127.0.0.1 so the sinkhole sees all traffic.
/// Best-effort per-platform. Returns an error message on failure.
pub fn apply_dns() -> Result<(), String> {
    if cfg!(target_os = "linux") {
        return apply_dns_linux();
    }
    if cfg!(target_os = "macos") {
        return apply_dns_macos();
    }
    if cfg!(target_os = "windows") {
        return apply_dns_windows();
    }
    Err("apply_dns not implemented on this platform".to_string())
}

fn apply_dns_linux() -> Result<(), String> {
    // Try systemd-resolved first.
    let ifaces = Command::new("resolvectl")
        .arg("dns")
        .output();
    let ok = if let Ok(out) = ifaces {
        let text = String::from_utf8_lossy(&out.stdout);
        let mut any = false;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("Link ") {
                let iface = rest.split_whitespace().next().unwrap_or("");
                if !iface.is_empty() && !iface.starts_with("lo") {
                    let st = Command::new("resolvectl")
                        .args(["dns", iface, "127.0.0.1"])
                        .status();
                    if matches!(st, Ok(s) if s.success()) {
                        any = true;
                    }
                }
            }
        }
        any
    } else {
        false
    };
    if ok {
        return Ok(());
    }
    // Fallback: write /etc/resolv.conf
    let path = Path::new("/etc/resolv.conf");
    let original = std::fs::read_to_string(path).unwrap_or_default();
    let backup = Path::new("/etc/resolv.conf.ublockos-backup");
    if !backup.exists() && path.exists() {
        let _ = std::fs::copy(path, backup);
    }
    let mut lines: Vec<&str> = original.lines().filter(|l| !l.trim_start().starts_with("nameserver")).collect();
    lines.insert(0, "nameserver 127.0.0.1");
    let new_text = lines.join("\n") + "\n";
    std::fs::write(path, new_text).map_err(|e| format!("writing /etc/resolv.conf: {}", e))?;
    Ok(())
}

fn apply_dns_macos() -> Result<(), String> {
    // Best effort: enumerate hardware ports and set DNS via networksetup.
    let out = Command::new("networksetup")
        .arg("-listallhardwareports")
        .output()
        .map_err(|e| format!("networksetup: {}", e))?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut any = false;
    let mut current_name: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Hardware Port: ") {
            current_name = Some(rest.trim().to_string());
        } else if let Some(rest) = trimmed.strip_prefix("Device: ") {
            let device = rest.trim();
            if let Some(name) = &current_name {
                if !name.contains("Bluetooth") && !name.contains("Thunderbolt") {
                    let st = Command::new("networksetup")
                        .args(["-setdnsservers", device, "127.0.0.1"])
                        .status();
                    if matches!(st, Ok(s) if s.success()) {
                        any = true;
                    }
                }
            }
            current_name = None;
        }
    }
    if any {
        Ok(())
    } else {
        Err("no network interface found to apply DNS to".to_string())
    }
}

fn apply_dns_windows() -> Result<(), String> {
    let out = Command::new("netsh")
        .args(["interface", "ipv4", "show", "interfaces"])
        .output()
        .map_err(|e| format!("netsh: {}", e))?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut any = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("----") || trimmed.starts_with("Idx") || trimmed.is_empty() {
            continue;
        }
        // Columns: Idx, Metric, MTU, State, Name
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if let Some(name) = parts.last() {
            let name = name.trim_matches(|c| c == '"' || c == ' ');
            if !name.is_empty() && name != "Loopback" && name != "Loopback Pseudo-Interface" {
                let st = Command::new("netsh")
                    .args(["interface", "ip", "set", "dns", "name=", name, "static", "127.0.0.1"])
                    .status();
                if matches!(st, Ok(s) if s.success()) {
                    any = true;
                }
            }
        }
    }
    if any {
        Ok(())
    } else {
        Err("no network interface found to apply DNS to".to_string())
    }
}

/// Restore the OS DNS to its previous state.
pub fn restore_dns() -> Result<(), String> {
    if cfg!(target_os = "linux") {
        return restore_dns_linux();
    }
    if cfg!(target_os = "macos") {
        return restore_dns_macos();
    }
    if cfg!(target_os = "windows") {
        return restore_dns_windows();
    }
    Err("restore_dns not implemented on this platform".to_string())
}

fn restore_dns_linux() -> Result<(), String> {
    // Try systemd-resolved revert.
    let ifaces = Command::new("resolvectl")
        .arg("dns")
        .output();
    let mut any = false;
    if let Ok(out) = ifaces {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("Link ") {
                let iface = rest.split_whitespace().next().unwrap_or("");
                if !iface.is_empty() && !iface.starts_with("lo") {
                    let st = Command::new("resolvectl")
                        .args(["revert", iface])
                        .status();
                    if matches!(st, Ok(s) if s.success()) {
                        any = true;
                    }
                }
            }
        }
    }
    // Fallback: restore /etc/resolv.conf from backup.
    let path = Path::new("/etc/resolv.conf");
    let backup = Path::new("/etc/resolv.conf.ublockos-backup");
    if backup.exists() {
        match std::fs::copy(backup, path) {
            Ok(_) => any = true,
            Err(e) => return Err(format!("restoring /etc/resolv.conf: {}", e)),
        }
    }
    if any {
        Ok(())
    } else {
        Err("could not restore system DNS".to_string())
    }
}

fn restore_dns_macos() -> Result<(), String> {
    let out = Command::new("networksetup")
        .arg("-listallhardwareports")
        .output()
        .map_err(|e| format!("networksetup: {}", e))?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut any = false;
    let mut current_name: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Hardware Port: ") {
            current_name = Some(rest.trim().to_string());
        } else if let Some(rest) = trimmed.strip_prefix("Device: ") {
            let device = rest.trim();
            if let Some(name) = &current_name {
                if !name.contains("Bluetooth") && !name.contains("Thunderbolt") {
                    let st = Command::new("networksetup")
                        .args(["-setdnsservers", device, "Empty"])
                        .status();
                    if matches!(st, Ok(s) if s.success()) {
                        any = true;
                    }
                }
            }
            current_name = None;
        }
    }
    if any {
        Ok(())
    } else {
        Err("no network interface found to restore DNS on".to_string())
    }
}

fn restore_dns_windows() -> Result<(), String> {
    let out = Command::new("netsh")
        .args(["interface", "ipv4", "show", "interfaces"])
        .output()
        .map_err(|e| format!("netsh: {}", e))?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut any = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("----") || trimmed.starts_with("Idx") || trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if let Some(name) = parts.last() {
            let name = name.trim_matches(|c| c == '"' || c == ' ');
            if !name.is_empty() && name != "Loopback" && name != "Loopback Pseudo-Interface" {
                let st = Command::new("netsh")
                    .args(["interface", "ip", "set", "dns", "name=", name, "dhcp"])
                    .status();
                if matches!(st, Ok(s) if s.success()) {
                    any = true;
                }
            }
        }
    }
    if any {
        Ok(())
    } else {
        Err("could not restore system DNS".to_string())
    }
}

// ---------------------------------------------------------------------------
// DNS sinkhole
// ---------------------------------------------------------------------------
pub struct DnsStats {
    pub queries: AtomicUsize,
    pub blocked: AtomicUsize,
}

impl Default for DnsStats {
    fn default() -> Self {
        Self {
            queries: AtomicUsize::new(0),
            blocked: AtomicUsize::new(0),
        }
    }
}

pub fn parse_question(data: &[u8]) -> Option<(String, u16, u16, usize)> {
    if data.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([data[4], data[5]]);
    if qdcount < 1 {
        return None;
    }
    let mut off = 12usize;
    let mut name = String::new();
    loop {
        if off >= data.len() {
            return None;
        }
        let ln = data[off] as usize;
        if ln == 0 {
            off += 1;
            break;
        }
        if ln & 0xC0 == 0xC0 || off + 1 + ln > data.len() {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(&data[off + 1..off + 1 + ln]));
        off += 1 + ln;
    }
    if off + 4 > data.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([data[off], data[off + 1]]);
    let qclass = u16::from_be_bytes([data[off + 2], data[off + 3]]);
    Some((name.to_ascii_lowercase(), qtype, qclass, off + 4))
}

pub fn build_response(data: &[u8], qend: usize, rcode: u16, answers: &[u8], ancount: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(qend + answers.len());
    out.extend_from_slice(&data[0..2]);
    out.extend_from_slice(&(0x8180u16 | rcode).to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&data[12..qend]);
    out.extend_from_slice(answers);
    out
}

pub fn blocked_response(data: &[u8], qtype: u16, qend: usize) -> Vec<u8> {
    let rdata: &[u8] = if qtype == 1 {
        &[0, 0, 0, 0]
    } else if qtype == 28 {
        &[0u8; 16]
    } else {
        return build_response(data, qend, 3, &[], 0);
    };
    let mut ans = Vec::with_capacity(12 + rdata.len());
    ans.extend_from_slice(&[0xC0, 0x0C]);
    ans.extend_from_slice(&qtype.to_be_bytes());
    ans.extend_from_slice(&1u16.to_be_bytes());
    ans.extend_from_slice(&60u32.to_be_bytes());
    ans.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    ans.extend_from_slice(rdata);
    build_response(data, qend, 0, &ans, 1)
}

pub fn forward_query(data: &[u8], upstreams: &[String]) -> Option<Vec<u8>> {
    for ip in upstreams {
        let target = format!("{}:53", ip);
        let sock = match UdpSocket::bind("0.0.0.0:0") {
            Ok(s) => s,
            Err(_) => continue,
        };
        if sock.connect(&target).is_err() {
            continue;
        }
        let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
        if sock.send(data).is_err() {
            continue;
        }
        let mut buf = vec![0u8; 8192];
        if let Ok((n, _)) = sock.recv_from(&mut buf) {
            buf.truncate(n);
            return Some(buf);
        }
    }
    None
}

pub fn handle_query(
    data: &[u8],
    blocked: &DomainSet,
    exceptions: &DomainSet,
    upstreams: &[String],
    stats: &DnsStats,
) -> Option<Vec<u8>> {
    let (name, qtype, qclass, qend) = parse_question(data)?;
    stats.queries.fetch_add(1, Ordering::Relaxed);
    if qclass == 1 && is_blocked(&name, blocked, exceptions) {
        stats.blocked.fetch_add(1, Ordering::Relaxed);
        return Some(blocked_response(data, qtype, qend));
    }
    match forward_query(data, upstreams) {
        Some(resp) => Some(resp),
        None => Some(build_response(data, qend, 2, &[], 0)),
    }
}

/// A startable/stoppable DNS sinkhole service that reports blocked domains
/// through an mpsc channel for the GUI to display.
pub struct DnsService {
    bind: String,
    port: u16,
    upstreams: Vec<String>,
    blocked: Arc<DomainSet>,
    exceptions: Arc<DomainSet>,
    running: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
    tx: mpsc::Sender<String>,
    rx: mpsc::Receiver<String>,
    stats: Arc<DnsStats>,
}

impl DnsService {
    pub fn new(
        bind: &str,
        port: u16,
        upstreams: Vec<String>,
        blocked: Arc<DomainSet>,
        exceptions: Arc<DomainSet>,
    ) -> Self {
        let (tx, rx) = mpsc::channel();
        Self {
            bind: bind.to_string(),
            port,
            upstreams,
            blocked,
            exceptions,
            running: Arc::new(AtomicBool::new(false)),
            handle: None,
            tx,
            rx,
            stats: Arc::new(DnsStats::default()),
        }
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn upstreams(&self) -> &Vec<String> {
        &self.upstreams
    }

    pub fn stats(&self) -> (usize, usize) {
        (
            self.stats.queries.load(Ordering::Relaxed),
            self.stats.blocked.load(Ordering::Relaxed),
        )
    }

    /// Receive any blocked domains reported since the last call (non-blocking).
    pub fn try_recv_blocked(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        loop {
            match self.rx.try_recv() {
                Ok(domain) => out.push(domain),
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => break,
            }
        }
        out
    }

    pub fn start(&mut self) -> Result<(), String> {
        if self.is_running() {
            return Ok(());
        }
        let addr: SocketAddr = match format!("{}:{}", self.bind, self.port).parse() {
            Ok(a) => a,
            Err(e) => return Err(format!("bad bind address: {}", e)),
        };
        let socket = match UdpSocket::bind(addr) {
            Ok(s) => s,
            Err(e) => {
                return Err(format!(
                    "cannot bind {} ({}). Port 53 needs administrator rights: {}",
                    addr, e, admin_hint()
                ));
            }
        };
        let _ = socket.set_read_timeout(Some(Duration::from_millis(500)));
        let running = Arc::clone(&self.running);
        running.store(true, Ordering::Relaxed);
        let socket = Arc::new(socket);
        let blocked = Arc::clone(&self.blocked);
        let exceptions = Arc::clone(&self.exceptions);
        let upstreams = Arc::new(self.upstreams.clone());
        let stats = Arc::clone(&self.stats);
        let tx = self.tx.clone();
        let bind = self.bind.clone();
        let port = self.port;
        let handle = thread::spawn(move || {
            let mut buf = vec![0u8; 4096];
            while running.load(Ordering::Relaxed) {
                match socket.recv_from(&mut buf) {
                    Ok((n, src)) => {
                        let data: Vec<u8> = buf[..n].to_vec();
                        let sock = Arc::clone(&socket);
                        let b = Arc::clone(&blocked);
                        let ex = Arc::clone(&exceptions);
                        let up = Arc::clone(&upstreams);
                        let st = Arc::clone(&stats);
                        let tx2 = tx.clone();
                        thread::spawn(move || {
                            if let Some(resp) = handle_query(&data, &b, &ex, &up, &st) {
                                let _ = sock.send_to(&resp, src);
                            }
                            // Report blocked domain to GUI
                            if let Some((name, _qtype, _qclass, _qend)) = parse_question(&data) {
                                if is_blocked(&name, &b, &ex) {
                                    let _ = tx2.send(format!("{} (A) blocked", name));
                                }
                            }
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => continue,
                    Err(_) => continue,
                }
            }
            let _ = bind;
            let _ = port;
        });
        self.handle = Some(handle);
        Ok(())
    }

    pub fn stop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for DnsService {
    fn drop(&mut self) {
        self.stop();
    }
}

// ---------------------------------------------------------------------------
// CLI helpers
// ---------------------------------------------------------------------------
pub fn opt_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

pub fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

pub fn count_lines(path: &Path) -> Option<usize> {
    let f = File::open(path).ok()?;
    let r = BufReader::new(f);
    Some(r.lines().filter(|l| l.is_ok() && !l.as_ref().unwrap().trim().is_empty()).count())
}
