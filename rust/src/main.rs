//! uBlock OS (Rust edition) - OS-wide ad & tracker blocking using
//! uBlock Origin filter lists. Unofficial community tool, not affiliated
//! with the uBlock Origin project.
//!
//! Design goals: light on RAM, fast startup, zero external crates.
//! Domains are stored in ONE byte arena plus a sorted (offset,len) index:
//! 103k domains ~= 2.3 MB of bytes + ~0.8 MB of index, no per-domain
//! allocation, and lookups are binary searches over suffixes of the name.
//! Loading the precompiled blocklist is a single streaming pass.
//!
//! Modes:
//!   run           local DNS sinkhole on 127.0.0.1:53 (point OS DNS here)
//!   install-hosts write blocked domains into the OS hosts file instead

use std::borrow::Cow;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const VERSION: &str = "1.0.0";
const APP_DIR: &str = ".ublock-os";
const BEGIN_MARK: &str = "# === BEGIN ublock-os managed block (remove with: osblocker restore-hosts) ===";
const END_MARK: &str = "# === END ublock-os managed block ===";

const SOURCES: &[(&str, &str, Option<&str>)] = &[
    ("easylist", "https://easylist.to/easylist/easylist.txt", None),
    ("easyprivacy", "https://easylist.to/easylist/easyprivacy.txt", None),
    ("ubo-filters", "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters.txt", Some("filters.txt")),
    ("ubo-privacy", "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/privacy.txt", Some("privacy.txt")),
    ("ubo-badware", "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/badware.txt", Some("badware.txt")),
    ("ubo-resource-abuse", "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/resource-abuse.txt", Some("resource-abuse.txt")),
    ("peterlowe", "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=plain&showall=1&mimetype=plaintext", None),
];

const SKIP_NAMES: &[&str] = &[
    "localhost", "localhost.localdomain", "broadcasthost",
    "ip6-localhost", "ip6-loopback", "ip6-allnodes", "ip6-allrouters",
    "ip6-allhosts", "local", "home", "router", "gateway",
];

// ---------------------------------------------------------------------------
// Memory-light domain set: single arena + sorted index
// ---------------------------------------------------------------------------
#[derive(Default)]
struct DomainSet {
    arena: Vec<u8>,
    index: Vec<(u32, u32)>, // (offset, len), sorted by domain bytes after finish()
}

impl DomainSet {
    fn new() -> Self {
        Self::default()
    }

    fn add(&mut self, dom: &str) {
        let off = self.arena.len() as u32;
        self.arena.extend_from_slice(dom.as_bytes());
        self.index.push((off, dom.len() as u32));
    }

    fn slice<'a>(&'a self, e: &(u32, u32)) -> &'a [u8] {
        &self.arena[e.0 as usize..(e.0 + e.1) as usize]
    }

    fn finish(&mut self) {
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

    fn contains(&self, needle: &str) -> bool {
        let needle = needle.as_bytes();
        self.index
            .binary_search_by(|e| self.slice(e).cmp(needle))
            .is_ok()
    }

    fn len(&self) -> usize {
        self.index.len()
    }

    fn retain_not_in(&mut self, other: &DomainSet) {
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

    fn iter_str(&self) -> impl Iterator<Item = &str> {
        self.index
            .iter()
            .filter_map(move |e| std::str::from_utf8(self.slice(e)).ok())
    }

    fn memory_bytes(&self) -> usize {
        self.arena.capacity() + self.index.capacity() * std::mem::size_of::<(u32, u32)>()
    }
}

fn is_blocked(name: &str, blocked: &DomainSet, exceptions: &DomainSet) -> bool {
    // Suffix walk: full name, then after each dot. Closest match wins,
    // so a specific exception beats a blocked parent and vice versa.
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

fn has_exception_suffix(domain: &str, exceptions: &DomainSet) -> bool {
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
fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn user_dir() -> PathBuf {
    match home_dir() {
        Some(h) => h.join(APP_DIR),
        None => PathBuf::from(APP_DIR),
    }
}

fn lists_cache_dir() -> PathBuf {
    user_dir().join("lists")
}

fn vendor_filters_dir() -> Option<PathBuf> {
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

fn hosts_path() -> PathBuf {
    if cfg!(target_os = "windows") {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        PathBuf::from(root).join(r"System32\drivers\etc\hosts")
    } else {
        PathBuf::from("/etc/hosts")
    }
}

// ---------------------------------------------------------------------------
// Filter parsing (same rules as the Python edition):
//   ||ads.example.com^           -> block domain        (kept)
//   ||www.youtube.com/watch?...  -> path-specific, skip (would break YouTube)
//   example.com##.ad             -> cosmetic, skip
//   /regex/, *wildcard*          -> skip
// ---------------------------------------------------------------------------
#[derive(Default)]
struct Stats {
    domain_rules: u64,
    hosts_rules: u64,
    skipped_cosmetic: u64,
    skipped_path: u64,
    skipped_pattern: u64,
    skipped_option: u64,
}

/// True only if every $option is a plain resource-type/party modifier.
/// Rules restricted to specific sites ($domain=...) or that MODIFY rather
/// than block ($removeparam, $replace, $redirect, $csp, ...) are skipped:
/// flattening them to a global block/unblock would e.g. block youtube.com
/// (||youtube.com^$removeparam=pp) or unblock doubleclick.net everywhere
/// (@@||doubleclick.net^$script,domain=arcai.com is site-local only).
fn options_are_plain_block(opts: &str) -> bool {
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

fn valid_domain<'a>(raw: &'a str) -> Option<Cow<'a, str>> {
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
    let mut tld_len = 0usize;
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
        tld_len = label.len();
        if !label.bytes().all(|b| b.is_ascii_alphabetic()) {
            tld_len = 0; // not a TLD-ish final label; checked after loop via last label below
        }
    }
    let last = s.rsplit('.').next()?;
    if last.len() < 2 || !last.bytes().all(|b| b.is_ascii_alphabetic()) {
        let _ = tld_len;
        return None;
    }
    Some(cow)
}

fn is_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 3
                && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<u16>().map(|v| v <= 255).unwrap_or(false)
        })
}

fn parse_filter_line(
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

fn parse_list_file(path: &Path, blocked: &mut DomainSet, exceptions: &mut DomainSet) -> std::io::Result<Stats> {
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
fn curl_fetch(url: &str, dest: &Path) -> bool {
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

fn resolve_source(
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
        println!("  downloading {} ...", name);
        if curl_fetch(url, &cache) && cache.is_file() {
            return Some((cache, "downloaded"));
        }
        println!("  {}: download failed (curl missing or network error)", name);
    }
    None
}

fn save_blocklist(blocked: &DomainSet, exceptions: &DomainSet) -> std::io::Result<()> {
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
                    // blocklist.txt lines are already validated domains
                    set.add(t);
                }
            }
        }
    }
    set.finish();
    Some(set)
}

fn load_blocklist() -> Option<(DomainSet, DomainSet)> {
    let dir = user_dir();
    let blocked = load_set_file(&dir.join("blocklist.txt"))?;
    let exceptions = load_set_file(&dir.join("exceptions.txt")).unwrap_or_default();
    Some((blocked, exceptions))
}

fn compile_blocklist(do_fetch: bool) -> (DomainSet, DomainSet) {
    let started = Instant::now();
    let mut blocked = DomainSet::new();
    let mut exceptions = DomainSet::new();
    for (name, url, vendor_rel) in SOURCES {
        let before = blocked.len();
        match resolve_source(name, url, *vendor_rel, do_fetch) {
            Some((path, origin)) => match parse_list_file(&path, &mut blocked, &mut exceptions) {
                Ok(st) => println!(
                    "  {} ({}): +{} domains [{} domain rules, {} hosts rules, skipped {} cosmetic / {} path-only / {} pattern / {} site-or-modify options]",
                    name, origin, blocked.len() - before, st.domain_rules, st.hosts_rules,
                    st.skipped_cosmetic, st.skipped_path, st.skipped_pattern, st.skipped_option
                ),
                Err(e) => println!("  {}: cannot read {:?}: {}", name, path, e),
            },
            None => println!("  {}: MISSING (no vendored/cache copy{})", name, if do_fetch { " and download failed" } else { " (downloads disabled)" }),
        }
    }
    // User custom domains (~/.ublock-os/custom.txt): always applied on
    // compile so they survive list updates.
    let custom_path = user_dir().join("custom.txt");
    if custom_path.is_file() {
        let before = blocked.len();
        match parse_list_file(&custom_path, &mut blocked, &mut exceptions) {
            Ok(_) => println!(
                "  custom (~/.ublock-os/custom.txt): +{} domains",
                blocked.len() - before
            ),
            Err(e) => println!("  custom: cannot read {:?}: {}", custom_path, e),
        }
    }
    blocked.finish();
    exceptions.finish();
    blocked.retain_not_in(&exceptions);
    match save_blocklist(&blocked, &exceptions) {
        Ok(()) => println!(
            "Saved {} domains ({} exceptions) to {:?} in {:.2}s - in-memory footprint {:.1} MiB",
            blocked.len(), exceptions.len(), user_dir().join("blocklist.txt"),
            started.elapsed().as_secs_f64(),
            (blocked.memory_bytes() + exceptions.memory_bytes()) as f64 / 1048576.0
        ),
        Err(e) => println!("WARNING: could not save blocklist: {}", e),
    }
    (blocked, exceptions)
}

// ---------------------------------------------------------------------------
// Hosts-file mode
// ---------------------------------------------------------------------------
fn write_hosts_preview(path: &Path, blocked: &DomainSet, exceptions: &DomainSet) -> std::io::Result<usize> {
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

fn strip_managed(text: &str) -> String {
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

fn cmd_install_hosts(args: &[String]) -> i32 {
    let (blocked, exceptions) = match load_blocklist() {
        Some(v) => v,
        None => compile_blocklist(true),
    };
    if let Some(out) = opt_value(args, "--output") {
        match write_hosts_preview(Path::new(&out), &blocked, &exceptions) {
            Ok(n) => {
                println!("Wrote {} host entries to {} (preview only, system hosts untouched).", n, out);
                0
            }
            Err(e) => { println!("ERROR writing {}: {}", out, e); 2 }
        }
    } else {
        match install_hosts_system(&blocked, &exceptions) {
            Ok(n) => {
                println!("Installed {} blocked domains into {}. Effective immediately, no reboot.", n, hosts_path().display());
                0
            }
            Err(e) => {
                println!("ERROR: {} ({})", e, admin_hint());
                2
            }
        }
    }
}

fn admin_hint() -> &'static str {
    if cfg!(target_os = "windows") {
        "re-run from an elevated (Administrator) terminal"
    } else {
        "re-run with sudo"
    }
}

fn install_hosts_system(blocked: &DomainSet, exceptions: &DomainSet) -> std::io::Result<usize> {
    let path = hosts_path();
    let backup = {
        let mut s = path.clone().into_os_string();
        s.push(".ublockos-backup");
        PathBuf::from(s)
    };
    let original = std::fs::read_to_string(&path).unwrap_or_default();
    if !original.contains(BEGIN_MARK) && !backup.exists() && path.exists() {
        std::fs::copy(&path, &backup)?;
        println!("Backed up original hosts to {}", backup.display());
    }
    let mut preview = Vec::new();
    write_hosts_preview_to_vec(&mut preview, blocked, exceptions);
    let block = String::from_utf8_lossy(&preview).into_owned();
    let new_text = format!("{}\n\n{}", strip_managed(&original).trim_end(), block);
    std::fs::write(&path, new_text)?;
    Ok(block.lines().filter(|l| l.starts_with("0.0.0.0 ")).count())
}

fn write_hosts_preview_to_vec(out: &mut Vec<u8>, blocked: &DomainSet, exceptions: &DomainSet) {
    let _ = writeln!(out, "{}", BEGIN_MARK);
    for dom in blocked.iter_str() {
        if !has_exception_suffix(dom, exceptions) {
            let _ = writeln!(out, "0.0.0.0 {}", dom);
        }
    }
    let _ = writeln!(out, "{}", END_MARK);
}

fn cmd_restore_hosts() -> i32 {
    let path = hosts_path();
    let mut backup_os = path.clone().into_os_string();
    backup_os.push(".ublockos-backup");
    let backup = PathBuf::from(backup_os);
    if backup.exists() {
        match std::fs::copy(&backup, &path) {
            Ok(_) => { println!("Restored {} from backup {}", path.display(), backup.display()); return 0; }
            Err(e) => { println!("ERROR restoring hosts ({}): {}", admin_hint(), e); return 2; }
        }
    }
    match std::fs::read_to_string(&path) {
        Ok(original) => {
            let cleaned = strip_managed(&original);
            if cleaned != original {
                match std::fs::write(&path, cleaned) {
                    Ok(()) => { println!("Removed ublock-os block from {}", path.display()); 0 }
                    Err(e) => { println!("ERROR writing hosts ({}): {}", admin_hint(), e); 2 }
                }
            } else {
                println!("No ublock-os entries found in hosts file.");
                0
            }
        }
        Err(e) => { println!("Cannot read {}: {}", path.display(), e); 2 }
    }
}

// ---------------------------------------------------------------------------
// DNS sinkhole
// ---------------------------------------------------------------------------
struct DnsStats {
    queries: AtomicUsize,
    blocked: AtomicUsize,
}

fn parse_question(data: &[u8]) -> Option<(String, u16, u16, usize)> {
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

fn build_response(data: &[u8], qend: usize, rcode: u16, answers: &[u8], ancount: u16) -> Vec<u8> {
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

fn blocked_response(data: &[u8], qtype: u16, qend: usize) -> Vec<u8> {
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

fn forward_query(data: &[u8], upstreams: &[String]) -> Option<Vec<u8>> {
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

fn handle_query(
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
        println!("[block] {}", name);
        return Some(blocked_response(data, qtype, qend));
    }
    match forward_query(data, upstreams) {
        Some(resp) => Some(resp),
        None => Some(build_response(data, qend, 2, &[], 0)),
    }
}

static RUNNING: AtomicBool = AtomicBool::new(true);

fn cmd_run(args: &[String]) -> i32 {
    let started = Instant::now();
    let (blocked, exceptions) = match load_blocklist() {
        Some(v) => v,
        None => {
            println!("No compiled blocklist found - compiling (downloads lists if needed) ...");
            compile_blocklist(true)
        }
    };
    let mem = blocked.memory_bytes() + exceptions.memory_bytes();
    println!(
        "Loaded {} blocked domains ({} exceptions) in {:.1} ms - blocklist in memory: {:.2} MiB",
        blocked.len(), exceptions.len(), started.elapsed().as_secs_f64() * 1000.0, mem as f64 / 1048576.0
    );
    let bind = opt_value(args, "--bind").unwrap_or_else(|| "127.0.0.1".to_string());
    let port: u16 = opt_value(args, "--port").and_then(|s| s.parse().ok()).unwrap_or(53);
    let upstreams: Vec<String> = opt_value(args, "--upstream")
        .unwrap_or_else(|| "1.1.1.1,8.8.8.8".to_string())
        .split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    let addr: SocketAddr = match format!("{}:{}", bind, port).parse() {
        Ok(a) => a,
        Err(e) => { println!("ERROR: bad bind address: {}", e); return 2; }
    };
    let socket = match UdpSocket::bind(addr) {
        Ok(s) => s,
        Err(e) => {
            println!("ERROR: cannot bind {} ({}). Port 53 needs administrator rights: {}", addr, e, admin_hint());
            println!("  Test without admin with:  ublock-os-rust run --port 5353");
            return 2;
        }
    };
    let _ = socket.set_read_timeout(Some(Duration::from_millis(500)));
    println!("DNS sinkhole listening on {} - forwarding to {}", addr, upstreams.join(", "));
    println!("Point your OS DNS at 127.0.0.1 and keep this running (see README). Ctrl+C to stop.");
    let socket = Arc::new(socket);
    let blocked = Arc::new(blocked);
    let exceptions = Arc::new(exceptions);
    let upstreams = Arc::new(upstreams);
    let stats = Arc::new(DnsStats { queries: AtomicUsize::new(0), blocked: AtomicUsize::new(0) });
    let mut buf = vec![0u8; 4096];
    while RUNNING.load(Ordering::Relaxed) {
        let (n, _src) = match socket.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => continue,
            Err(_) => continue,
        };
        let data: Vec<u8> = buf[..n].to_vec();
        let sock = Arc::clone(&socket);
        let b = Arc::clone(&blocked);
        let ex = Arc::clone(&exceptions);
        let up = Arc::clone(&upstreams);
        let st = Arc::clone(&stats);
        std::thread::spawn(move || {
            if let Some(resp) = handle_query(&data, &b, &ex, &up, &st) {
                let _ = sock.send_to(&resp, _src);
            }
        });
    }
    println!("Queries: {}  Blocked: {}", stats.queries.load(Ordering::Relaxed), stats.blocked.load(Ordering::Relaxed));
    0
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------
fn opt_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn count_lines(path: &Path) -> Option<usize> {
    let f = File::open(path).ok()?;
    let r = BufReader::new(f);
    Some(r.lines().filter(|l| l.is_ok() && !l.as_ref().unwrap().trim().is_empty()).count())
}

fn print_help() {
    println!(
"uBlock OS (Rust) {v} - OS-wide ad/tracker blocking with uBlock Origin filter lists

USAGE:
  ublock-os-rust <command> [options]

COMMANDS:
  compile [--no-fetch]     Build the domain blocklist from vendored/cached/downloaded lists
  fetch                    (Re)download all filter lists with curl into the cache
  run [--port 53] [--bind 127.0.0.1] [--upstream 1.1.1.1,8.8.8.8]
                           Start the local DNS sinkhole (admin needed for port 53)
  hosts [--output FILE]    Write a hosts-file preview (default: hosts.blocked)
  install-hosts            Install into the OS hosts file (admin; backs up first)
  restore-hosts            Remove ublock-os entries from the OS hosts file (admin)
  test DOMAIN...           Show whether domains would be blocked
  status                   Show blocklist and platform status
  --help / --version

EXAMPLES:
  ublock-os-rust compile
  sudo ublock-os-rust run            # then point your DNS at 127.0.0.1
  ublock-os-rust run --port 5353     # unprivileged test
  sudo ublock-os-rust install-hosts  # no-daemon alternative",
        v = VERSION
    );
}

fn main() {
    std::process::exit(real_main());
}

fn real_main() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || has_flag(&args, "--help") || has_flag(&args, "-h") || args[0] == "help" {
        print_help();
        return if args.is_empty() { 0 } else { 0 };
    }
    if has_flag(&args, "--version") || args[0] == "version" {
        println!("ublock-os-rust {}", VERSION);
        return 0;
    }
    let cmd = args[0].as_str();
    let rest = &args[1..];
    match cmd {
        "compile" => {
            let _ = compile_blocklist(!has_flag(rest, "--no-fetch"));
            0
        }
        "fetch" => {
            let mut ok = 0;
            for (name, url, _) in SOURCES {
                let dest = lists_cache_dir().join(format!("{}.txt", name));
                print!("Downloading {} ... ", name);
                if curl_fetch(url, &dest) { println!("ok"); ok += 1; } else { println!("FAILED (network/curl?)"); }
            }
            println!("{}/{} lists cached in {:?}", ok, SOURCES.len(), lists_cache_dir());
            if ok == 0 { 2 } else { 0 }
        }
        "run" => cmd_run(rest),
        "hosts" => {
            let out = opt_value(rest, "--output").unwrap_or_else(|| "hosts.blocked".to_string());
            match load_blocklist() {
                Some((b, e)) => match write_hosts_preview(Path::new(&out), &b, &e) {
                    Ok(n) => { println!("Wrote {} host entries to {} (preview only).", n, out); 0 }
                    Err(err) => { println!("ERROR writing {}: {}", out, err); 2 }
                },
                None => { compile_blocklist(true); println!("Compiled. Re-run: hosts"); 2 }
            }
        }
        "install-hosts" => cmd_install_hosts(rest),
        "restore-hosts" => cmd_restore_hosts(),
        "test" => {
            if rest.is_empty() {
                println!("Usage: ublock-os-rust test DOMAIN...");
                return 2;
            }
            let started = Instant::now();
            let (blocked, exceptions) = match load_blocklist() {
                Some(v) => v,
                None => compile_blocklist(false),
            };
            println!("(loaded {} domains in {:.1} ms, {:.2} MiB)",
                     blocked.len(), started.elapsed().as_secs_f64() * 1000.0,
                     (blocked.memory_bytes() + exceptions.memory_bytes()) as f64 / 1048576.0);
            for d in rest {
                println!("{:35} -> {}", d, if is_blocked(&d.to_ascii_lowercase(), &blocked, &exceptions) { "BLOCKED" } else { "allowed" });
            }
            0
        }
        "status" => {
            let dir = user_dir();
            println!("ublock-os-rust {}", VERSION);
            println!("User dir: {:?}", dir);
            match count_lines(&dir.join("blocklist.txt")) {
                Some(n) => println!("Blocklist: {} domains (cached)", n),
                None => println!("Blocklist: none - run: ublock-os-rust compile"),
            }
            println!("Vendored uAssets: {:?}", vendor_filters_dir());
            println!("System hosts: {}", hosts_path().display());
            println!("Lists cache: {:?}", lists_cache_dir());
            0
        }
        other => {
            println!("Unknown command: {}\n", other);
            print_help();
            2
        }
    }
}
