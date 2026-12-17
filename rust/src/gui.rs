//! uBlock OS - graphical web GUI (Rust, stdlib-only).
//!
//! Serves a local HTTP dashboard styled 1:1 like the UBlock Origin extension
//! popup/dashboard, and opens it in the user's default browser. No system GUI
//! libraries needed - it runs on any machine with a web browser.
//!
//! Built with `cargo build --release --bin ublock-os-gui --features gui`.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;

use ublock_os_rust::*;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const WEB_PORT_DEFAULT: u16 = 34567;
const DNS_PORT_DEFAULT: u16 = 5353; // unprivileged port - no admin needed

struct GuiState {
    dns: DnsService,
    blocked_log: Vec<String>,
    max_log: usize,
}

fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t")
}

fn u32_json(n: usize) -> String {
    n.to_string()
}

// ---------------------------------------------------------------------------
// HTML dashboard (styled 1:1 like UBlock Origin's popup)
// ---------------------------------------------------------------------------
fn render_html(state: &GuiState) -> String {
    let running = state.dns.is_running();
    let (queries, blocked_q) = state.dns.stats();
    let (blocked_count, exception_count) = match load_blocklist() {
        Some((b, e)) => (b.len(), e.len()),
        None => (0, 0),
    };

    let power_class = if running { "on" } else { "off" };
    let power_text = if running { "ON" } else { "OFF" };
    let power_color = if running { "#568ff4" } else { "#54545c" };

    // Build the recently-blocked list HTML.
    let mut log_html = String::new();
    if state.blocked_log.is_empty() {
        log_html.push_str(
            "<div class=\"empty\">No blocked queries yet &#8212; start the blocker and browse.</div>",
        );
    } else {
        for entry in &state.blocked_log {
            // entry looks like "example.com (A) blocked"
            let domain = entry.split_whitespace().next().unwrap_or(entry);
            log_html.push_str(&format!(
                "<div class=\"log-row\">\
                 <span class=\"dot\"></span>\
                 <span class=\"domain\">{}</span>\
                 <span class=\"action\"><button class=\"wl-btn\" onclick=\"whitelist('{}')\">&#215;</button></span>\
                 </div>",
                html_escape(domain),
                html_escape(domain)
            ));
        }
    }

    let status_msg = if running {
        format!("Listening on 127.0.0.1:{}", state.dns.port())
    } else {
        "Stopped".to_string()
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>uBlock OS</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    background: #1b1b23;
    color: #aaaab4;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    font-size: 13px;
    line-height: 1.4;
  }}
  .wrap {{ max-width: 640px; margin: 0 auto; padding: 16px 14px 40px; }}
  header {{
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 10px 0;
  }}
  .logo {{ width: 32px; height: 32px; border-radius: 6px; background: #2f2f3b; display: inline-block; }}
  h1 {{ font-size: 17px; font-weight: 700; color: #aaaab4; margin: 0 4px 0 0; letter-spacing: 0.2px; }}
  .sub {{ font-size: 11px; color: #7a7a82; margin: 0; }}
  .version {{ font-size: 10px; color: #54545c; margin-left: auto; }}
  hr {{ border: none; border-top: 1px solid #3a3a46; margin: 12px 0; }}
  .power {{ display: flex; align-items: center; gap: 12px; margin-bottom: 6px; }}
  .power-btn {{
    width: 60px; height: 60px;
    border-radius: 50%;
    border: 3px solid {power_color};
    color: {power_color};
    background: transparent;
    cursor: pointer;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 11px; font-weight: 800;
    transition: all 0.15s;
  }}
  .power-btn:hover {{ filter: brightness(1.25); }}
  .power-btn:active {{ transform: scale(0.95); }}
  .power-btn.on {{ color: #568ff4; border-color: #568ff4; }}
  .power-btn.off {{ color: #54545c; border-color: #54545c; }}
  .power-text {{ font-size: 12px; font-weight: 700; color: #aaaab4; }}
  .stats {{ display: flex; gap: 10px; background: #2f2f3b; border: 1px solid #3a3a46; border-radius: 8px; padding: 10px 12px; margin-bottom: 10px; }}
  .stat {{ flex: 1; }}
  .stat-big {{ font-size: 20px; font-weight: 800; color: #fff; }}
  .stat-label {{ font-size: 10px; color: #7a7a82; margin-top: 2px; }}
  .stat-red {{ color: #800000; }}
  .actions {{ display: flex; gap: 8px; margin-bottom: 10px; flex-wrap: wrap; }}
  button {{
    background: #2f2f3b; color: #aaaab4; border: 1px solid #3a3a46;
    border-radius: 6px; padding: 6px 12px; font-size: 12px; cursor: pointer;
  }}
  button:hover {{ background: #3a3a46; border-color: #aaaab4; }}
  button.primary {{ background: #568ff4; color: #fff; border-color: #568ff4; }}
  button.primary:hover {{ background: #6ba3f6; }}
  button.danger {{ color: #800000; }}
  .log-section {{ margin-bottom: 10px; }}
  .section-title {{
    font-size: 10px; font-weight: 700; color: #7a7a82;
    letter-spacing: 0.6px; text-transform: uppercase; margin-bottom: 6px;
  }}
  .log {{ background: #1b1b23; border: 1px solid #3a3a46; border-radius: 8px; max-height: 240px; overflow-y: auto; padding: 6px; }}
  .log-row {{
    display: flex; align-items: center; gap: 8px; padding: 5px 6px;
    border-radius: 6px; font-size: 12px;
  }}
  .log-row:hover {{ background: #24242a; }}
  .dot {{ width: 7px; height: 7px; background: #800000; border-radius: 50%; flex-shrink: 0; }}
  .domain {{ flex: 1; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: #aaaab4; }}
  .action {{ flex-shrink: 0; }}
  .wl-btn {{ background: transparent; color: #54545c; border: none; padding: 0 4px; font-size: 14px; line-height: 1; }}
  .wl-btn:hover {{ color: #a02020; }}
  .empty {{ color: #7a7a82; font-size: 12px; padding: 10px; text-align: center; }}
  .controls {{ display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 8px; }}
  .field {{
    display: flex; align-items: center; gap: 6px;
  }}
  .field label {{ font-size: 11px; color: #7a7a82; }}
  input {{
    background: #2f2f3b; color: #aaaab4; border: 1px solid #3a3a46;
    border-radius: 4px; padding: 4px 8px; font-size: 12px; font-family: inherit;
  }}
  input:focus {{ border-color: #568ff4; outline: none; }}
  .result {{ font-weight: 700; margin-left: 8px; }}
  .result.blocked {{ color: #f48771; }}
  .result.allowed {{ color: #4caf50; }}
  code {{ background: #24242a; color: #568ff4; padding: 1px 4px; border-radius: 3px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; }}
  .manual-hint {{
    margin-top: 8px; padding: 8px 10px; background: #24242a; border: 1px dashed #3a3a46;
    border-radius: 6px; font-size: 11px; color: #7a7a82;
  }}
  .manual-hint strong {{ color: #aaaab4; }}
  .manual-hint code {{ color: #568ff4; }}
  .battery {{ font-size: 11px; color: #7a7a82; margin-bottom: 8px; }}
  footer {{ font-size: 10px; color: #7a7a82; margin-top: 14px; padding-top: 10px; border-top: 1px solid #3a3a46; }}
  .toast {{ position: fixed; top: 14px; left: 50%; transform: translateX(-50%); background: #2f2f3b; border: 1px solid #3a3a46; color: #aaaab4; padding: 8px 14px; border-radius: 6px; font-size: 12px; pointer-events: none; opacity: 0; transition: opacity 0.3s; z-index: 50; }}
  .toast.show {{ opacity: 1; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="logo"></div>
    <div>
      <h1>uBlock OS</h1>
      <p class="sub">It's a fork of UBlock Origin</p>
    </div>
    <div class="version">v{VERSION}</div>
  </header>
  <hr>

  <div class="power">
    <button class="power-btn {power_class}" id="powerBtn" title="Toggle blocker">{power_text}</button>
    <span class="power-text" id="powerText">{status_msg}</span>
  </div>

  <div class="stats">
    <div class="stat">
      <div class="stat-big">{blocked_count}</div>
      <div class="stat-label">domains blocked</div>
    </div>
    <div class="stat">
      <div class="stat-big">{exception_count}</div>
      <div class="stat-label">exceptions</div>
    </div>
    <div class="stat">
      <div class="stat-big stat-red">{blocked_q}</div>
      <div class="stat-label">queries blocked / {{QUERIES}}</div>
    </div>
    <div class="stat" style="text-align:right;">
      <button onclick="fetchCompile()" class="primary" style="padding:6px 10px;">Update lists</button>
    </div>
  </div>

  <div class="battery" id="battery">Battery: -</div>

  <div class="log-section">
    <div class="section-title">Recently blocked</div>
    <div class="log" id="log">{log_html}</div>
  </div>

  <div class="actions">
    <button onclick="applyDns()">Apply system DNS</button>
    <button onclick="installHosts()">Install hosts file</button>
    <button onclick="restoreDns()">Restore DNS</button>
    <span style="margin-left:auto;">
      <span class="field" style="margin-left:10px;">
        <label>Port:</label>
        <input type="text" id="dnsPort" value="{{DNS_PORT}}" style="width:44px;" onchange="setPort(this.value)">
      </span>
    </span>
  </div>

  <div class="manual-hint">
    <strong>No admin?</strong> This blocker runs on port {{DNS_PORT}}. To block everywhere,
    set your computer's DNS to <code>127.0.0.1:{{DNS_PORT}}</code> in your network settings
    (Windows: Network Connections &#8594; Properties &#8594; IPv4 &#8594; DNS servers;
    macOS: System Settings &#8594; Network &#8594; DNS; Linux: your network manager).
    Restore it to automatic any time.
  </div>

  <div class="controls">
    <div class="field" style="flex:1;">
      <input type="text" id="testDomain" placeholder="e.g. doubleclick.net" onkeypress="if(event.key==='Enter')testDomain()">
      <button onclick="testDomain()">Test</button>
      <span class="result" id="testResult"></span>
    </div>
  </div>
  <div class="controls" style="margin-top:6px;">
    <div class="field" style="flex:1;">
      <input type="text" id="wlDomain" placeholder="Whitelist a domain&#8230;" onkeypress="if(event.key==='Enter')whitelistInput()">
      <button onclick="whitelistInput()">Whitelist</button>
    </div>
  </div>

  <footer>
    Made with kindness. No account, no telemetry of its own.<br>
    In-app ads over an app's own infrastructure (e.g. Roblox immersive ads) can only be partially filtered.
  </footer>
</div>
<div class="toast" id="toast"></div>

<script>
  let queries = {queries};
  function toast(msg){{
    const t = document.getElementById('toast');
    t.textContent = msg;
    t.classList.add('show');
    setTimeout(() => t.classList.remove('show'), 2000);
  }}
  function setPower(on){{
    const btn = document.getElementById('powerBtn');
    const txt = document.getElementById('powerText');
    btn.className = 'power-btn ' + (on ? 'on' : 'off');
    btn.textContent = on ? 'ON' : 'OFF';
  }}
  async function poll(){{
    try {{
      const r = await fetch('/api/status');
      const j = await r.json();
      queries = j.queries || 0;
      document.getElementById('powerText').textContent = j.status || '';
      setPower(j.running === true);
      document.getElementById('battery').textContent = j.battery || 'Battery: -';
      updateStats(j.blocked_count, j.exception_count, j.blocked_queries);
    }} catch(e) {{ }}
  }}
  async function updateLog(){{
    try {{
      const r = await fetch('/api/blocked');
      const j = await r.json();
      const log = document.getElementById('log');
      if (j.length === 0) {{
        log.innerHTML = '<div class="empty">No blocked queries yet &#8212; start the blocker and browse.</div>';
        return;
      }}
      log.innerHTML = j.map(d => `
        <div class="log-row">
          <span class="dot"></span>
          <span class="domain">${{escapeHtml(d)}}</span>
          <span class="action"><button class="wl-btn" onclick="whitelist('${{escapeHtml(d)}}')">&#215;</button></span>
        </div>
      `).join('');
    }} catch(e) {{ }}
  }}
  function escapeHtml(t){{
    return t.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
  }}
  function updateStats(b, e, bq){{
    const stats = document.querySelectorAll('.stat-big');
    if (stats[0]) stats[0].textContent = b;
    if (stats[1]) stats[1].textContent = e;
    if (stats[2]) stats[2].textContent = bq;
  }}
  async function fetchCompile(){{
    toast('Compiling lists...');
    await fetch('/api/compile', {{ method: 'POST' }});
    await poll();
    toast('Lists compiled.');
  }}
  async function applyDns(){{
    toast('Applying system DNS...');
    const r = await fetch('/api/dns/apply', {{ method: 'POST' }});
    const j = await r.json();
    toast(j.ok ? 'System DNS applied.' : 'Apply DNS failed: ' + (j.error||''));
  }}
  async function restoreDns(){{
    toast('Restoring system DNS...');
    const r = await fetch('/api/dns/restore', {{ method: 'POST' }});
    const j = await r.json();
    toast(j.ok ? 'System DNS restored.' : 'Restore DNS failed: ' + (j.error||''));
  }}
  async function installHosts(){{
    toast('Installing hosts file...');
    const r = await fetch('/api/hosts/install', {{ method: 'POST' }});
    const j = await r.json();
    toast(j.ok ? 'Hosts file installed.' : 'Install hosts failed (admin needed?).');
  }}
  async function togglePower(){{
    const r = await fetch('/api/status');
    const j = await r.json();
    if (j.running) {{
      await fetch('/api/power/stop', {{ method: 'POST' }});
    }} else {{
      await fetch('/api/power/start', {{ method: 'POST' }});
    }}
    await poll();
  }}
  document.getElementById('powerBtn').onclick = togglePower;
  async function testDomain(){{
    const d = document.getElementById('testDomain').value.trim();
    if (!d) return;
    const r = await fetch('/api/test?domain=' + encodeURIComponent(d));
    const j = await r.json();
    const res = document.getElementById('testResult');
    res.textContent = j.blocked === true ? 'BLOCKED' : 'allowed';
    res.className = 'result ' + (j.blocked === true ? 'blocked' : 'allowed');
  }}
  async function whitelistInput(){{
    const d = document.getElementById('wlDomain').value.trim();
    if (!d) return;
    await fetch('/api/whitelist', {{ method: 'POST', headers: {{'Content-Type':'application/json'}}, body: JSON.stringify({{domain: d}}) }});
    document.getElementById('wlDomain').value = '';
    await poll();
    await updateLog();
    toast('Whitelisted ' + d);
  }}
  async function whitelist(d){{
    await fetch('/api/whitelist', {{ method: 'POST', headers: {{'Content-Type':'application/json'}}, body: JSON.stringify({{domain: d}}) }});
    await poll();
    await updateLog();
  }}
  async function setPort(p){{
    await fetch('/api/port', {{ method: 'POST', headers: {{'Content-Type':'application/json'}}, body: JSON.stringify({{port: parseInt(p,10)}}) }});
  }}
  setInterval(poll, 1000);
  setInterval(updateLog, 1000);
  poll();
  updateLog();
</script>
</body>
</html>"#
    )
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

// ---------------------------------------------------------------------------
// Minimal HTTP/1.1 server
// ---------------------------------------------------------------------------
fn handle_request(mut stream: TcpStream, state: Arc<Mutex<GuiState>>) {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
    let mut buf = [0u8; 8192];
    let n = match stream.read(&mut buf) {
        Ok(n) => n,
        Err(_) => return,
    };
    if n == 0 {
        return;
    }
    let data = &buf[..n];
    let header_end = match data.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(i) => i + 4,
        None => {
            send_response(&mut stream, 400, "text/plain", b"Bad Request");
            return;
        }
    };
    let header_str = String::from_utf8_lossy(&data[..header_end]);
    let mut lines = header_str.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let path = parts.next().unwrap_or("/");

    // Parse headers
    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase().to_string(), v.trim().to_string());
        }
    }

    // Parse path + query
    let (path, query) = match path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path, None),
    };

    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let body_start = header_end;
    let body = &data[body_start..body_start + content_len.min(data.len() - body_start)];
    let body_str = String::from_utf8_lossy(body);

    let (status, content_type, body_bytes) = route(method, path, query, body_str.as_ref(), &state);

    let mut response = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        content_type,
        body_bytes.len()
    )
    .into_bytes();
    response.extend_from_slice(&body_bytes);
    let _ = stream.write_all(&response);
    let _ = stream.flush();
}

fn route(
    method: &str,
    path: &str,
    query: Option<&str>,
    body: &str,
    state: &Arc<Mutex<GuiState>>,
) -> (u16, &'static str, Vec<u8>) {
    let mut s = state.lock().unwrap();
    let max_log = s.max_log;
    // Poll for newly blocked domains from the DNS thread.
    for domain in s.dns.try_recv_blocked() {
        s.blocked_log.insert(0, domain);
        if s.blocked_log.len() > max_log {
            s.blocked_log.truncate(max_log);
        }
    }

    match (method, path) {
        ("GET", "/") => {
            let html = render_html(&s);
            let html = html.replace("{QUERIES}", &s.dns.stats().0.to_string());
            let html = html.replace("{DNS_PORT}", &s.dns.port().to_string());
            (200, "text/html; charset=utf-8", html.into_bytes())
        }
        ("GET", "/api/status") => {
            let (queries, blocked_q) = s.dns.stats();
            let running = s.dns.is_running();
            let (blocked_count, exception_count) = match load_blocklist() {
                Some((b, e)) => (b.len(), e.len()),
                None => (0, 0),
            };
            let status_msg = if running {
                format!("Listening on 127.0.0.1:{}", s.dns.port())
            } else {
                "Stopped".to_string()
            };
            let battery = read_battery();
            let json = format!(
                "{{\"running\":{},\"blocked_count\":{},\"exception_count\":{},\"queries\":{},\"blocked_queries\":{},\"status\":{},\"battery\":{}}}",
                running,
                blocked_count,
                exception_count,
                queries,
                blocked_q,
                json_escape(&status_msg),
                json_escape(&battery)
            );
            (200, "application/json", json.into_bytes())
        }
        ("GET", "/api/blocked") => {
            let mut items = String::new();
            items.push('[');
            for (i, entry) in s.blocked_log.iter().enumerate() {
                if i > 0 {
                    items.push(',');
                }
                items.push('"');
                items.push_str(&json_escape(entry));
                items.push('"');
            }
            items.push(']');
            (200, "application/json", items.into_bytes())
        }
        ("POST", "/api/power/start") => {
            let res = s.dns.start();
            let json = match res {
                Ok(()) => "{{\"ok\":true}}".to_string(),
                Err(e) => format!("{{\"ok\":false,\"error\":{}}}", json_escape(&e)),
            };
            (200, "application/json", json.into_bytes())
        }
        ("POST", "/api/power/stop") => {
            s.dns.stop();
            (200, "application/json", "{{\"ok\":true}}".as_bytes().to_vec())
        }
        ("POST", "/api/compile") => {
            let (blocked, exceptions) = compile_blocklist(true);
            let was_running = s.dns.is_running();
            if was_running {
                s.dns.stop();
            }
            let (b, e) = load_blocklist().unwrap_or_else(|| (DomainSet::new(), DomainSet::new()));
            s.dns = DnsService::new("127.0.0.1", s.dns.port(), s.dns.upstreams().clone(), Arc::new(b), Arc::new(e));
            if was_running {
                let _ = s.dns.start();
            }
            let json = format!(
                "{{\"ok\":true,\"blocked_count\":{},\"exception_count\":{}}}",
                blocked.len(),
                exceptions.len()
            );
            (200, "application/json", json.into_bytes())
        }
        ("POST", "/api/dns/apply") => {
            match apply_dns() {
                Ok(()) => (200, "application/json", "{{\"ok\":true}}".as_bytes().to_vec()),
                Err(e) => {
                    let json = format!("{{\"ok\":false,\"error\":{}}}", json_escape(&e));
                    (200, "application/json", json.into_bytes())
                }
            }
        }
        ("POST", "/api/dns/restore") => {
            match restore_dns() {
                Ok(()) => (200, "application/json", "{{\"ok\":true}}".as_bytes().to_vec()),
                Err(e) => {
                    let json = format!("{{\"ok\":false,\"error\":{}}}", json_escape(&e));
                    (200, "application/json", json.into_bytes())
                }
            }
        }
        ("POST", "/api/hosts/install") => {
            let code = cmd_install_hosts();
            if code == 0 {
                (200, "application/json", "{{\"ok\":true}}".as_bytes().to_vec())
            } else {
                (200, "application/json", "{{\"ok\":false,\"error\":\"admin needed\"}}".as_bytes().to_vec())
            }
        }
        ("POST", "/api/port") => {
            // Parse port from body
            if let Some(port) = parse_json_port(body) {
                s.dns = DnsService::new(
                    "127.0.0.1",
                    port,
                    vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
                    Arc::new(DomainSet::new()),
                    Arc::new(DomainSet::new()),
                );
                (200, "application/json", "{{\"ok\":true}}".as_bytes().to_vec())
            } else {
                (400, "application/json", "{{\"ok\":false}}".as_bytes().to_vec())
            }
        }
        ("POST", "/api/whitelist") => {
            if let Some(domain) = parse_json_domain(body) {
                let custom = user_dir().join("custom.txt");
                let _ = std::fs::create_dir_all(user_dir());
                let exists = std::fs::read_to_string(&custom).unwrap_or_default();
                if !exists.split_whitespace().any(|w| w == domain) {
                    if let Ok(mut f) = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&custom)
                    {
                        let _ = writeln!(f, "{}", domain);
                    }
                }
                let _ = compile_blocklist(true);
                (200, "application/json", "{{\"ok\":true}}".as_bytes().to_vec())
            } else {
                (400, "application/json", "{{\"ok\":false}}".as_bytes().to_vec())
            }
        }
        ("GET", "/api/test") => {
            let domain = query
                .and_then(|q| q.split('&').find(|kv| kv.starts_with("domain=")))
                .and_then(|kv| kv.split_once('='))
                .map(|(_, v)| percent_decode(v));
            match domain {
                Some(d) => {
                    let blocked = match load_blocklist() {
                        Some((b, e)) => is_blocked(&d.to_ascii_lowercase(), &b, &e),
                        None => false,
                    };
                    let json = format!("{{\"domain\":{},\"blocked\":{}}}", json_escape(&d), blocked);
                    (200, "application/json", json.into_bytes())
                }
                None => (400, "application/json", "{{\"error\":\"no domain\"}}".as_bytes().to_vec()),
            }
        }
        _ => (404, "text/plain", b"Not Found".to_vec()),
    }
}

fn parse_json_port(body: &str) -> Option<u16> {
    // naive: find "port": NUMBER
    let key = "\"port\"";
    let idx = body.find(key)?;
    let rest = &body[idx + key.len()..];
    let colon = rest.find(':')?;
    let after = &rest[colon + 1..];
    let num: String = after.chars().skip_while(|c| c.is_whitespace()).take_while(|c| c.is_ascii_digit()).collect();
    num.parse().ok()
}

fn parse_json_domain(body: &str) -> Option<String> {
    let key = "\"domain\"";
    let idx = body.find(key)?;
    let rest = &body[idx + key.len()..];
    let colon = rest.find(':')?;
    let after = &rest[colon + 1..];
    let start = after.find('"')?;
    let after_q = &after[start + 1..];
    let end = after_q.find('"')?;
    Some(percent_decode(&after_q[..end]))
}

fn percent_decode(s: &str) -> String {
    let mut out = String::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let h1 = bytes[i + 1] as char;
            let h2 = bytes[i + 2] as char;
            if let (Some(d1), Some(d2)) = (hex_val(h1), hex_val(h2)) {
                out.push((d1 * 16 + d2) as u8 as char);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn hex_val(c: char) -> Option<u8> {
    match c {
        '0'..='9' => Some(c as u8 - b'0'),
        'a'..='f' => Some(c as u8 - b'a' + 10),
        'A'..='F' => Some(c as u8 - b'A' + 10),
        _ => None,
    }
}

fn read_battery() -> String {
    if cfg!(target_os = "linux") {
        let base = std::path::Path::new("/sys/class/power_supply");
        if !base.is_dir() {
            return "Battery: -".to_string();
        }
        if let Ok(entries) = std::fs::read_dir(base) {
            for entry in entries.flatten() {
                let path = entry.path();
                let typ = match std::fs::read_to_string(path.join("type")) {
                    Ok(t) => t.trim().to_string(),
                    Err(_) => continue,
                };
                if typ != "Battery" {
                    continue;
                }
                let cap = match std::fs::read_to_string(path.join("capacity")) {
                    Ok(t) => match t.trim().parse::<u32>() {
                        Ok(c) => c,
                        Err(_) => continue,
                    },
                    Err(_) => continue,
                };
            let status = std::fs::read_to_string(path.join("status")).ok().map(|s| s.trim().to_string()).unwrap_or_else(|| "?".to_string());
            let rate = std::fs::read_to_string(path.join("power_now")).ok().and_then(|s| s.trim().parse::<i64>().ok()).map(|v| v as f64 / 1e6);
            let energy = std::fs::read_to_string(path.join("energy_now")).ok().and_then(|s| s.trim().parse::<i64>().ok()).map(|v| v as f64 / 1e6);
            if status == "Charging" {
                return format!("Battery: {}% (charging)", cap);
            }
            if let (Some(r), Some(e)) = (rate, energy) {
                if r > 0.0 {
                    return format!("Battery: {}% - about {:.1}h left ({:.2} W)", cap, e / r, r);
                }
            }
            return format!("Battery: {}% ({})", cap, status.to_lowercase());
            }
        }
        return "Battery: -".to_string();
    }
    "Battery: -".to_string()
}

fn send_response(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) {
    let status_text = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        _ => "Unknown",
    };
    let mut response = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status, status_text, content_type, body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    let _ = stream.write_all(&response);
    let _ = stream.flush();
}

fn open_browser(url: &str) {
    if cfg!(target_os = "macos") {
        let _ = Command::new("open").arg(url).spawn();
    } else if cfg!(target_os = "windows") {
        let _ = Command::new("cmd").args(["/c", "start", "", url]).spawn();
    } else {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}

fn main() {
    // Request administrator rights on launch so the blocker can bind port 53
    // and change system DNS. On Linux this shows a pkexec/sudo password dialog;
    // on macOS a native osascript dialog; on Windows UAC is handled by the
    // installer/exe manifest.
    if !elevate_if_needed() {
        return; // elevated process takes over
    }

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut web_port = WEB_PORT_DEFAULT;
    let mut dns_port = DNS_PORT_DEFAULT;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => {
                if i + 1 < args.len() {
                    web_port = args[i + 1].parse().unwrap_or(WEB_PORT_DEFAULT);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            "--dns-port" => {
                if i + 1 < args.len() {
                    dns_port = args[i + 1].parse().unwrap_or(DNS_PORT_DEFAULT);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }

    let (blocked, exceptions) = load_blocklist().unwrap_or_else(|| compile_blocklist(false));
    let dns = DnsService::new(
        "127.0.0.1",
        dns_port,
        vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
        Arc::new(blocked),
        Arc::new(exceptions),
    );

    let state = Arc::new(Mutex::new(GuiState {
        dns,
        blocked_log: Vec::new(),
        max_log: 300,
    }));

    let listener = match TcpListener::bind(format!("127.0.0.1:{}", web_port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Failed to bind web GUI port {}: {}", web_port, e);
            std::process::exit(2);
        }
    };

    let url = format!("http://127.0.0.1:{}", web_port);
    println!("uBlock OS GUI listening on {}", url);
    open_browser(&url);

    let state_clone = state.clone();
    thread::spawn(move || {
        // Auto-start DNS if not running
        let _ = state_clone.lock().unwrap().dns.start();
    });

    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let state = state.clone();
                thread::spawn(move || {
                    handle_request(stream, state);
                });
            }
            Err(e) => {
                eprintln!("Incoming connection error: {}", e);
            }
        }
    }
}
