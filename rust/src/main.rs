//! uBlock OS (Rust edition) - command line interface.
//! Unofficial community tool, not affiliated with the uBlock Origin project.

use std::env;
use std::net::{SocketAddr, UdpSocket};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use ublock_os_rust::*;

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
  gui                      Launch the graphical interface
  hosts [--output FILE]    Write a hosts-file preview
  install-hosts            Install into the OS hosts file (admin; backs up first)
  restore-hosts            Remove ublock-os entries from the OS hosts file (admin)
  apply-dns                Point the OS DNS at 127.0.0.1 (admin)
  restore-dns              Restore the OS DNS (admin)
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

fn run_cmd(args: &[String]) -> i32 {
    let bind = opt_value(args, "--bind").unwrap_or_else(|| "127.0.0.1".to_string());
    let port: u16 = opt_value(args, "--port")
        .and_then(|s| s.parse().ok())
        .unwrap_or(53);
    let upstreams: Vec<String> = opt_value(args, "--upstream")
        .unwrap_or_else(|| "1.1.1.1,8.8.8.8".to_string())
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let (blocked, exceptions) = match load_blocklist() {
        Some(v) => v,
        None => compile_blocklist(true),
    };
    let mem = blocked.memory_bytes() + exceptions.memory_bytes();
    println!(
        "Loaded {} blocked domains ({} exceptions) - blocklist in memory: {:.2} MiB",
        blocked.len(),
        exceptions.len(),
        mem as f64 / 1048576.0
    );
    let addr: SocketAddr = match format!("{}:{}", bind, port).parse() {
        Ok(a) => a,
        Err(e) => {
            println!("ERROR: bad bind address: {}", e);
            return 2;
        }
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
    let stats = Arc::new(DnsStats::default());
    let mut buf = vec![0u8; 4096];
    loop {
        match socket.recv_from(&mut buf) {
            Ok((n, src)) => {
                let data: Vec<u8> = buf[..n].to_vec();
                let sock = Arc::clone(&socket);
                let b = Arc::clone(&blocked);
                let ex = Arc::clone(&exceptions);
                let up = Arc::clone(&upstreams);
                let st = Arc::clone(&stats);
                thread::spawn(move || {
                    if let Some(resp) = handle_query(&data, &b, &ex, &up, &st) {
                        let _ = sock.send_to(&resp, src);
                    }
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => continue,
            Err(_) => continue,
        }
    }
}

fn real_main() -> i32 {
    // Request administrator rights on launch so the blocker can bind port 53
    // and change system DNS. On Linux this shows a pkexec/sudo password dialog;
    // on macOS a native osascript dialog; on Windows UAC is handled by the
    // installer/exe manifest.
    if !elevate_if_needed() {
        return 0; // elevated process takes over
    }

    // Filter out --elevated and --no-admin so they aren't mistaken for subcommands.
    let args: Vec<String> = env::args()
        .skip(1)
        .filter(|a| a != "--elevated" && a != "--no-admin")
        .collect();
    if args.is_empty() || has_flag(&args, "--help") || has_flag(&args, "-h") || args[0] == "help" {
        print_help();
        return 0;
    }
    if has_flag(&args, "--version") || args[0] == "version" {
        println!("ublock-os-rust {}", VERSION);
        return 0;
    }
    let cmd = args[0].as_str();
    let rest = &args[1..];
    match cmd {
        "compile" => {
            compile_blocklist(!has_flag(rest, "--no-fetch"));
            0
        }
        "fetch" => {
            let mut ok = 0;
            for (name, url, _) in SOURCES {
                let dest = lists_cache_dir().join(format!("{}.txt", name));
                print!("Downloading {} ... ", name);
                if curl_fetch(url, &dest) {
                    println!("ok");
                    ok += 1;
                } else {
                    println!("FAILED (network/curl?)");
                }
            }
            println!("{}/{} lists cached in {:?}", ok, SOURCES.len(), lists_cache_dir());
            if ok == 0 { 2 } else { 0 }
        }
        "run" => run_cmd(rest),
        "gui" => match launch_gui() {
            Ok(()) => 0,
            Err(e) => {
                println!("ERROR launching GUI: {}", e);
                println!("  Build it with: cargo build --release --bin ublock-os-gui");
                2
            }
        },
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
        "install-hosts" => cmd_install_hosts(),
        "restore-hosts" => cmd_restore_hosts(),
        "apply-dns" => match apply_dns() {
            Ok(()) => { println!("System DNS pointed at 127.0.0.1."); 0 }
            Err(e) => { println!("ERROR applying DNS ({}): {}", admin_hint(), e); 2 }
        },
        "restore-dns" => match restore_dns() {
            Ok(()) => { println!("System DNS restored."); 0 }
            Err(e) => { println!("ERROR restoring DNS ({}): {}", admin_hint(), e); 2 }
        },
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

/// Launch the GUI binary if it exists next to this executable.
fn launch_gui() -> Result<(), String> {
    let mut exe = env::current_exe().map_err(|e| e.to_string())?;
    exe.set_file_name(if cfg!(target_os = "windows") {
        "ublock-os-gui.exe"
    } else {
        "ublock-os-gui"
    });
    if !exe.is_file() {
        return Err(format!("GUI binary not found at {:?}", exe));
    }
    let status = Command::new(exe).status().map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(format!("GUI exited with status {:?}", status.code()));
    }
    Ok(())
}

fn main() {
    std::process::exit(real_main());
}
