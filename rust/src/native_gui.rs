//! uBlock OS - native graphical GUI (Rust, egui).
//!
//! A real desktop window styled like the UBlock Origin extension popup:
//! dark theme, big power toggle, blocked-domain counter, live recently-blocked
//! log, system DNS / hosts-file controls, domain tester, whitelist, battery.
//!
//! Build: cargo build --release --bin ublock-os-gui --features gui
//!   (needs GUI dev libraries: libgtk-3-dev / libwebkit2gtk / etc.)

use std::io::Write;
use std::sync::Arc;
use std::thread;

use eframe::egui;
use ublock_os_rust::*;

const VERSION: &str = env!("CARGO_PKG_VERSION");

// uBlock Origin dark theme colors
const SURFACE_1: egui::Color32 = egui::Color32::from_rgb(0x1b, 0x1b, 0x23); // bg
const SURFACE_2: egui::Color32 = egui::Color32::from_rgb(0x2f, 0x2f, 0x3b); // panels
const INK_1: egui::Color32 = egui::Color32::from_rgb(0xaa, 0xaa, 0xb4); // text
const INK_4: egui::Color32 = egui::Color32::from_rgb(0x54, 0x54, 0x5c); // muted
const PRIMARY_60: egui::Color32 = egui::Color32::from_rgb(0x56, 0x8f, 0xf4); // power ON
const UBO_RED: egui::Color32 = egui::Color32::from_rgb(0x80, 0x00, 0x00);
const GREEN: egui::Color32 = egui::Color32::from_rgb(0x4c, 0xaf, 0x3c);
const WHISPER: egui::Color32 = egui::Color32::from_rgb(0x7a, 0x7a, 0x82);

struct CompileStatus {
    running: bool,
    message: String,
}

struct App {
    dns: DnsService,
    blocked_log: Vec<String>,
    max_log: usize,
    status: String,
    status_good: bool,
    compile: CompileStatus,
    test_input: String,
    test_result: Option<bool>,
    whitelist_input: String,
    battery: String,
    show_admin_hint: bool,
}

impl App {
    fn new() -> Self {
        let (blocked, exceptions) = load_blocklist().unwrap_or_else(|| compile_blocklist(false));
        let dns = DnsService::new(
            "127.0.0.1",
            5353,
            vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
            Arc::new(blocked),
            Arc::new(exceptions),
        );
        Self {
            dns,
            blocked_log: Vec::new(),
            max_log: 300,
            status: "Stopped".to_string(),
            status_good: false,
            compile: CompileStatus {
                running: false,
                message: String::new(),
            },
            test_input: String::new(),
            test_result: None,
            whitelist_input: String::new(),
            battery: "Battery: -".to_string(),
            show_admin_hint: false,
        }
    }

    fn blocklist_counts(&self) -> (usize, usize) {
        match load_blocklist() {
            Some((b, e)) => (b.len(), e.len()),
            None => (0, 0),
        }
    }

    fn refresh_status(&mut self) {
        let running = self.dns.is_running();
        self.status = if running { "Running" } else { "Stopped" }.to_string();
        self.status_good = running;
    }

    fn start_dns(&mut self) {
        if self.dns.is_running() {
            return;
        }
        match self.dns.start() {
            Ok(()) => {
                self.status = format!("Listening on 127.0.0.1:{}", self.dns.port());
                self.status_good = true;
            }
            Err(e) => {
                self.status = format!("Error: {}", e);
                self.status_good = false;
                self.show_admin_hint = true;
            }
        }
    }

    fn stop_dns(&mut self) {
        self.dns.stop();
        self.status = "Stopped".to_string();
        self.status_good = false;
    }

    fn poll_blocked(&mut self) {
        for domain in self.dns.try_recv_blocked() {
            self.blocked_log.insert(0, domain);
            if self.blocked_log.len() > self.max_log {
                self.blocked_log.truncate(self.max_log);
            }
        }
    }

    fn refresh_battery(&mut self) {
        if cfg!(target_os = "linux") {
            self.battery = read_battery_linux();
        } else {
            self.battery = "Battery: -".to_string();
        }
    }

    fn do_compile(&mut self) {
        if self.compile.running {
            return;
        }
        self.compile.running = true;
        self.compile.message = "Compiling filter lists…".to_string();
        self.status = self.compile.message.clone();
        let (blocked, exceptions) = compile_blocklist(true);
        self.compile.running = false;
        self.compile.message = format!(
            "Compiled {} domains ({} exceptions)",
            blocked.len(),
            exceptions.len()
        );
        self.status = self.compile.message.clone();
        let was_running = self.dns.is_running();
        if was_running {
            self.dns.stop();
        }
        let (b, e) = load_blocklist().unwrap_or_else(|| (DomainSet::new(), DomainSet::new()));
        self.dns = DnsService::new(
            "127.0.0.1",
            self.dns.port(),
            self.dns.upstreams().clone(),
            Arc::new(b),
            Arc::new(e),
        );
        if was_running {
            let _ = self.dns.start();
        }
    }

    fn do_apply_dns(&mut self) {
        match apply_dns() {
            Ok(()) => {
                self.status = "System DNS pointed at 127.0.0.1".to_string();
                self.status_good = true;
            }
            Err(e) => {
                self.status = format!("Apply DNS failed: {}", e);
                self.status_good = false;
                self.show_admin_hint = true;
            }
        }
    }

    fn do_restore_dns(&mut self) {
        match restore_dns() {
            Ok(()) => {
                self.status = "System DNS restored".to_string();
                self.status_good = true;
            }
            Err(e) => {
                self.status = format!("Restore DNS failed: {}", e);
                self.status_good = false;
            }
        }
    }

    fn do_install_hosts(&mut self) {
        let code = cmd_install_hosts();
        if code == 0 {
            self.status = "Hosts file installed".to_string();
            self.status_good = true;
        } else {
            self.status = "Install hosts failed (admin needed?)".to_string();
            self.status_good = false;
            self.show_admin_hint = true;
        }
    }

    fn whitelist_domain(&mut self, domain: &str) {
        let custom = user_dir().join("custom.txt");
        let _ = std::fs::create_dir_all(user_dir());
        let exists = std::fs::read_to_string(&custom).unwrap_or_default();
        if !exists.split_whitespace().any(|w| w == domain) {
            let mut f = match std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&custom)
            {
                Ok(f) => f,
                Err(_) => return,
            };
            let _ = writeln!(f, "{}", domain);
        }
        self.do_compile();
    }
}

fn read_battery_linux() -> String {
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
            let status = std::fs::read_to_string(path.join("status"))
                .ok()
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|| "?".to_string());
            let rate = std::fs::read_to_string(path.join("power_now"))
                .ok()
                .and_then(|s| s.trim().parse::<i64>().ok())
                .map(|v| v as f64 / 1e6);
            let energy = std::fs::read_to_string(path.join("energy_now"))
                .ok()
                .and_then(|s| s.trim().parse::<i64>().ok())
                .map(|v| v as f64 / 1e6);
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
    "Battery: -".to_string()
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.dns.is_running() {
            self.poll_blocked();
        }
        self.refresh_status();
        self.refresh_battery();

        // Dark theme styled like uBlock Origin.
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.set_min_size(egui::vec2(460.0, 600.0));
            ui.spacing_mut().item_spacing = egui::vec2(8.0, 8.0);

            // ---- header: title + power toggle
            egui::TopBottomPanel::top("header").show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.heading(egui::RichText::new("uBlock OS").color(INK_1).strong());
                    ui.label(
                        egui::RichText::new("It's a fork of UBlock Origin")
                            .color(WHISPER)
                            .small(),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let power_on = self.dns.is_running();
                        let power_text = if power_on { "ON" } else { "OFF" };
                        let power_color = if power_on { PRIMARY_60 } else { INK_4 };
                        let btn = egui::Button::new(
                            egui::RichText::new(power_text)
                                .color(egui::Color32::WHITE)
                                .strong(),
                        )
                        .fill(power_color)
                        .min_size(egui::vec2(56.0, 28.0))
                        .rounding(14.0);
                        if ui.add(btn).clicked() {
                            if power_on {
                                self.stop_dns();
                            } else {
                                self.start_dns();
                            }
                        }
                        ui.label(
                            egui::RichText::new(format!("v{}", VERSION))
                                .color(INK_4)
                                .small(),
                        );
                    });
                });
                ui.separator();
                // status line
                ui.horizontal(|ui| {
                    let running = self.dns.is_running();
                    let status_color = if running { GREEN } else { UBO_RED };
                    ui.label(
                        egui::RichText::new(format!("● {}", self.status))
                            .color(status_color)
                            .small(),
                    );
                    ui.label(
                        egui::RichText::new(&self.battery).color(WHISPER).small(),
                    );
                });
            });

            // ---- stats strip
            egui::Frame::none()
                .fill(SURFACE_2)
                .rounding(8.0)
                .inner_margin(10.0)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let (blocked_count, exc_count) = self.blocklist_counts();
                        ui.vertical(|ui| {
                            ui.label(
                                egui::RichText::new(format!("{}", blocked_count))
                                    .color(egui::Color32::WHITE)
                                    .strong()
                                    .text_style(egui::TextStyle::Heading),
                            );
                            ui.label(
                                egui::RichText::new("domains blocked")
                                    .color(WHISPER)
                                    .small(),
                            );
                        });
                        ui.separator();
                        ui.vertical(|ui| {
                            ui.label(
                                egui::RichText::new(format!("{}", exc_count))
                                    .color(INK_1)
                                    .strong(),
                            );
                            ui.label(
                                egui::RichText::new("exceptions")
                                    .color(WHISPER)
                                    .small(),
                            );
                        });
                        ui.separator();
                        ui.vertical(|ui| {
                            let (queries, blocked_q) = self.dns.stats();
                            ui.label(
                                egui::RichText::new(format!("{}", blocked_q))
                                    .color(UBO_RED)
                                    .strong(),
                            );
                            ui.label(
                                egui::RichText::new(format!("queries blocked / {} total", queries))
                                    .color(WHISPER)
                                    .small(),
                            );
                        });
                        ui.with_layout(
                            egui::Layout::right_to_left(egui::Align::Center),
                            |ui| {
                                if ui
                                    .button(egui::RichText::new("Update lists").color(INK_1).small())
                                    .clicked()
                                {
                                    self.do_compile();
                                }
                                if self.compile.running {
                                    ui.label(
                                        egui::RichText::new("compiling…")
                                            .color(WHISPER)
                                            .small(),
                                    );
                                }
                            },
                        );
                    });
                });

            ui.add_space(6.0);

            // battery row
            ui.label(
                egui::RichText::new(&self.battery).color(WHISPER).small(),
            );

            // ---- recently blocked list
            ui.heading(
                egui::RichText::new("Recently blocked").color(INK_1).strong(),
            );
            egui::ScrollArea::vertical()
                .id_source("blocked_log")
                .max_height(240.0)
                .show(ui, |ui| {
                    if self.blocked_log.is_empty() {
                        ui.label(
                            egui::RichText::new(
                                "No blocked queries yet — start the blocker and browse.",
                            )
                            .color(WHISPER)
                            .small(),
                        );
                    } else {
                        let entries: Vec<String> = self.blocked_log.iter().cloned().collect();
                        for entry in entries {
                            let domain: String = entry.split_whitespace().next().unwrap_or(&entry).to_string();
                            ui.horizontal(|ui| {
                                ui.colored_label(UBO_RED, "●");
                                ui.monospace(&entry).on_hover_text("Click to copy domain");
                                if ui.button("✕").on_hover_text("Whitelist this domain").clicked() {
                                    self.whitelist_domain(&domain);
                                }
                            });
                            ui.separator();
                        }
                    }
                });

            ui.add_space(6.0);

            // ---- bottom controls ribbon
            egui::Frame::none()
                .fill(SURFACE_2)
                .rounding(8.0)
                .inner_margin(8.0)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        if ui.button(egui::RichText::new("Apply system DNS").color(INK_1)).clicked() {
                            self.do_apply_dns();
                        }
                        if ui.button(egui::RichText::new("Install hosts file").color(INK_1)).clicked() {
                            self.do_install_hosts();
                        }
                        if ui.button(egui::RichText::new("Restore DNS").color(INK_1)).clicked() {
                            self.do_restore_dns();
                        }
                        ui.with_layout(
                            egui::Layout::right_to_left(egui::Align::Center),
                            |ui| {
                                ui.label(
                                    egui::RichText::new("Port:").color(WHISPER).small(),
                                );
                                let mut port = self.dns.port().to_string();
                                if ui
                                    .text_edit_singleline(&mut port)
                                    .changed()
                                {
                                    if let Ok(p) = port.parse::<u16>() {
                                        self.dns = DnsService::new(
                                            "127.0.0.1",
                                            p,
                                            vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
                                            Arc::new(DomainSet::new()),
                                            Arc::new(DomainSet::new()),
                                        );
                                    }
                                }
                            },
                        );
                    });
                });

            ui.add_space(6.0);

            // ---- domain tester + whitelist
            egui::Frame::none()
                .fill(SURFACE_2)
                .rounding(8.0)
                .inner_margin(8.0)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("Test a domain").color(WHISPER).small(),
                        );
                        ui.text_edit_singleline(&mut self.test_input);
                        if ui.button("Test").clicked() {
                            let name = self.test_input.trim().to_ascii_lowercase();
                            if !name.is_empty() {
                                match load_blocklist() {
                                    Some((b, e)) => {
                                        self.test_result = Some(is_blocked(
                                            &name,
                                            &b,
                                            &e,
                                        ));
                                        self.test_input.clear();
                                    }
                                    None => self.test_result = None,
                                }
                            }
                        }
                        if let Some(blocked) = self.test_result {
                            let txt = if blocked { "BLOCKED" } else { "allowed" };
                            let col = if blocked { UBO_RED } else { GREEN };
                            ui.label(egui::RichText::new(txt).color(col).strong());
                        }
                    });
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("Whitelist a domain").color(WHISPER).small(),
                        );
                        ui.text_edit_singleline(&mut self.whitelist_input);
                        if ui.button("Whitelist").clicked() {
                            let dom = self.whitelist_input.trim().to_string();
                            if !dom.is_empty() {
                                self.whitelist_domain(&dom);
                                self.whitelist_input.clear();
                            }
                        }
                    });
                });

            ui.add_space(8.0);

            // ---- footer
            ui.separator();
            ui.label(
                egui::RichText::new(
                    "Made with kindness. No account, no telemetry of its own.",
                )
                .color(WHISPER)
                .text_style(egui::TextStyle::Small),
            );
            ui.label(
                egui::RichText::new(
                    "In-app ads over an app's own infrastructure (e.g. Roblox immersive ads) can only be partially filtered.",
                )
                .color(WHISPER)
                .text_style(egui::TextStyle::Small),
            );
        });

        // Admin hint toast
        if self.show_admin_hint {
            egui::Area::new(egui::Id::new("admin_hint"))
                .fixed_pos(egui::pos2(16.0, 16.0))
                .show(ctx, |ui| {
                    egui::Frame::none()
                        .fill(UBO_RED.linear_multiply(0.15))
                        .stroke(egui::Stroke::new(1.0, UBO_RED))
                        .rounding(6.0)
                        .inner_margin(8.0)
                        .show(ui, |ui| {
                            ui.label(
                                egui::RichText::new(
                                    "Administrator rights needed for port 53 and system DNS.\n\
                                     Re-run with sudo / as Administrator, or use port 5353 for no-admin test mode.",
                                )
                                .color(INK_1)
                                .small(),
                            );
                        });
                });
        }

        // Request repaint so the blocked log stays live while DNS runs.
        if self.dns.is_running() {
            ctx.request_repaint_after(std::time::Duration::from_millis(500));
        }
    }
}

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([700.0, 760.0])
            .with_min_inner_size([460.0, 600.0])
            .with_title("uBlock OS")
            .with_app_id("ublock-os"),
        ..Default::default()
    };
    eframe::run_native(
        "uBlock OS",
        options,
        Box::new(|cc| {
            cc.egui_ctx.set_visuals(egui::Visuals::dark());
            Ok(Box::new(App::new()))
        }),
    )
}
