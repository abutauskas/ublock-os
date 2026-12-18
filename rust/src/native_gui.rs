//! uBlock OS - native graphical GUI (Rust, egui).
//!
//! A real desktop window styled 1:1 like the UBlock Origin extension popup,
//! with sidebar navigation, programmatic SVG-style icons (no external files),
//! and an icon-forward design that works for every language.
//!
//! Build: cargo build --release --bin ublock-os-gui --features gui
//!   (needs GUI dev libraries: libgtk-3-dev, libxcb-*, libwayland-*, libegl*)

use std::io::Write;
use std::path::Path;
use std::sync::Arc;

use eframe::egui;
use ublock_os_rust::*;

const VERSION: &str = env!("CARGO_PKG_VERSION");

// uBlock Origin dark theme colors
const SURFACE_1: egui::Color32 = egui::Color32::from_rgb(0x1b, 0x1b, 0x23); // bg
const SURFACE_2: egui::Color32 = egui::Color32::from_rgb(0x2f, 0x2f, 0x3b); // panels
const INK_1: egui::Color32 = egui::Color32::from_rgb(0xaa, 0xaa, 0xb4); // text
const INK_4: egui::Color32 = egui::Color32::from_rgb(0x54, 0x54, 0x5c); // muted
const PRIMARY_60: egui::Color32 = egui::Color32::from_rgb(0x56, 0x8f, 0xf4); // power ON / active
const UBO_RED: egui::Color32 = egui::Color32::from_rgb(0x80, 0x00, 0x00); // blocked
const GREEN: egui::Color32 = egui::Color32::from_rgb(0x4c, 0xaf, 0x3c); // allowed
const WHISPER: egui::Color32 = egui::Color32::from_rgb(0x7a, 0x7a, 0x82); // hint text

#[derive(PartialEq, Clone, Copy)]
enum Page {
    Dashboard,
    Logger,
    FilterLists,
    MyRules,
    TrustedSites,
    Settings,
}

impl Page {
    fn label(&self) -> &'static str {
        match self {
            Page::Dashboard => "Dashboard",
            Page::Logger => "Logger",
            Page::FilterLists => "Filter Lists",
            Page::MyRules => "My Rules",
            Page::TrustedSites => "Trusted Sites",
            Page::Settings => "Settings",
        }
    }

    fn icon_char(&self) -> &'static str {
        match self {
            Page::Dashboard => "\u{2302}", // ⌂ home / dashboard
            Page::Logger => "\u{1F4CB}",   // 📋 clipboard / list
            Page::FilterLists => "\u{1F4DD}", // 📝 memo / filter lists
            Page::MyRules => "\u{2699}",   // ⚙ gear / rules
            Page::TrustedSites => "\u{1F6E1}", // 🛡 shield / trusted
            Page::Settings => "\u{2699}",  // ⚙ settings
        }
    }
}

struct CompileStatus {
    running: bool,
    message: String,
}

struct App {
    dns: DnsService,
    blocked_log: Vec<String>,
    max_log: usize,
    page: Page,
    status_text: String,
    status_good: bool,
    compile: CompileStatus,
    test_input: String,
    test_result: Option<bool>,
    whitelist_input: String,
    battery: String,
    show_admin_hint: bool,
    expanded: bool, // More/Less like uBO popup
}

impl Default for App {
    fn default() -> Self {
        Self::new()
    }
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
            page: Page::Dashboard,
            status_text: "Stopped".to_string(),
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
            expanded: false,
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
        self.status_text = if running {
            format!("Listening on 127.0.0.1:{}", self.dns.port())
        } else {
            "Stopped".to_string()
        };
        self.status_good = running;
    }

    fn start_dns(&mut self) {
        if self.dns.is_running() {
            return;
        }
        match self.dns.start() {
            Ok(()) => {
                self.refresh_status();
                self.status_good = true;
            }
            Err(e) => {
                self.status_text = format!("Error: {}", e);
                self.status_good = false;
                self.show_admin_hint = true;
            }
        }
    }

    fn stop_dns(&mut self) {
        self.dns.stop();
        self.refresh_status();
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
        self.compile.message = "Compiling filter lists\u{2026}".to_string();
        self.status_text = self.compile.message.clone();
        let (blocked, exceptions) = compile_blocklist(true);
        self.compile.running = false;
        self.compile.message = format!(
            "Compiled {} domains ({} exceptions)",
            blocked.len(),
            exceptions.len()
        );
        self.status_text = self.compile.message.clone();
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
                self.status_text = "System DNS pointed at 127.0.0.1".to_string();
                self.status_good = true;
            }
            Err(e) => {
                self.status_text = format!("Apply DNS failed: {}", e);
                self.status_good = false;
                self.show_admin_hint = true;
            }
        }
    }

    fn do_restore_dns(&mut self) {
        match restore_dns() {
            Ok(()) => {
                self.status_text = "System DNS restored".to_string();
                self.status_good = true;
            }
            Err(e) => {
                self.status_text = format!("Restore DNS failed: {}", e);
                self.status_good = false;
            }
        }
    }

    fn do_install_hosts(&mut self) {
        let code = cmd_install_hosts();
        if code == 0 {
            self.status_text = "Hosts file installed".to_string();
            self.status_good = true;
        } else {
            self.status_text = "Install hosts failed (admin needed\u{3f})".to_string();
            self.status_good = false;
            self.show_admin_hint = true;
        }
    }

    fn whitelist_domain(&mut self, domain: &str) {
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
        self.do_compile();
    }
}

// ---------------------------------------------------------------------------
// Programmatic SVG-style icons (no external files needed)
// ---------------------------------------------------------------------------

fn draw_power_icon(ui: &mut egui::Ui, on: bool, size: f32) {
    let (rect, _resp) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    let center = rect.center();
    let color = if on { PRIMARY_60 } else { INK_4 };

    // Outer circle
    ui.painter().circle_filled(center, size * 0.42, SURFACE_2);
    ui.painter()
        .circle_stroke(center, size * 0.42, egui::Stroke::new(2.0, color));

    // Power symbol: vertical line with gap at top
    let line_w = size * 0.14;
    let line_h = size * 0.55;
    let line_rect = egui::Rect::from_center_size(
        egui::pos2(center.x, center.y + size * 0.02),
        egui::vec2(line_w, line_h),
    );
    ui.painter().rect_filled(line_rect, 2.0, color);

    // Top circle gap piece
    let top_r = size * 0.10;
    ui.painter().circle_filled(
        egui::pos2(center.x, rect.top() + size * 0.16),
        top_r,
        color,
    );
}

fn draw_icon_char(ui: &mut egui::Ui, ch: &str, active: bool, size: f32) {
    let color = if active { PRIMARY_60 } else { INK_4 };
    let (rect, _resp) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        ch,
        egui::FontId::new(size * 0.55, egui::FontFamily::Proportional),
        color,
    );
}

fn draw_blocked_dot(ui: &mut egui::Ui) {
    let (rect, _resp) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), 4.0, UBO_RED);
}

fn draw_allowed_dot(ui: &mut egui::Ui) {
    let (rect, _resp) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), 4.0, GREEN);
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
            if status == "Charging" {
                return format!("Battery: {}% (charging)", cap);
            }
            let rate = std::fs::read_to_string(path.join("power_now"))
                .ok()
                .and_then(|s| s.trim().parse::<i64>().ok())
                .map(|v| v as f64 / 1e6);
            let energy = std::fs::read_to_string(path.join("energy_now"))
                .ok()
                .and_then(|s| s.trim().parse::<i64>().ok())
                .map(|v| v as f64 / 1e6);
            if let (Some(r), Some(e)) = (rate, energy) {
                if r > 0.0 {
                    return format!("Battery: {}% \u{223c} {:.1}h left ({:.2} W)", cap, e / r, r);
                }
            }
            return format!("Battery: {}% ({})", cap, status.to_lowercase());
        }
    }
    "Battery: -".to_string()
}

// ---------------------------------------------------------------------------
// eframe::App implementation
// ---------------------------------------------------------------------------

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.dns.is_running() {
            self.poll_blocked();
        }
        self.refresh_status();
        self.refresh_battery();

        let sidebar_w = 140.0;

        // ---- Left sidebar navigation (uBO-style icons) ----
        egui::SidePanel::left("sidebar")
            .default_width(sidebar_w)
            .show(ctx, |ui| {
                ui.set_min_width(sidebar_w);
                ui.vertical(|ui| {
                    ui.add_space(8.0);

                    // App title at top of sidebar
                    ui.label(
                        egui::RichText::new("uBlock OS")
                            .color(INK_1)
                            .strong()
                            .text_style(egui::TextStyle::Heading),
                    );
                    ui.label(
                        egui::RichText::new("It's a fork of UBlock Origin")
                            .color(WHISPER)
                            .small(),
                    );
                    ui.add_space(16.0);

                    // Navigation items
                    let pages = [
                        (Page::Dashboard, "\u{2302}", "Dashboard"),
                        (Page::Logger, "\u{1F4CB}", "Logger"),
                        (Page::FilterLists, "\u{1F4DD}", "Filter Lists"),
                        (Page::MyRules, "\u{2699}", "My Rules"),
                        (Page::TrustedSites, "\u{1F6E1}", "Trusted Sites"),
                        (Page::Settings, "\u{2699}", "Settings"),
                    ];

                    for (page, icon, label) in pages {
                        let active = self.page == page;
                        ui.horizontal(|ui| {
                            // Icon
                            let icon_btn = ui.button(
                                egui::RichText::new(icon)
                                    .color(if active { PRIMARY_60 } else { INK_1 })
                                    .text_style(egui::TextStyle::Heading),
                            );
                            if icon_btn.clicked() {
                                self.page = page;
                            }
                            if active {
                                icon_btn.rect; // highlight handled by color
                                let r = icon_btn.rect;
                                ui.painter().rect_filled(
                                    egui::Rect::from_min_max(
                                        egui::pos2(r.left() - 2.0, r.top()),
                                        egui::pos2(r.left() + 2.0, r.bottom()),
                                    ),
                                    2.0,
                                    PRIMARY_60,
                                );
                            }

                            // Label
                            let lbl_btn = ui.button(
                                egui::RichText::new(label)
                                    .color(if active { egui::Color32::WHITE } else { INK_4 })
                                    .text_style(egui::TextStyle::Small),
                            );
                            if lbl_btn.clicked() {
                                self.page = page;
                            }
                        });
                        ui.add_space(2.0);
                    }

                    ui.add_space(16.0);
                    ui.separator();
                    ui.add_space(8.0);

                    // Version + made with kindness at bottom of sidebar
                    ui.label(
                        egui::RichText::new(format!("v{}", VERSION))
                            .color(INK_4)
                            .text_style(egui::TextStyle::Small),
                    );
                    ui.label(
                        egui::RichText::new("Made with kindness")
                            .color(WHISPER)
                            .text_style(egui::TextStyle::Small),
                    );
                });
            });

        // ---- Main content area ----
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.set_min_size(egui::vec2(520.0, 600.0));
            ui.spacing_mut().item_spacing = egui::vec2(8.0, 8.0);

            // ---- Header: large power button + title ----
            egui::TopBottomPanel::top("header")
                .min_height(80.0)
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        // Large power button (uBO style)
                        let power_on = self.dns.is_running();
                        let power_size = 48.0;
                        let power_color = if power_on { PRIMARY_60 } else { INK_4 };

                        // Outer ring
                        let (ring_rect, ring_resp) =
                            ui.allocate_exact_size(egui::vec2(power_size, power_size), egui::Sense::click());
                        ui.painter().circle_filled(ring_rect.center(), power_size * 0.45, SURFACE_2);
                        ui.painter()
                            .circle_stroke(ring_rect.center(), power_size * 0.45, egui::Stroke::new(3.0, power_color));

                        if ring_resp.clicked() {
                            if power_on {
                                self.stop_dns();
                            } else {
                                self.start_dns();
                            }
                        }
                        if ring_resp.hovered() {
                            ring_resp.on_hover_text(if power_on { "Turn off blocking" } else { "Turn on blocking" });
                        }

                        // Power symbol (vertical line + top circle)
                        let line_w = power_size * 0.16;
                        let line_h = power_size * 0.50;
                        let line_rect = egui::Rect::from_center_size(
                            egui::pos2(ring_rect.center().x, ring_rect.center().y + power_size * 0.03),
                            egui::vec2(line_w, line_h),
                        );
                        ui.painter().rect_filled(line_rect, 2.0, power_color);
                        ui.painter().circle_filled(
                            egui::pos2(ring_rect.center().x, ring_rect.top() + power_size * 0.18),
                            power_size * 0.11,
                            power_color,
                        );

                        ui.add_space(16.0);

                        // Title
                        ui.vertical(|ui| {
                            ui.label(
                                egui::RichText::new("uBlock OS")
                                    .color(INK_1)
                                    .strong()
                                    .text_style(egui::TextStyle::Heading),
                            );
                            ui.label(
                                egui::RichText::new("It's a fork of UBlock Origin")
                                    .color(WHISPER)
                                    .small(),
                            );
                        });

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            // Status + battery
                            let running = self.dns.is_running();
                            let status_color = if running { GREEN } else { UBO_RED };
                            ui.label(
                                egui::RichText::new(format!("\u{25cf} {}", self.status_text))
                                    .color(status_color)
                                    .small(),
                            );
                            ui.label(
                                egui::RichText::new(&self.battery).color(WHISPER).small(),
                            );
                        });
                    });
                    ui.separator();
                });

            // ---- Stats strip (uBO popup style) ----
            egui::Frame::none()
                .fill(SURFACE_2)
                .rounding(8.0)
                .inner_margin(10.0)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let (blocked_count, exc_count) = self.blocklist_counts();
                        let (queries, blocked_q) = self.dns.stats();

                        // Blocked domains count
                        ui.vertical(|ui| {
                            ui.label(
                                egui::RichText::new(format!("{}", blocked_count))
                                    .color(egui::Color32::WHITE)
                                    .strong()
                                    .text_style(egui::TextStyle::Heading),
                            );
                            ui.label(
                                egui::RichText::new("domains blocked").color(WHISPER).small(),
                            );
                        });
                        ui.separator();

                        // Exceptions
                        ui.vertical(|ui| {
                            ui.label(
                                egui::RichText::new(format!("{}", exc_count))
                                    .color(INK_1)
                                    .strong(),
                            );
                            ui.label(
                                egui::RichText::new("exceptions").color(WHISPER).small(),
                            );
                        });
                        ui.separator();

                        // Queries blocked / total
                        ui.vertical(|ui| {
                            ui.label(
                                egui::RichText::new(format!("{}", blocked_q))
                                    .color(UBO_RED)
                                    .strong(),
                            );
                            ui.label(
                                egui::RichText::new(format!("queries / {} total", queries))
                                    .color(WHISPER)
                                    .small(),
                            );
                        });

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button(egui::RichText::new("Update lists").color(INK_1).small()).clicked() {
                                self.do_compile();
                            }
                            if self.compile.running {
                                ui.label(
                                    egui::RichText::new("compiling\u{2026}").color(WHISPER).small(),
                                );
                            }
                        });
                    });
                });

            ui.add_space(8.0);

            // ---- Content by page ----
            match self.page {
                Page::Dashboard => self.render_dashboard(ui),
                Page::Logger => self.render_logger(ui),
                Page::FilterLists => self.render_filter_lists(ui),
                Page::MyRules => self.render_my_rules(ui),
                Page::TrustedSites => self.render_trusted_sites(ui),
                Page::Settings => self.render_settings(ui),
            }

            ui.add_space(12.0);

            // ---- Footer ----
            ui.separator();
            ui.label(
                egui::RichText::new("Made with kindness. No account, no telemetry of its own.")
                    .color(WHISPER)
                    .text_style(egui::TextStyle::Small),
            );
            ui.label(
                egui::RichText::new(
                    "In-app ads over an app's own infrastructure can only be partially filtered at DNS level.",
                )
                .color(WHISPER)
                .text_style(egui::TextStyle::Small),
            );
        });

        // Admin hint toast (top-right)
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
                                    "Administrator rights needed for port 53 and system DNS.\
                                     Re-run with sudo / as Administrator, or use port 5353 for no-admin test mode.",
                                )
                                .color(INK_1)
                                .small(),
                            );
                        });
                });
        }

        // Request repaint so the blocked log stays live while DNS runs
        if self.dns.is_running() {
            ctx.request_repaint_after(std::time::Duration::from_millis(500));
        }
    }
}

// ---------------------------------------------------------------------------
// Page renderers
// ---------------------------------------------------------------------------

impl App {
    fn render_dashboard(&mut self, ui: &mut egui::Ui) {
        // Power state hint
        if !self.dns.is_running() {
            ui.label(
                egui::RichText::new("Click the power button to start blocking.")
                    .color(WHISPER)
                    .italics(),
            );
            ui.add_space(8.0);
        }

        // Recently blocked (live log)
        ui.heading(egui::RichText::new("Recently blocked").color(INK_1).strong());
        egui::ScrollArea::vertical()
            .id_source("blocked_log")
            .max_height(320.0)
            .show(ui, |ui| {
                if self.blocked_log.is_empty() {
                    ui.label(
                        egui::RichText::new("No blocked queries yet - start the blocker and browse.")
                            .color(WHISPER)
                            .small(),
                    );
                } else {
                    let entries: Vec<String> = self.blocked_log.iter().cloned().collect();
                    for entry in entries {
                        let domain: String = entry
                            .split_whitespace()
                            .next()
                            .unwrap_or(&entry)
                            .to_string();
                        ui.horizontal(|ui| {
                            draw_blocked_dot(ui);
                            ui.monospace(&entry).on_hover_text("Click to copy domain");
                            if ui.button("\u{2715}").on_hover_text("Whitelist this domain").clicked() {
                                self.whitelist_domain(&domain);
                            }
                        });
                        ui.separator();
                    }
                }
            });

        ui.add_space(12.0);

        // Domain tester
        egui::Frame::none()
            .fill(SURFACE_2)
            .rounding(8.0)
            .inner_margin(8.0)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("Test a domain").color(WHISPER).small());
                    ui.text_edit_singleline(&mut self.test_input);
                    if ui.button("Test").clicked() {
                        let name = self.test_input.trim().to_ascii_lowercase();
                        if !name.is_empty() {
                            match load_blocklist() {
                                Some((b, e)) => {
                                    self.test_result = Some(is_blocked(&name, &b, &e));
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
                    ui.label(egui::RichText::new("Whitelist a domain").color(WHISPER).small());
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
    }

    fn render_logger(&mut self, ui: &mut egui::Ui) {
        ui.heading(egui::RichText::new("Query Logger").color(INK_1).strong());
        ui.label(
            egui::RichText::new("Live DNS query log. Blocked queries appear in red.")
                .color(WHISPER)
                .small(),
        );
        ui.add_space(8.0);

        egui::ScrollArea::vertical()
            .id_source("logger_log")
            .max_height(420.0)
            .show(ui, |ui| {
                if self.blocked_log.is_empty() {
                    ui.label(
                        egui::RichText::new("No queries logged yet.")
                            .color(WHISPER)
                            .small(),
                    );
                } else {
                    let entries: Vec<String> = self.blocked_log.iter().cloned().collect();
                    for entry in entries {
                        ui.horizontal(|ui| {
                            draw_blocked_dot(ui);
                            ui.monospace(&entry);
                        });
                        ui.separator();
                    }
                }
            });
    }

    fn render_filter_lists(&mut self, ui: &mut egui::Ui) {
        ui.heading(egui::RichText::new("Filter Lists").color(INK_1).strong());
        ui.label(
            egui::RichText::new(
                "Uses the same filter lists as UBlock Origin: EasyList, EasyPrivacy,\
                 Peter Lowe's list and uBlock Origin uAssets.",
            )
            .color(WHISPER)
            .small(),
        );
        ui.add_space(8.0);

        if ui.button(egui::RichText::new("Recompile now").color(INK_1)).clicked() {
            self.do_compile();
        }
        if self.compile.running {
            ui.label(
                egui::RichText::new(&self.compile.message).color(WHISPER).small(),
            );
        }

        ui.add_space(12.0);
        ui.label(
            egui::RichText::new("About 100,000 blocked domains, 145 safe exceptions.")
                .color(WHISPER)
                .small(),
        );
        ui.label(
            egui::RichText::new(
                "In-app ads served over an app's own infrastructure can only be partially filtered.",
            )
            .color(WHISPER)
            .small(),
        );
    }

    fn render_my_rules(&mut self, ui: &mut egui::Ui) {
        ui.heading(egui::RichText::new("My Rules (Whitelist)").color(INK_1).strong());
        ui.label(
            egui::RichText::new(
                "Domains added here are never blocked. Stored in ~/.ublock-os/custom.txt",
            )
            .color(WHISPER)
            .small(),
        );
        ui.add_space(8.0);

        egui::ScrollArea::vertical()
            .id_source("my_rules")
            .max_height(340.0)
            .show(ui, |ui| {
                let custom = user_dir().join("custom.txt");
                let contents = std::fs::read_to_string(&custom).unwrap_or_default();
                let lines: Vec<&str> = contents.lines().filter(|l| !l.trim().is_empty()).collect();
                if lines.is_empty() {
                    ui.label(
                        egui::RichText::new("No custom rules yet.")
                            .color(WHISPER)
                            .small(),
                    );
                } else {
                    for line in lines {
                        ui.horizontal(|ui| {
                            ui.monospace(line);
                            if ui.button("\u{2715}").clicked() {
                                // Remove line - rewrite file without it
                                let kept: Vec<String> = contents
                                    .lines()
                                    .filter(|l| l.trim() != line)
                                    .map(|l| l.to_string())
                                    .collect();
                                if let Ok(mut f) =
                                    std::fs::File::create(&custom)
                                {
                                    let _ = writeln!(f, "{}", kept.join("\n"));
                                }
                                self.do_compile();
                            }
                        });
                        ui.separator();
                    }
                }
            });

        ui.add_space(12.0);
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("Add domain").color(WHISPER).small());
            ui.text_edit_singleline(&mut self.whitelist_input);
            if ui.button("Add").clicked() {
                let dom = self.whitelist_input.trim().to_string();
                if !dom.is_empty() {
                    self.whitelist_domain(&dom);
                    self.whitelist_input.clear();
                }
            }
        });
    }

    fn render_trusted_sites(&mut self, ui: &mut egui::Ui) {
        ui.heading(egui::RichText::new("Trusted Sites").color(INK_1).strong());
        ui.label(
            egui::RichText::new(
                "Sites on this list are never blocked. Same as My Rules above.",
            )
            .color(WHISPER)
            .small(),
        );
        ui.add_space(8.0);

        let custom = user_dir().join("custom.txt");
        let contents = std::fs::read_to_string(&custom).unwrap_or_default();
        let lines: Vec<&str> = contents.lines().filter(|l| !l.trim().is_empty()).collect();
        if lines.is_empty() {
            ui.label(
                egui::RichText::new("No trusted sites yet.")
                    .color(WHISPER)
                    .small(),
            );
        } else {
            for line in lines {
                ui.horizontal(|ui| {
                    draw_allowed_dot(ui);
                    ui.monospace(line);
                });
                ui.separator();
            }
        }

        ui.add_space(12.0);
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("Add site").color(WHISPER).small());
            ui.text_edit_singleline(&mut self.whitelist_input);
            if ui.button("Trust").clicked() {
                let dom = self.whitelist_input.trim().to_string();
                if !dom.is_empty() {
                    self.whitelist_domain(&dom);
                    self.whitelist_input.clear();
                }
            }
        });
    }

    fn render_settings(&mut self, ui: &mut egui::Ui) {
        ui.heading(egui::RichText::new("Settings").color(INK_1).strong());
        ui.add_space(8.0);

        // DNS port
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("DNS port").color(WHISPER).small());
            let mut port = self.dns.port().to_string();
            if ui.text_edit_singleline(&mut port).changed() {
                if let Ok(p) = port.parse::<u16>() {
                    let was_running = self.dns.is_running();
                    if was_running {
                        self.dns.stop();
                    }
                    self.dns = DnsService::new(
                        "127.0.0.1",
                        p,
                        vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
                        Arc::new(DomainSet::new()),
                        Arc::new(DomainSet::new()),
                    );
                    if was_running {
                        let _ = self.dns.start();
                    }
                }
            }
        });

        ui.add_space(12.0);

        // System DNS controls
        ui.label(egui::RichText::new("System DNS").color(INK_1).strong());
        ui.horizontal(|ui| {
            if ui.button(egui::RichText::new("Apply system DNS").color(INK_1)).clicked() {
                self.do_apply_dns();
            }
            if ui.button(egui::RichText::new("Restore DNS").color(INK_1)).clicked() {
                self.do_restore_dns();
            }
            if ui.button(egui::RichText::new("Install hosts file").color(INK_1)).clicked() {
                self.do_install_hosts();
            }
        });

        ui.add_space(12.0);

        // Admin status
        ui.label(
            egui::RichText::new(format!("Running as admin: {}", is_admin()))
                .color(WHISPER)
                .small(),
        );
        ui.label(
            egui::RichText::new(format!("DNS port: {}", self.dns.port())).color(WHISPER).small(),
        );

        ui.add_space(12.0);

        if ui.button(egui::RichText::new("Recompile filter lists").color(INK_1)).clicked() {
            self.do_compile();
        }
    }
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

#[cfg(feature = "gui")]
fn load_app_icon() -> Option<egui::IconData> {
    use image::GenericImageView;
    // Load our custom uBlock OS logo
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let logo_path = manifest_dir.join("..").join("assets").join("logo.png");
    
    if !logo_path.exists() {
        eprintln!("Icon file not found at: {}", logo_path.display());
        return None;
    }
    
    let img = match image::open(&logo_path) {
        Ok(img) => img,
        Err(e) => {
            eprintln!("Warning: Could not load app icon from {}: {}", logo_path.display(), e);
            return None;
        }
    };
    
    let rgba = img.to_rgba8();
    let (width, height) = rgba.dimensions();
    Some(egui::IconData {
        rgba: rgba.into_raw(),
        width,
        height,
    })
}

#[cfg(not(feature = "gui"))]
fn load_app_icon() -> Option<egui::IconData> {
    None
}

fn main() -> eframe::Result {
    // Request administrator rights on launch so the blocker can bind port 53
    // and change system DNS. On Linux this shows a single sudo password
    // prompt; on macOS a native osascript dialog; on Windows UAC is handled
    // by the installer/exe manifest.
    if !elevate_if_needed() {
        return Ok(()); // elevated process takes over
    }

    // Filter out --elevated and --no-admin so they aren't mistaken for flags.
    let _args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--elevated" && a != "--no-admin")
        .collect();

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([700.0, 760.0])
            .with_min_inner_size([520.0, 600.0])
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
