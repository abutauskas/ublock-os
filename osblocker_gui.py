#!/usr/bin/env python3
"""
uBlock OS graphical interface — styled like the UBlock Origin extension popup.

Dark theme, big power toggle, blocked-domain counter, recently blocked list,
and the OS-level controls (system DNS, hosts file). Made with kindness.
"""

import sys
import os
import threading
from datetime import datetime

from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QPushButton, QLineEdit, QPlainTextEdit, QFrame,
    QMessageBox, QSizePolicy, QListWidget, QListWidgetItem,
    QCheckBox, QSpinBox,
)
from PySide6.QtCore import Qt, QThread, Signal, QTimer, QSize
from PySide6.QtGui import QFont, QColor, QPalette, QPixmap, QCursor

import osblocker
from osblocker import (
    VERSION, compile_blocklist, load_blocklist, is_blocked,
    cmd_install_hosts, cmd_restore_hosts, cmd_apply_dns, cmd_restore_dns,
    DNSServer, is_admin, admin_hint, hosts_path,
)

# ---------- palette (uBlock Origin dark style) ----------
BG = "#1e1e1e"
PANEL = "#2a2a2a"
PANEL_2 = "#333333"
BORDER = "#404040"
TEXT = "#e0e0e0"
MUTED = "#9e9e9e"
RED = "#d32f2f"
RED_HOVER = "#ef5350"
RED_DIM = "#6b1f1f"
GREEN = "#388e3c"
GREEN_DIM = "#1b5e20"
WHISPER = "#5c5c5c"


def qcolor(hexstr):
    return QColor(hexstr)


def log_line(text):
    return f"[{datetime.now().strftime('%H:%M:%S')}] {text}"


class TaskThread(QThread):
    """Runs one blocking operation off the GUI thread."""
    result = Signal(object)
    error = Signal(str)

    def __init__(self, fn, *args):
        super().__init__()
        self.fn = fn
        self.args = args

    def run(self):
        try:
            self.result.emit(self.fn(*self.args))
        except Exception as exc:  # noqa: BLE001
            self.error.emit(str(exc))


class DNSServerThread(QThread):
    status = Signal(str)
    blocked = Signal(str, str)   # domain, client ip
    error = Signal(str)

    def __init__(self, bind="127.0.0.1", port=53, upstream="1.1.1.1,8.8.8.8"):
        super().__init__()
        self.bind = bind
        self.port = port
        self.upstream = upstream
        self._srv = None

    def run(self):
        try:
            blocked, exceptions = load_blocklist()
            if blocked is None:
                self.status.emit("Compiling filter lists ...")
                blocked, exceptions, _ = compile_blocklist(do_fetch=True)
            self.status.emit(f"Loaded {len(blocked):,} blocked domains, "
                             f"{len(exceptions):,} exceptions")
            upstreams = [u for u in self.upstream.split(",") if u.strip()]
            self._srv = DNSServer(
                (self.bind, self.port), blocked, exceptions, upstreams,
                on_block=lambda domain, client: self.blocked.emit(domain, client),
            )
            self.status.emit(f"Listening on 127.0.0.1:{self.port}")
            self._srv.serve_forever(poll_interval=0.5)
        except PermissionError as exc:
            self.error.emit(
                f"Port {self.port} needs administrator rights.\n{exc}\n\n"
                "Tick 'Test mode (port 5353)' for a no-admin test, "
                "or run the app with sudo / as Administrator."
            )
        except OSError as exc:  # noqa: BLE001
            self.error.emit(str(exc))
        finally:
            self.status.emit("Stopped")

    def stop(self):
        if self._srv:
            self._srv.shutdown()


class BlockedItem(QWidget):
    """A single row in the recently-blocked list, uBO-logger style."""
    def __init__(self, domain, time_str, client_ip):
        super().__init__()
        lay = QHBoxLayout(self)
        lay.setContentsMargins(8, 4, 8, 4)
        lay.setSpacing(8)

        self.domain = domain
        self.client_ip = client_ip

        dot = QLabel("●")
        dot.setStyleSheet(f"color: {RED}; font-size: 10px;")
        dot.setFixedWidth(12)

        self.dom_lbl = QLabel(domain)
        self.dom_lbl.setStyleSheet(f"color: {TEXT}; font-size: 13px; font-family: 'Consolas','monospace';")
        self.dom_lbl.setWordWrap(False)

        self.time_lbl = QLabel(time_str)
        self.time_lbl.setStyleSheet(f"color: {WHISPER}; font-size: 11px; font-family: 'Consolas','monospace';")
        self.time_lbl.setFixedWidth(60)

        self.client_lbl = QLabel(client_ip)
        self.client_lbl.setStyleSheet(f"color: {WHISPER}; font-size: 11px; font-family: 'Consolas','monospace';")
        self.client_lbl.setFixedWidth(80)

        self.del_btn = QPushButton("×")
        self.del_btn.setFixedSize(24, 24)
        self.del_btn.setCursor(QCursor(Qt.PointingHandCursor))
        self.del_btn.setStyleSheet(
            f"QPushButton {{ background: transparent; color: {MUTED}; "
            f"border: none; font-size: 16px; padding: 0; }}"
            f"QPushButton:hover {{ color: {RED_HOVER}; }}"
        )

        lay.addWidget(dot)
        lay.addWidget(self.dom_lbl, 1)
        lay.addWidget(self.time_lbl)
        lay.addWidget(self.client_lbl)
        lay.addWidget(self.del_btn)

    def mousePressEvent(self, event):
        # clicking the row copies the domain
        QApplication.clipboard().setText(self.domain)
        super().mousePressEvent(event)


class UBlockOSWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("uBlock OS")
        self.setMinimumSize(640, 560)
        self.setWindowFlags(Qt.Window)
        self.dns_thread = None
        self.task_thread = None
        self.blocked_history = []   # list of (domain, time, client)
        self._build_ui()
        self._refresh_status()
        self._refresh_battery()
        self._bat_timer = QTimer(self)
        self._bat_timer.timeout.connect(self._refresh_battery)
        self._bat_timer.start(5000)

    # ---------------------------------------------------------------- UI build
    def _build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(12)

        # ---- header bar: logo + title + power button
        head = QHBoxLayout()
        head.setContentsMargins(0, 0, 0, 0)
        head.setSpacing(12)

        logo = QLabel()
        logo_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                 "assets", "logo.png")
        if os.path.isfile(logo_path):
            pix = QPixmap(logo_path).scaled(28, 28, Qt.KeepAspectRatio,
                                            Qt.SmoothTransformation)
            logo.setPixmap(pix)
        logo.setFixedSize(32, 32)
        head.addWidget(logo)

        title = QLabel("uBlock OS")
        title.setStyleSheet("color:#e0e0e0; font-size: 16px; font-weight: 700;")
        head.addWidget(title)
        head.addSpacing(4)
        sub = QLabel("It's a fork of UBlock Origin")
        sub.setStyleSheet(f"color: {MUTED}; font-size: 11px;")
        head.addWidget(sub)
        head.addStretch()

        self.power_btn = QPushButton("OFF")
        self.power_btn.setCheckable(True)
        self.power_btn.setFixedSize(52, 26)
        self.power_btn.setCursor(QCursor(Qt.PointingHandCursor))
        self.power_btn.setStyleSheet(
            f"QPushButton {{ background: {RED_DIM}; color: {WHISPER}; "
            f"border: 1px solid {BORDER}; border-radius: 13px; "
            f"font-size: 11px; font-weight: 700; letter-spacing: 0.5px; }}"
            f"QPushButton:checked {{ background: {RED}; color: #fff; "
            f"border-color: {RED_HOVER}; }}"
            f"QPushButton:checked:hover {{ background: {RED_HOVER}; }}"
            f"QPushButton:!checked:hover {{ background: {RED_DIM}; "
            f"border-color: {WHISPER}; }}"
        )
        self.power_btn.toggled.connect(self._on_power_toggled)
        head.addWidget(self.power_btn)
        root.addLayout(head)

        # ---- stat strip: big blocked counter
        strip = QFrame()
        strip.setStyleSheet(f"background:{PANEL}; border:1px solid {BORDER}; border-radius:10px;")
        strip_l = QHBoxLayout(strip)
        strip_l.setContentsMargins(16, 12, 16, 12)
        self.blocked_lbl = QLabel("0")
        self.blocked_lbl.setStyleSheet("color:#fff; font-size: 30px; font-weight: 800;")
        self.blocked_lbl.setAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        info = QVBoxLayout()
        info.setSpacing(2)
        self.blocked_sub = QLabel("domains blocked (total in lists)")
        self.blocked_sub.setStyleSheet(f"color: {MUTED}; font-size: 11px;")
        self.compiled_lbl = QLabel("Lists not compiled")
        self.compiled_lbl.setStyleSheet(f"color: {MUTED}; font-size: 11px;")
        info.addWidget(self.blocked_sub)
        info.addWidget(self.compiled_lbl)
        strip_l.addWidget(self.blocked_lbl)
        strip_l.addSpacing(16)
        strip_l.addLayout(info)
        strip_l.addStretch()
        self.update_btn = QPushButton("Update lists")
        self.update_btn.setCursor(QCursor(Qt.PointingHandCursor))
        self.update_btn.setFixedHeight(26)
        self.update_btn.setStyleSheet(
            f"QPushButton {{ background: transparent; color: {WHISPER}; "
            f"border: 1px solid {BORDER}; border-radius: 6px; font-size: 11px; "
            f"padding: 0 10px; }}"
            f"QPushButton:hover {{ background: {PANEL_2}; border-color: {WHISPER}; }}"
        )
        self.update_btn.clicked.connect(self._do_compile)
        strip_l.addWidget(self.update_btn)
        root.addWidget(strip)

        # ---- battery row
        self.battery_lbl = QLabel("Battery: —")
        self.battery_lbl.setStyleSheet(f"color: {WHISPER}; font-size: 11px;")
        root.addWidget(self.battery_lbl)

        # ---- recently blocked list
        root.addWidget(self._section_label("Recently blocked"))
        self.list_w = QListWidget()
        self.list_w.setStyleSheet(
            f"QListWidget {{ background: {PANEL}; border: 1px solid {BORDER}; "
            f"border-radius: 8px; outline: none; }}"
            f"QListWidget::item {{ border: none; padding: 0; }}"
        )
        self.list_w.setAlternatingRowColors(False)
        self.list_w.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        self.list_w.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        root.addWidget(self.list_w, 1)

        empty = QLabel("No blocked queries yet — start the blocker and browse.")
        empty.setStyleSheet(f"color: {WHISPER}; font-size: 12px;")
        empty.setAlignment(Qt.AlignCenter)
        self.list_w.addItem(QListWidgetItem())
        self.list_w.setItemWidget(self.list_w.item(0), empty)

        # ---- bottom controls
        bottom = QHBoxLayout()
        bottom.setSpacing(10)

        self.dns_btn = QPushButton("Apply system DNS")
        self.dns_btn.setCursor(QCursor(Qt.PointingHandCursor))
        self.dns_btn.setFixedHeight(32)
        self.dns_btn.setStyleSheet(
            f"QPushButton {{ background: {PANEL_2}; color: {TEXT}; "
            f"border: 1px solid {BORDER}; border-radius: 6px; font-size: 12px; "
            f"padding: 0 14px; }}"
            f"QPushButton:hover {{ background: {PANEL}; border-color: {WHISPER}; }}"
            f"QPushButton:disabled {{ color: {WHISPER}; border-color: #333333; }}"
        )
        self.dns_btn.clicked.connect(self._do_apply_dns)

        self.hosts_btn = QPushButton("Install hosts file")
        self.hosts_btn.setCursor(QCursor(Qt.PointingHandCursor))
        self.hosts_btn.setFixedHeight(32)
        self.hosts_btn.setStyleSheet(
            f"QPushButton {{ background: {PANEL_2}; color: {TEXT}; "
            f"border: 1px solid {BORDER}; border-radius: 6px; font-size: 12px; "
            f"padding: 0 14px; }}"
            f"QPushButton:hover {{ background: {PANEL}; border-color: {WHISPER}; }}"
            f"QPushButton:disabled {{ color: {WHISPER}; border-color: #333333; }}"
        )
        self.hosts_btn.clicked.connect(self._do_install_hosts)

        self.restore_btn = QPushButton("Restore DNS")
        self.restore_btn.setCursor(QCursor(Qt.PointingHandCursor))
        self.restore_btn.setFixedHeight(32)
        self.restore_btn.setStyleSheet(
            f"QPushButton {{ background: {PANEL_2}; color: {TEXT}; "
            f"border: 1px solid {BORDER}; border-radius: 6px; font-size: 12px; "
            f"padding: 0 14px; }}"
            f"QPushButton:hover {{ background: {PANEL}; border-color: {WHISPER}; }}"
            f"QPushButton:disabled {{ color: {WHISPER}; border-color: #333333; }}"
        )
        self.restore_btn.clicked.connect(self._do_restore_dns)

        bottom.addWidget(self.dns_btn)
        bottom.addWidget(self.hosts_btn)
        bottom.addWidget(self.restore_btn)
        bottom.addStretch()

        mode_row = QHBoxLayout()
        self.test_mode = QCheckBox("Test mode (port 5353, no admin)")
        self.test_mode.setStyleSheet(f"color: {MUTED}; font-size: 11px;")
        self.test_mode.stateChanged.connect(
            lambda s: self.port_spin.setValue(5353 if s else 53))
        mode_row.addWidget(self.test_mode)

        self.port_spin = QSpinBox()
        self.port_spin.setRange(1, 65535)
        self.port_spin.setValue(53)
        self.port_spin.setFixedWidth(70)
        self.port_spin.setStyleSheet(
            f"QSpinBox {{ background: {PANEL}; color: {TEXT}; border: 1px solid {BORDER}; "
            f"border-radius: 4px; padding: 2px 6px; font-size: 11px; }}"
        )
        mode_row.addWidget(QLabel("Port:"))
        mode_row.addWidget(self.port_spin)
        mode_row.addStretch()
        bottom.addLayout(mode_row)
        root.addLayout(bottom)

        # ---- whitelist row
        root.addWidget(self._section_label("Whitelist a domain"))
        wl_row = QHBoxLayout()
        self.wl_edit = QLineEdit()
        self.wl_edit.setPlaceholderText("example.com")
        self.wl_edit.setFixedHeight(32)
        self.wl_edit.setStyleSheet(
            f"QLineEdit {{ background: {PANEL}; color: {TEXT}; border: 1px solid {BORDER}; "
            f"border-radius: 6px; padding: 0 10px; font-size: 12px; }}"
        )
        self.wl_add = QPushButton("Whitelist")
        self.wl_add.setCursor(QCursor(Qt.PointingHandCursor))
        self.wl_add.setFixedHeight(32)
        self.wl_add.setStyleSheet(
            f"QPushButton {{ background: {PANEL_2}; color: {TEXT}; "
            f"border: 1px solid {BORDER}; border-radius: 6px; font-size: 11px; "
            f"padding: 0 14px; }}"
            f"QPushButton:hover {{ background: {PANEL}; border-color: {WHISPER}; }}"
        )
        self.wl_add.clicked.connect(self._do_whitelist)
        wl_row.addWidget(self.wl_edit, 1)
        wl_row.addWidget(self.wl_add)
        root.addLayout(wl_row)

        # ---- footer
        foot = QLabel("Made with kindness. No account, no telemetry of its own. "
                      "In-app ads served over an app's own infrastructure "
                      "(e.g. Roblox immersive ads) can only be partially filtered here.")
        foot.setWordWrap(True)
        foot.setStyleSheet(f"color: {WHISPER}; font-size: 10px; margin-top: 8px;")
        root.addWidget(foot)

    @staticmethod
    def _section_label(text):
        lbl = QLabel(text.upper())
        lbl.setStyleSheet(f"color: {WHISPER}; font-size: 10px; font-weight: 700; "
                          f"letter-spacing: 0.6px; margin-top: 6px;")
        return lbl

    def _style_app_dark(self, app):
        app.setStyle("Fusion")
        pal = QPalette()
        pal.setColor(QPalette.Window, qcolor(BG))
        pal.setColor(QPalette.WindowText, qcolor(TEXT))
        pal.setColor(QPalette.Base, qcolor(PANEL))
        pal.setColor(QPalette.AlternateBase, qcolor(PANEL_2))
        pal.setColor(QPalette.Text, qcolor(TEXT))
        pal.setColor(QPalette.Button, qcolor(PANEL_2))
        pal.setColor(QPalette.ButtonText, qcolor(TEXT))
        pal.setColor(QPalette.Highlight, qcolor(RED))
        pal.setColor(QPalette.HighlightedText, qcolor("#fff"))
        app.setPalette(pal)
        app.setStyleSheet(f"""
            QMainWindow {{ background: {BG}; }}
            QSpinBox {{ background: {PANEL}; color: {TEXT}; border: 1px solid {BORDER};
                        border-radius: 4px; padding: 2px 6px; font-size: 11px; }}
            QPlainTextEdit {{ background: {PANEL}; color: {TEXT}; border: 1px solid {BORDER};
                              border-radius: 6px; }}
            QCheckBox {{ color: {TEXT}; spacing: 8px; }}
            QListWidget::item:selected {{ background: {PANEL_2}; }}
        """)

    # ---------------------------------------------------------------- status
    def _refresh_status(self):
        blocked, exceptions = load_blocklist()
        if blocked is None:
            self.blocked_lbl.setText("—")
            self.compiled_lbl.setText("Compile lists to build the blocker")
        else:
            self.blocked_lbl.setText(f"{len(blocked):,}")
            self.compiled_lbl.setText(f"{len(blocked):,} blocked · {len(exceptions):,} exceptions")
        running = self.dns_thread is not None and self.dns_thread.isRunning()
        self.power_btn.setChecked(running)
        self.power_btn.setText("ON" if running else "OFF")
        self.update_btn.setEnabled(self.task_thread is None)

    def _refresh_battery(self):
        base = "/sys/class/power_supply"
        info = None
        if os.path.isdir(base):
            for name in os.listdir(base):
                p = os.path.join(base, name)
                try:
                    typ = open(os.path.join(p, "type")).read().strip()
                except OSError:
                    continue
                if typ != "Battery":
                    continue
                try:
                    cap = int(open(os.path.join(p, "capacity")).read().strip())
                except (OSError, ValueError):
                    continue
                try:
                    status = open(os.path.join(p, "status")).read().strip()
                except OSError:
                    status = "?"
                try:
                    rate = int(open(os.path.join(p, "power_now")).read().strip()) / 1e6
                    energy = int(open(os.path.join(p, "energy_now")).read().strip()) / 1e6
                except (OSError, ValueError):
                    rate = energy = None
                info = (cap, status, rate, energy)
                break
        if not info:
            self.battery_lbl.setText("Battery: —")
            return
        cap, status, rate, energy = info
        if status == "Charging":
            txt = f"Battery: {cap}% (charging)"
        elif rate and rate > 0 and energy is not None:
            hours = energy / rate
            txt = f"Battery: {cap}% — about {hours:.1f}h left ({rate:.2f} W)"
        else:
            txt = f"Battery: {cap}% ({status.lower()})"
        self.battery_lbl.setText(txt)

    # ---------------------------------------------------------------- actions
    def _admin_required(self):
        if not is_admin():
            QMessageBox.warning(self, "Administrator rights needed",
                                f"{admin_hint()}.")
            return False
        return True

    def _start_task(self, fn, *args, label="Working..."):
        if self.task_thread and self.task_thread.isRunning():
            return
        self._log(f"{label} ...")
        self.task_thread = TaskThread(fn, *args)
        self.task_thread.result.connect(lambda r: self._task_done(label, r))
        self.task_thread.error.connect(lambda e: self._task_error(label, e))
        self.task_thread.finished.connect(self._refresh_status)
        self.task_thread.start()

    def _task_done(self, label, result):
        self._log(f"{label} done.")
        if isinstance(result, str):
            self._log(result)
        self._refresh_status()

    def _task_error(self, label, error):
        self._log(f"{label} failed: {error}")
        QMessageBox.warning(self, "Operation failed", error)

    def _on_power_toggled(self, checked):
        if checked:
            self._do_start()
        else:
            self._do_stop()

    def _do_start(self):
        if self.dns_thread and self.dns_thread.isRunning():
            return
        port = self.port_spin.value()
        if port == 53 and not is_admin():
            self.power_btn.setChecked(False)
            QMessageBox.warning(
                self, "Administrator rights needed",
                f"Binding port {port} needs administrator rights.\n{admin_hint()}\n\n"
                "Tick 'Test mode (port 5353)' to try without admin rights, "
                "or run the app with sudo / as Administrator.")
            return
        self._log(f"Starting blocker on 127.0.0.1:{port} ...")
        self.dns_thread = DNSServerThread(port=port,
                                          upstream="1.1.1.1,8.8.8.8")
        self.dns_thread.status.connect(self._log)
        self.dns_thread.blocked.connect(self._on_blocked)
        self.dns_thread.error.connect(self._on_dns_error)
        self.dns_thread.finished.connect(
            lambda: setattr(self, "dns_thread", None) or self._refresh_status())
        self.dns_thread.start()
        self._refresh_status()

    def _do_stop(self):
        if not self.dns_thread:
            return
        self._log("Stopping blocker ...")
        self.dns_thread.stop()

    def _on_blocked(self, domain, client):
        now = datetime.now().strftime("%H:%M")
        self.blocked_history.insert(0, (domain, now, client))
        if len(self.blocked_history) > 200:
            self.blocked_history.pop()
        self._add_list_row(domain, now, client)
        self._log(f"[block] {domain}  (from {client})")
        QApplication.instance().alert(self)

    def _on_dns_error(self, error):
        self._log(f"Blocker error: {error}")
        QMessageBox.warning(self, "Blocker error", error)
        self.power_btn.setChecked(False)
        self._refresh_status()

    def _add_list_row(self, domain, time_str, client):
        # remove the empty placeholder if present
        if self.list_w.count() == 1:
            it0 = self.list_w.item(0)
            w = self.list_w.itemWidget(it0)
            if w and isinstance(w, QLabel):
                self.list_w.takeItem(0)
        item = QListWidgetItem()
        item.setSizeHint(QSize(0, 34))
        row = BlockedItem(domain, time_str, client)
        row.del_btn.clicked.connect(
            lambda: self._remove_history_row(domain, item))
        self.list_w.insertItem(0, item)
        self.list_w.setItemWidget(item, row)

    def _remove_history_row(self, domain, item):
        self.blocked_history = [h for h in self.blocked_history if h[0] != domain]
        self.list_w.takeItem(self.list_w.row(item))
        if self.list_w.count() == 0:
            empty = QLabel("No blocked queries yet — start the blocker and browse.")
            empty.setStyleSheet(f"color: {WHISPER}; font-size: 12px;")
            empty.setAlignment(Qt.AlignCenter)
            self.list_w.addItem(QListWidgetItem())
            self.list_w.setItemWidget(self.list_w.item(0), empty)

    def _log(self, text):
        # keep a small in-window log via the status line only; print too
        print(log_line(text))

    def _do_compile(self):
        self._start_task(compile_blocklist, True)

    def _do_apply_dns(self):
        if not self._admin_required():
            return
        self._start_task(cmd_apply_dns, [], label="Applying system DNS")

    def _do_restore_dns(self):
        if not self._admin_required():
            return
        self._start_task(cmd_restore_dns, [], label="Restoring system DNS")

    def _do_install_hosts(self):
        if not self._admin_required():
            return
        self._start_task(cmd_install_hosts, [], label="Installing hosts file")

    def _do_whitelist(self):
        name = self.wl_edit.text().strip()
        if not name:
            return
        blocked, exceptions = load_blocklist()
        if blocked is None:
            QMessageBox.warning(self, "Compile first",
                                "Compile the filter lists before whitelisting.")
            return
        # add to exceptions (rewrites blocklist minus exceptions)
        custom = os.path.join(osblocker.user_dir(), "custom.txt")
        # append exception line if not already there
        try:
            existing = open(custom, encoding="utf-8").read() if os.path.isfile(custom) else ""
        except OSError:
            existing = ""
        if name not in existing.split():
            with open(custom, "a", encoding="utf-8") as f:
                f.write(name + "\n")
        self._start_task(compile_blocklist, True, label="Whitelisting and recompiling")
        self.wl_edit.clear()
        self._log(f"Whitelisted {name}")

    # ---------------------------------------------------------------- close
    def closeEvent(self, event):
        if self.dns_thread and self.dns_thread.isRunning():
            self.dns_thread.stop()
        event.accept()


def main():
    app = QApplication(sys.argv)
    app.setApplicationName("uBlock OS")
    window = UBlockOSWindow()
    window._style_app_dark(app)
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
