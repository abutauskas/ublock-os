#!/usr/bin/env python3
"""
uBlock OS - OS-wide ad & tracker blocking using uBlock Origin filter lists.

Unofficial community tool. Not affiliated with the uBlock Origin project.
Filter lists are fetched from their public sources (uBlock Origin's uAssets,
EasyList, EasyPrivacy, Peter Lowe's list) - see README.md for attribution.

How it works (no browser extension, no kernel driver):
  * `run`          : a local DNS sinkhole (like Pi-hole). Point your OS DNS at
                     127.0.0.1 while this runs and blocked domains resolve to
                     0.0.0.0 / :: for every app on the machine, not just browsers.
  * `install-hosts`: simpler fallback - writes the blocked domains into the
                     OS hosts file (Windows/macOS/Linux all read it natively).
                     No daemon needed, but the file gets large.

Stdlib-only on purpose: the same file runs on Windows, macOS and Linux with
nothing to `pip install`. Build a native executable with PyInstaller using
build-linux.sh / build-macos.sh / build-windows.bat.
"""

import argparse
import json
import os
import platform
import re
import shutil
import socket
import struct
import sys
import threading
import time
import urllib.request
from datetime import datetime
from socketserver import ThreadingUDPServer, BaseRequestHandler

VERSION = "1.0.0"
APP_NAME = "ublock-os"

# --------------------------------------------------------------------------
# Sources: uBlock Origin's own lists (vendored under vendor/uAssets if the
# repo was cloned next to this script) + the big EasyList-family lists that
# uBlock Origin itself subscribes to by default (see uBlock-Origin/assets).
# --------------------------------------------------------------------------
SOURCES = [
    # name, download URL, vendored path relative to vendor/uAssets/filters/
    ("easylist",    "https://easylist.to/easylist/easylist.txt", None),
    ("easyprivacy", "https://easylist.to/easylist/easyprivacy.txt", None),
    ("ubo-filters", "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters.txt", "filters.txt"),
    ("ubo-privacy", "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/privacy.txt", "privacy.txt"),
    ("ubo-badware", "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/badware.txt", "badware.txt"),
    ("ubo-resource-abuse", "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/resource-abuse.txt", "resource-abuse.txt"),
    ("peterlowe",   "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=plain&showall=1&mimetype=plaintext", None),
]

SKIP_HOSTS_NAMES = {
    "localhost", "localhost.localdomain", "broadcasthost",
    "ip6-localhost", "ip6-loopback", "ip6-allnodes", "ip6-allrouters",
    "ip6-allhosts", "local", "home", "router", "gateway",
}

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?\.)+[a-z]{2,}$")
HOSTS_LINE_RE = re.compile(r"^(?:\d{1,3}(?:\.\d{1,3}){3}|::1)\s+([^\s#]+)")


def user_dir():
    return os.path.join(os.path.expanduser("~"), "." + APP_NAME)


def lists_cache_dir():
    d = os.path.join(user_dir(), "lists")
    os.makedirs(d, exist_ok=True)
    return d


def here():
    if getattr(sys, "frozen", False):
        return getattr(sys, "_MEIPASS", os.path.dirname(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def vendor_filters_dir():
    for base in (here(), os.getcwd()):
        for cand in (
            os.path.join(base, "vendor", "uAssets", "filters"),
            os.path.join(base, "uAssets", "filters"),
            os.path.join(base, "..", "vendor", "uAssets", "filters"),
        ):
            if os.path.isdir(cand):
                return cand
    return None


def valid_domain(name):
    name = name.strip().lower().rstrip(".")
    if name.startswith("*."):
        name = name[2:]
    if not name or name in SKIP_HOSTS_NAMES:
        return None
    if not DOMAIN_RE.match(name):
        return None
    return name


# --------------------------------------------------------------------------
# Filter parsing: Adblock/uBO syntax -> plain domain set (for DNS/hosts).
# DNS and hosts only understand whole domains, so:
#   ||ads.example.com^          -> block ads.example.com       (kept)
#   ||www.youtube.com/watch?... -> path-specific, SKIPPED      (would break YouTube)
#   example.com##.ad            -> cosmetic, skipped (extension-only feature)
#   /regex/ , *wild*card*       -> skipped
#   $options are honoured conservatively: rules restricted to specific
#   sites ($domain=...) or that MODIFY rather than block a resource
#   ($removeparam, $replace, $redirect, $csp, ...) are skipped entirely.
#   Flattening them to global block/unblock would e.g. block youtube.com
#   (||youtube.com^$removeparam=pp) or unblock doubleclick.net everywhere
#   (@@||doubleclick.net^$script,domain=arcai.com is only an exception
#   while visiting arcai.com).
# --------------------------------------------------------------------------
_KEEP_OPTS = {
    "important", "third-party", "1p", "3p", "match-case", "empty",
    "popup", "popunder", "document", "script", "stylesheet", "style",
    "image", "media", "font", "xhr", "xmlhttprequest", "ping",
    "websocket", "subdocument", "frame", "object", "object-subrequest",
    "other", "bg",
}
_SKIP_OPT_PREFIXES = (
    "domain=", "removeparam", "redirect", "replace", "patch-js",
    "csp=", "webrtc", "header=", "denyallow", "rewrite",
)


def _options_are_plain_block(opts_str):
    """True only if every $option is a plain resource-type/party modifier."""
    for opt in opts_str.split(","):
        opt = opt.strip().lower()
        if not opt:
            continue
        if opt.startswith(_SKIP_OPT_PREFIXES):
            return False
        if opt.lstrip("~") not in _KEEP_OPTS:
            return False  # unknown modifier: be conservative, skip the rule
    return True


def parse_list_text(text, blocked, exceptions, stats):
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("!", "#", "[")):
            if line.startswith("["):
                stats["skipped_format"] += 1
            continue
        exception = line.startswith("@@")
        if exception:
            line = line[2:]
        if "##" in line or "#@#" in line or "#$#" in line or "#?#" in line:
            stats["skipped_cosmetic"] += 1
            continue
        if "$" in line:
            core, opts_str = line.split("$", 1)
            core = core.strip()
            if not _options_are_plain_block(opts_str):
                stats["skipped_option"] += 1
                continue
        else:
            core = line.strip()
        if not core:
            continue

        # hosts-style line: "0.0.0.0 ads.example.com"
        m = HOSTS_LINE_RE.match(core)
        if m:
            dom = valid_domain(m.group(1))
            if dom:
                (exceptions if exception else blocked).add(dom)
                stats["hosts_rules"] += 1
            continue

        if core.startswith("||"):
            rest = core[2:]
            if rest.startswith("*."):
                rest = rest[2:]
            # host part ends at the first delimiter
            idx = len(rest)
            delim = ""
            for ch in ("/", "^", ":", "*", "?"):
                j = rest.find(ch)
                if j != -1 and j < idx:
                    idx, delim = j, ch
            if delim == "/":
                stats["skipped_path"] += 1  # path-only rule: cannot block at DNS level
                continue
            if delim not in ("^", "", ":"):
                stats["skipped_pattern"] += 1
                continue
            dom = valid_domain(rest[:idx])
            if dom:
                (exceptions if exception else blocked).add(dom)
                stats["domain_rules"] += 1
            else:
                stats["skipped_pattern"] += 1
            continue

        if core.startswith(("|", "/", "*", "\\")):
            stats["skipped_pattern"] += 1
            continue

        # bare domain line, e.g. a hosts-plain list entry
        dom = valid_domain(core)
        if dom:
            (exceptions if exception else blocked).add(dom)
            stats["domain_rules"] += 1
        else:
            stats["skipped_pattern"] += 1


def fetch_url(url, dest):
    req = urllib.request.Request(url, headers={"User-Agent": f"{APP_NAME}/{VERSION} (uBlock Origin filter lists)"})
    with urllib.request.urlopen(req, timeout=60) as r:
        data = r.read()
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    with open(dest, "wb") as f:
        f.write(data)
    return len(data)


def resolve_source(name, url, vendor_rel, do_fetch):
    """Return (path, origin) for one list: vendored copy, then cache, then download."""
    vdir = vendor_filters_dir()
    if vendor_rel and vdir:
        p = os.path.join(vdir, vendor_rel)
        if os.path.isfile(p):
            return p, "vendored uAssets"
    cache = os.path.join(lists_cache_dir(), name + ".txt")
    if os.path.isfile(cache):
        return cache, "cache"
    if do_fetch:
        print(f"  downloading {name} ...", flush=True)
        fetch_url(url, cache)
        return cache, "downloaded"
    return None, "missing"


def compile_blocklist(do_fetch=True, verbose=True):
    blocked, exceptions = set(), set()
    per_source = {}
    vdir = vendor_filters_dir()
    for name, url, vendor_rel in SOURCES:
        path, origin = resolve_source(name, url, vendor_rel, do_fetch)
        if not path:
            if verbose:
                print(f"  {name}: MISSING (no cache, downloads disabled)")
            per_source[name] = {"origin": "missing"}
            continue
        stats = {"domain_rules": 0, "hosts_rules": 0, "skipped_cosmetic": 0,
                 "skipped_path": 0, "skipped_pattern": 0, "skipped_format": 0,
                 "skipped_option": 0}
        before = len(blocked)
        try:
            text = open(path, encoding="utf-8", errors="ignore").read()
        except OSError as e:
            print(f"  {name}: cannot read {path}: {e}")
            continue
        parse_list_text(text, blocked, exceptions, stats)
        stats["origin"] = origin
        stats["new_domains"] = len(blocked) - before
        per_source[name] = stats
        if verbose:
            print(f"  {name} ({origin}): +{stats['new_domains']} domains "
                  f"[{stats['domain_rules']} domain rules, {stats['hosts_rules']} hosts rules, "
                  f"skipped {stats['skipped_cosmetic']} cosmetic / {stats['skipped_path']} path-only / {stats['skipped_pattern']} pattern / {stats['skipped_option']} site-or-modify options]")

    # User custom domains (~/.ublock-os/custom.txt): plain domains or hosts
    # lines, always applied on compile so they survive list updates.
    custom_path = os.path.join(user_dir(), "custom.txt")
    if os.path.isfile(custom_path):
        stats = {"domain_rules": 0, "hosts_rules": 0, "skipped_cosmetic": 0,
                 "skipped_path": 0, "skipped_pattern": 0, "skipped_format": 0,
                 "skipped_option": 0}
        before = len(blocked)
        text = open(custom_path, encoding="utf-8", errors="ignore").read()
        parse_list_text(text, blocked, exceptions, stats)
        stats["origin"] = "custom.txt"
        stats["new_domains"] = len(blocked) - before
        per_source["custom"] = stats
        if verbose:
            print(f"  custom (~/.ublock-os/custom.txt): +{stats['new_domains']} domains")

    # Exceptions win over blocks (suffix-aware, so an exception for a parent
    # domain unblocks its subdomains too, and vice versa in lookup below).
    blocked -= exceptions
    stats = {"blocked_domains": len(blocked), "exception_domains": len(exceptions),
             "sources": per_source, "compiled_at": datetime.now().isoformat(timespec="seconds"),
             "ublock_repo_vendored": bool(vdir)}
    save_blocklist(blocked, exceptions)
    return blocked, exceptions, stats


def save_blocklist(blocked, exceptions):
    os.makedirs(user_dir(), exist_ok=True)
    with open(os.path.join(user_dir(), "blocklist.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(sorted(blocked)) + "\n")
    with open(os.path.join(user_dir(), "exceptions.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(sorted(exceptions)) + ("\n" if exceptions else ""))


def load_blocklist():
    bp = os.path.join(user_dir(), "blocklist.txt")
    ep = os.path.join(user_dir(), "exceptions.txt")
    if not os.path.isfile(bp):
        return None, None
    with open(bp, encoding="utf-8") as f:
        blocked = {ln.strip() for ln in f if ln.strip()}
    exceptions = set()
    if os.path.isfile(ep):
        with open(ep, encoding="utf-8") as f:
            exceptions = {ln.strip() for ln in f if ln.strip()}
    return blocked, exceptions


def is_blocked(name, blocked, exceptions):
    """Suffix walk: query is blocked if it or any parent domain is listed,
    unless a more-specific (or equally specific parent) exception matches."""
    name = name.strip().lower().rstrip(".")
    parts = name.split(".")
    for i in range(len(parts)):
        suffix = ".".join(parts[i:])
        if suffix in exceptions:
            return False
        if suffix in blocked:
            return True
    return False


def has_exception_suffix(domain, exceptions):
    parts = domain.split(".")
    return any(".".join(parts[i:]) in exceptions for i in range(len(parts)))


# --------------------------------------------------------------------------
# DNS sinkhole
# --------------------------------------------------------------------------
class DNSStats:
    def __init__(self):
        self.lock = threading.Lock()
        self.queries = 0
        self.blocked = 0
        self.top = {}

    def record(self, name, was_blocked):
        with self.lock:
            self.queries += 1
            if was_blocked:
                self.blocked += 1
                self.top[name] = self.top.get(name, 0) + 1


def parse_question(data):
    if len(data) < 12:
        return None
    qdcount = struct.unpack("!H", data[4:6])[0]
    if qdcount < 1:
        return None
    off = 12
    labels = []
    while off < len(data):
        ln = data[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            return None  # compression pointer inside question: bail out
        labels.append(data[off + 1:off + 1 + ln].decode("ascii", "ignore"))
        off += 1 + ln
    if off + 4 > len(data):
        return None
    qtype, qclass = struct.unpack("!HH", data[off:off + 4])
    return ".".join(labels), qtype, qclass, off + 4


def build_response(data, qtype, qend, rcode=0, answers=b"", ancount=0):
    tid = data[:2]
    flags = 0x8180 | rcode  # QR + RD + RA
    header = struct.pack("!HHHHHH", struct.unpack("!H", tid)[0], flags, 1, ancount, 0, 0)
    return header + data[12:qend] + answers


def blocked_response(data, qtype, qend):
    if qtype == 1:      # A
        rdata = socket.inet_aton("0.0.0.0")
    elif qtype == 28:   # AAAA
        rdata = b"\x00" * 16
    else:
        return build_response(data, qtype, qend, rcode=3)  # NXDOMAIN for CNAME/TXT/...
    answer = struct.pack("!HHHIH", 0xC00C, qtype, 1, 60, len(rdata)) + rdata
    return build_response(data, qtype, qend, answers=answer, ancount=1)


def forward_query(data, upstreams):
    for ip in upstreams:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(3)
                s.sendto(data, (ip, 53))
                resp, _ = s.recvfrom(8192)
                return resp
        except OSError:
            continue
    return None


class DNSHandler(BaseRequestHandler):
    def handle(self):
        data, client = self.request
        parsed = parse_question(data)
        if not parsed:
            return
        name, qtype, qclass, qend = parsed
        srv = self.server
        if qclass == 1 and is_blocked(name, srv.blocked, srv.exceptions):
            srv.stats.record(name, True)
            print(f"[block] {name} (from {client[0]})", flush=True)
            self.wfile.write(blocked_response(data, qtype, qend))
            return
        srv.stats.record(name, False)
        resp = forward_query(data, srv.upstreams)
        if resp is None:
            resp = build_response(data, qtype, qend, rcode=2)  # SERVFAIL
        self.wfile.write(resp)


class DNSServer(ThreadingUDPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, blocked, exceptions, upstreams):
        self.blocked = blocked
        self.exceptions = exceptions
        self.upstreams = upstreams
        self.stats = DNSStats()
        super().__init__(addr, DNSHandler)


def cmd_run(args):
    blocked, exceptions = load_blocklist()
    if blocked is None:
        print("No compiled blocklist found - compiling (this downloads the lists) ...")
        blocked, exceptions, _ = compile_blocklist(do_fetch=True)
    print(f"Loaded {len(blocked)} blocked domains ({len(exceptions)} exceptions).")
    upstreams = [u for u in args.upstream.split(",") if u.strip()]
    try:
        server = DNSServer((args.bind, args.port), blocked, exceptions, upstreams)
    except PermissionError:
        print(f"ERROR: binding port {args.port} needs administrator rights.\n"
              f"  Linux/macOS : sudo {sys.argv[0]} run   (or use --port 5353 for a test)\n"
              f"  Windows     : run the app from an elevated (Administrator) terminal.")
        return 2
    except OSError as e:
        print(f"ERROR: cannot bind {args.bind}:{args.port} ({e}). Is another DNS server already there?")
        return 2
    print(f"DNS sinkhole listening on {args.bind}:{args.port} - forwarding to {', '.join(upstreams)}")
    print("Now point your OS DNS at this machine:  run `osblocker apply-dns`  (see README). Ctrl+C to stop.")
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        top = sorted(server.stats.top.items(), key=lambda kv: -kv[1])[:10]
        print(f"\nQueries: {server.stats.queries}  Blocked: {server.stats.blocked}")
        if top:
            print("Most blocked:")
            for name, n in top:
                print(f"  {n:5d}  {name}")
        server.shutdown()
    return 0


# --------------------------------------------------------------------------
# Hosts-file mode
# --------------------------------------------------------------------------
BEGIN_MARK = "# === BEGIN ublock-os managed block (remove with: osblocker restore-hosts) ==="
END_MARK = "# === END ublock-os managed block ==="


def hosts_path():
    if platform.system() == "Windows":
        return os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                            "System32", "drivers", "etc", "hosts")
    return "/etc/hosts"


def generate_hosts(blocked, exceptions):
    lines = [BEGIN_MARK]
    count = 0
    for dom in sorted(blocked):
        if has_exception_suffix(dom, exceptions):
            continue
        lines.append(f"0.0.0.0 {dom}")
        count += 1
    lines.append(END_MARK)
    return "\n".join(lines) + "\n", count


def is_admin():
    if platform.system() == "Windows":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0


def require_admin(what):
    if is_admin():
        return True
    print(f"ERROR: {what} needs administrator rights.")
    if platform.system() == "Windows":
        print("  Re-run from an elevated (Administrator) terminal.")
    else:
        print(f"  Re-run with: sudo {sys.argv[0]} ...")
    return False


def strip_managed(text):
    out, skipping = [], False
    for ln in text.splitlines(keepends=True):
        if ln.strip() == BEGIN_MARK:
            skipping = True
            continue
        if ln.strip() == END_MARK:
            skipping = False
            continue
        if not skipping:
            out.append(ln)
    return "".join(out)


def cmd_install_hosts(args):
    blocked, exceptions = load_blocklist()
    if blocked is None:
        blocked, exceptions, _ = compile_blocklist(do_fetch=True)
    block, count = generate_hosts(blocked, exceptions)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(block)
        print(f"Wrote {count} host entries to {args.output} (preview only, system hosts untouched).")
        return 0
    if not require_admin("Installing into the system hosts file"):
        return 2
    path = hosts_path()
    backup = path + ".ublockos-backup"
    original = ""
    if os.path.isfile(path):
        original = open(path, encoding="utf-8", errors="ignore").read()
        if BEGIN_MARK not in original and not os.path.isfile(backup):
            shutil.copyfile(path, backup)
            print(f"Backed up original hosts to {backup}")
    new = strip_managed(original).rstrip() + "\n\n" + block
    with open(path, "w", encoding="utf-8") as f:
        f.write(new)
    print(f"Installed {count} blocked domains into {path}. Takes effect immediately, no reboot.")
    print("Note: some OSes cache DNS briefly; restarting the affected app clears it.")
    return 0


def cmd_restore_hosts(args):
    if not require_admin("Restoring the hosts file"):
        return 2
    path = hosts_path()
    backup = path + ".ublockos-backup"
    if os.path.isfile(backup):
        shutil.copyfile(backup, path)
        print(f"Restored {path} from backup {backup}")
        return 0
    if os.path.isfile(path):
        original = open(path, encoding="utf-8", errors="ignore").read()
        cleaned = strip_managed(original)
        if cleaned != original:
            with open(path, "w", encoding="utf-8") as f:
                f.write(cleaned)
            print(f"Removed ublock-os block from {path}")
            return 0
    print("No ublock-os entries found in hosts file.")
    return 0


# --------------------------------------------------------------------------
# System DNS switching (point the OS at the local sinkhole, and back)
# --------------------------------------------------------------------------
def run_cmd(argv, **kw):
    print("  $ " + " ".join(argv))
    r = __import__("subprocess").run(argv, capture_output=True, text=True, **kw)
    if r.stdout.strip():
        print("   ", r.stdout.strip().splitlines()[-1])
    if r.returncode != 0:
        print("   FAILED:", (r.stderr.strip() or r.stdout.strip())[:300])
    return r.returncode == 0


def linux_iface():
    try:
        out = __import__("subprocess").run(["ip", "route", "show", "default"],
                                           capture_output=True, text=True, timeout=10).stdout
        m = re.search(r"\bdev\s+(\S+)", out)
        return m.group(1) if m else None
    except Exception:
        return None


def cmd_apply_dns(args):
    target = "127.0.0.1"
    system = platform.system()
    if system == "Linux":
        iface = linux_iface()
        if not iface:
            print("Could not detect the default network interface (`ip route` missing?).")
            print(f"Manual fallback (Linux): point nameserver at {target} in /etc/resolv.conf,")
            print("but NetworkManager/systemd-resolved may overwrite it - README has details.")
            return 2
        ok = run_cmd(["resolvectl", "dns", iface, target])
        if ok:
            run_cmd(["resolvectl", "domain", iface, "~."])
            print(f"System DNS for {iface} now points at the ublock-os sinkhole ({target}).")
            print("Restore with: osblocker restore-dns")
        return 0 if ok else 2
    if system == "Darwin":
        r = __import__("subprocess").run(["networksetup", "-listallnetworkservices"],
                                         capture_output=True, text=True)
        services = [ln.strip() for ln in r.stdout.splitlines()[1:] if ln.strip() and not ln.strip().startswith("*")]
        ok_all = True
        for svc in services:
            ok_all &= run_cmd(["networksetup", "-setdnsservers", svc, target])
        if ok_all:
            print("All network services now use 127.0.0.1 DNS. Restore with: osblocker restore-dns")
        return 0 if ok_all else 2
    if system == "Windows":
        ps = ("Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | "
              "ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex "
              f"-ServerAddresses {target} }}")
        ok = run_cmd(["powershell", "-NoProfile", "-Command", ps])
        if ok:
            print("Adapter DNS now points at 127.0.0.1. Restore with: osblocker restore-dns")
        return 0 if ok else 2
    print(f"apply-dns is not implemented for {system}. Point your DNS at {target} manually (see README).")
    return 2


def cmd_restore_dns(args):
    system = platform.system()
    if system == "Linux":
        iface = linux_iface()
        ok = run_cmd(["resolvectl", "revert", iface]) if iface else False
        if ok:
            print("DNS restored to DHCP/default for", iface)
        return 0 if ok else 2
    if system == "Darwin":
        r = __import__("subprocess").run(["networksetup", "-listallnetworkservices"],
                                         capture_output=True, text=True)
        services = [ln.strip() for ln in r.stdout.splitlines()[1:] if ln.strip() and not ln.strip().startswith("*")]
        ok_all = True
        for svc in services:
            ok_all &= run_cmd(["networksetup", "-setdnsservers", svc, "empty"])
        if ok_all:
            print("DNS set back to automatic (DHCP) for all services.")
        return 0 if ok_all else 2
    if system == "Windows":
        ps = ("Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | "
              "ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses }")
        ok = run_cmd(["powershell", "-NoProfile", "-Command", ps])
        if ok:
            print("Adapter DNS reset to automatic (DHCP).")
        return 0 if ok else 2
    print(f"restore-dns is not implemented for {system}.")
    return 2


# --------------------------------------------------------------------------
# Other commands
# --------------------------------------------------------------------------
def cmd_compile(args):
    blocked, exceptions, stats = compile_blocklist(do_fetch=not args.no_fetch)
    print(f"\nBlocked domains: {len(blocked)}   Exceptions: {len(exceptions)}")
    print(f"Saved to {os.path.join(user_dir(), 'blocklist.txt')}")
    print("Note: path-specific and cosmetic uBO rules are intentionally skipped - "
          "DNS/hosts blocking is domain-level only (keeps e.g. youtube.com working).")
    return 0


def cmd_test(args):
    blocked, exceptions = load_blocklist()
    if blocked is None:
        print("No compiled blocklist - compiling from local/cached lists ...")
        blocked, exceptions, _ = compile_blocklist(do_fetch=False)
    for name in args.domains:
        verdict = is_blocked(name, blocked, exceptions)
        print(f"{name:35s} -> {'BLOCKED' if verdict else 'allowed'}")
    return 0


def cmd_status(args):
    blocked, exceptions = load_blocklist()
    print(f"ublock-os {VERSION}  ({platform.system()} {platform.version()})")
    print(f"User dir: {user_dir()}")
    print(f"Blocklist: {len(blocked) if blocked else 0} domains"
          f"{' (compiled: ' + str(datetime.fromtimestamp(os.path.getmtime(os.path.join(user_dir(), 'blocklist.txt'))).isoformat(timespec='seconds')) + ')' if blocked else ' (not compiled yet - run: osblocker compile)'}")
    print(f"Vendored uBlock-Origin/uAssets next to app: {'yes' if vendor_filters_dir() else 'no'}")
    path = hosts_path()
    managed = False
    if os.path.isfile(path):
        try:
            managed = BEGIN_MARK in open(path, encoding="utf-8", errors="ignore").read()
        except OSError:
            pass
    print(f"System hosts ({path}): {'ublock-os block INSTALLED' if managed else 'no ublock-os block'}")
    print(f"Running as administrator: {is_admin()}")
    print(f"Python: {platform.python_version()}")
    return 0


def cmd_gui(args):
    try:
        import tkinter as tk
        from tkinter import messagebox, scrolledtext
    except ImportError:
        print("Tkinter is not available in this Python build.")
        print("Linux (Debian/Ubuntu): sudo apt install python3-tk")
        print("Windows/macOS python.org builds include Tkinter by default.")
        return 2

    root = tk.Tk()
    root.title(f"uBlock OS {VERSION} - OS-wide ad/tracker blocking")
    root.geometry("680x460")
    out = scrolledtext.ScrolledText(root, wrap="word")
    out.pack(fill="both", expand=True, padx=8, pady=8)

    def log(*a):
        out.insert("end", " ".join(str(x) for x in a) + "\n")
        out.update_idletasks()

    state = {"server": None, "thread": None}

    def do_compile():
        log("Compiling lists (downloads EasyList/EasyPrivacy if not cached) ...")
        blocked, exceptions, _ = compile_blocklist(do_fetch=True, verbose=False)
        log(f"Done: {len(blocked)} blocked domains, {len(exceptions)} exceptions.")

    def do_start():
        if state["server"]:
            log("Already running.")
            return
        blocked, exceptions = load_blocklist()
        if blocked is None:
            log("Compile the lists first.")
            return

        def serve():
            try:
                srv = DNSServer(("127.0.0.1", 53), blocked, exceptions, ["1.1.1.1", "8.8.8.8"])
            except OSError as e:
                root.after(0, lambda: log(f"Cannot bind port 53 ({e}). Run the app as administrator."))
                return
            state["server"] = srv
            root.after(0, lambda: log("DNS sinkhole running on 127.0.0.1:53. "
                                      "Now use 'Apply system DNS' (needs admin) or set DNS manually."))
            srv.serve_forever(poll_interval=0.5)

        state["thread"] = threading.Thread(target=serve, daemon=True)
        state["thread"].start()

    def do_stop():
        srv = state.get("server")
        if srv:
            threading.Thread(target=srv.shutdown, daemon=True).start()
            state["server"] = None
            log("DNS sinkhole stopped.")

    def do_hosts():
        rc = cmd_install_hosts(argparse.Namespace(output=None))
        log("Install-hosts finished with code", rc, "(admin rights required; see terminal output).")

    bar = tk.Frame(root)
    bar.pack(fill="x", padx=8, pady=(0, 8))
    for label, fn in [("Compile lists", do_compile), ("Start DNS blocker", do_start),
                      ("Stop", do_stop), ("Install into hosts file", do_hosts)]:
        tk.Button(bar, text=label, command=fn).pack(side="left", padx=2)
    blocked, exceptions = load_blocklist()
    log(f"uBlock OS {VERSION}. Blocklist: {len(blocked) if blocked else 0} domains "
        f"(Compile lists to build it from uBlock Origin / EasyList sources).")
    log("Tip: binding port 53 needs administrator rights (sudo / elevated terminal).")
    root.mainloop()
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="ublock-os",
                                description="OS-wide ad/tracker blocker using uBlock Origin filter lists (DNS sinkhole + hosts mode).")
    p.add_argument("--version", action="store_true", help="show version and exit")
    sub = p.add_subparsers(dest="cmd")

    sp = sub.add_parser("compile", help="download/fetch the filter lists and build the domain blocklist")
    sp.add_argument("--no-fetch", action="store_true", help="only use vendored/cached lists, never download")

    sp = sub.add_parser("run", help="start the local DNS sinkhole (needs admin for port 53)")
    sp.add_argument("--bind", default="127.0.0.1")
    sp.add_argument("--port", type=int, default=53)
    sp.add_argument("--upstream", default="1.1.1.1,8.8.8.8", help="forwarding resolvers, comma-separated")

    sp = sub.add_parser("hosts", help="generate a hosts file preview (does not touch the system)")
    sp.add_argument("--output", default="hosts.blocked")

    sp = sub.add_parser("install-hosts", help="install blocked domains into the OS hosts file (admin; keeps a backup)")
    sp.add_argument("--output", help="write preview to this file instead of the system hosts")

    sub.add_parser("restore-hosts", help="remove ublock-os entries from the system hosts file (admin)")
    sub.add_parser("apply-dns", help="point this machine's DNS at 127.0.0.1 (admin)")
    sub.add_parser("restore-dns", help="put DNS back to DHCP/default (admin)")

    sp = sub.add_parser("test", help="check whether domains would be blocked")
    sp.add_argument("domains", nargs="+")

    sub.add_parser("status", help="show blocklist/host/admin status")
    sub.add_parser("gui", help="open a small desktop window (needs Tkinter)")

    args = p.parse_args(argv)
    if args.version and not args.cmd:
        print(f"ublock-os {VERSION}")
        return 0
    handlers = {
        "compile": cmd_compile, "run": cmd_run, "hosts": lambda a: cmd_install_hosts(argparse.Namespace(output=a.output)),
        "install-hosts": cmd_install_hosts, "restore-hosts": cmd_restore_hosts,
        "apply-dns": cmd_apply_dns, "restore-dns": cmd_restore_dns,
        "test": cmd_test, "status": cmd_status, "gui": cmd_gui,
    }
    if not args.cmd:
        p.print_help()
        return 0
    return handlers[args.cmd](args) or 0


if __name__ == "__main__":
    sys.exit(main())
