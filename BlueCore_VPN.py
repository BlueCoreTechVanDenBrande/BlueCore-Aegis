
#!/usr/bin/env python3

import sys
import time
import math
import ipaddress
import subprocess
import json
import shutil

from pathlib import Path
from datetime import datetime
from collections import deque
from concurrent.futures import ThreadPoolExecutor

from PyQt6.QtCore import (
    Qt, QTimer, QObject, pyqtSignal,
    QPointF, QRectF
)

from PyQt6.QtGui import (
    QColor, QPainter, QPen, QBrush,
    QPolygonF, QPainterPath, QFont,
    QIcon, QPixmap
)

from PyQt6.QtWidgets import (
    QApplication, QWidget, QLabel,
    QPushButton, QVBoxLayout, QHBoxLayout,
    QGridLayout, QComboBox, QFrame,
    QCheckBox, QPlainTextEdit,
    QSystemTrayIcon, QMenu, QDialog, QTabWidget, QMessageBox, QLineEdit, QFileDialog, QInputDialog, QScrollArea, QSizePolicy, QLayout
)


# ==================================================
# CONFIGURATION
# ==================================================

APP_NAME = "BlueCore Aegis"
APP_VERSION = "4.0-dev12"

DEFAULT_PROFILE = ""

WINDOW_WIDTH = 850
WINDOW_HEIGHT = 800

REFRESH_INTERVAL = 3000
IP_REFRESH_INTERVAL = 30000
ANIMATION_INTERVAL = 100

IP_URL = "https://ip.me"

GRAPH_POINTS = 60
AUTO_RECONNECT_DEFAULT = False
RECONNECT_DELAY = 15

BASE_DIR = Path.home() / "BlueCore" / "VPN"
HISTORY_FILE = BASE_DIR / "Aegis_History.log"

FONT_FAMILY = "DejaVu Sans Mono"
FONT_SIZE = 13

BACKGROUND = "#080e18"
PANEL = "#101b2a"
PANEL_HEADER = "#14243a"

GREEN = "#49c9ff"
CYAN = "#49c9ff"
BRIGHT_GREEN = "#80ddff"
DARK_GREEN = "#294965"

PURPLE = "#b49aff"
RED = "#ff405c"
YELLOW = "#e8c547"

TEXT = "#e0ebf8"
MUTED = "#92a9c2"
GRID = "#20334a"

BASE_DIR.mkdir(parents=True, exist_ok=True)


PRIVILEGED_SCAN_SCRIPT = r"""
import json
import subprocess

commands = {
    "ufw": ["ufw", "status", "verbose"],
    "ipv4": ["iptables", "-S", "INPUT"],
    "ipv6": ["ip6tables", "-S", "INPUT"],
    "nft": ["nft", "list", "ruleset"],
    "nftables_service": ["systemctl", "is-active", "nftables"],
}
result = {}
for key, command in commands.items():
    try:
        item = subprocess.run(command, capture_output=True, text=True, timeout=8)
        result[key] = {
            "ok": item.returncode == 0,
            "stdout": item.stdout.strip(),
            "stderr": item.stderr.strip(),
            "returncode": item.returncode,
        }
    except Exception as exc:
        result[key] = {"ok": False, "stdout": "", "stderr": str(exc), "returncode": -1}
print(json.dumps(result))
"""


# Basic host firewall setup only. This is NOT a VPN kill switch.
# It preserves existing UFW rules and refuses to overwrite an active UFW setup.
UFW_SETUP_SCRIPT = '\nimport os, fcntl, stat\nfrom pathlib import Path\nos.environ["LC_ALL"] = "C"\n_lockdir = Path("/var/lib/bluecore-aegis")\n_lockdir.mkdir(mode=0o700, parents=True, exist_ok=True)\n_st = _lockdir.lstat()\nif not stat.S_ISDIR(_st.st_mode) or _st.st_uid != 0 or _st.st_mode & 0o022:\n    raise RuntimeError("Unsafe Aegis recovery directory.")\n_lockfd = os.open(_lockdir / "operation.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)\ntry:\n    fcntl.flock(_lockfd, fcntl.LOCK_EX | fcntl.LOCK_NB)\nexcept BlockingIOError:\n    raise SystemExit("Another Aegis firewall operation is running. Retry when finished.")\n\ndef durable_write(path, data):\n    import tempfile, json\n    fd, name = tempfile.mkstemp(dir=path.parent)\n    try:\n        with os.fdopen(fd, "w") as f:\n            json.dump(data, f, indent=2); f.flush(); os.fsync(f.fileno())\n        os.replace(name, path)\n        sync_dir(path.parent)\n    finally:\n        if os.path.exists(name): os.unlink(name)\ndef sync_dir(path):\n    fd = os.open(path, os.O_DIRECTORY)\n    try: os.fsync(fd)\n    finally: os.close(fd)\ndef durable_remove(path):\n    path.unlink(missing_ok=True)\n    sync_dir(path.parent)\ndef rule_presence(ufw, rule):\n    import re, subprocess\n    p = subprocess.run([ufw, "status"], capture_output=True, text=True, timeout=45, check=True)\n    v = rule[3]\n    wanted = [("Anywhere", "Anywhere on " + v), ("Anywhere (v6)", "Anywhere (v6) on " + v)] if len(rule)==6 else [(rule[5]+" "+rule[7]+"/udp", "Anywhere on "+v)]\n    found = []\n    for line in p.stdout.splitlines():\n        body, sep, comment = line.partition("#")\n        a = re.split(r"\\s{2,}", body.strip())\n        if len(a)==3 and a[1]=="ALLOW OUT":\n            src = re.sub(r"^Anywhere on (\\S+) \\(v6\\)$", r"Anywhere (v6) on \\1", a[2])\n            if (a[0],src) in wanted:\n                if not sep or comment.strip()!=rule[-1]: raise RuntimeError("Conflicting existing firewall rule.")\n                found.append((a[0],src))\n    if len(found)!=len(set(found)) or (found and set(found)!=set(wanted)):\n        raise RuntimeError("Duplicate or partial firewall rule; recovery state retained.")\n    return bool(found)\n\nimport json\nimport re\nimport shutil\nimport subprocess\nimport sys\nfrom pathlib import Path\n\ndef run(args, timeout=180):\n    result = subprocess.run(args, capture_output=True, text=True, timeout=timeout)\n    if result.returncode != 0:\n        raise RuntimeError((result.stderr or result.stdout or "Command failed").strip())\n    return (result.stdout or result.stderr).strip()\n\ntry:\n    if any((_lockdir / n).exists() for n in ("switch.json", "migration.json")):\n        raise RuntimeError("Pending recovery; finish protected operation first.")\n    ufw = shutil.which("ufw")\n    if not ufw:\n        apt = shutil.which("apt-get")\n        if not apt:\n            raise RuntimeError("apt-get not found; cannot install UFW automatically")\n        run([apt, "install", "-y", "ufw"], timeout=300)\n        ufw = shutil.which("ufw")\n        if not ufw:\n            raise RuntimeError("UFW installation completed but executable was not found")\n\n    status = subprocess.run([ufw, "status"], capture_output=True, text=True, timeout=15)\n    if status.returncode != 0:\n        raise RuntimeError((status.stderr or status.stdout or "Could not inspect UFW status").strip())\n\n    # Never let the basic-firewall button weaken an enabled Aegis kill switch.\n    # Aegis state is treated as a request to preserve DENY, but the live UFW\n    # policy is always inspected rather than trusting the state flag alone.\n    state_path = Path("/var/lib/bluecore-aegis/killswitch.json")\n    killswitch_recorded = False\n    if state_path.exists():\n        try:\n            saved = json.loads(state_path.read_text())\n            killswitch_recorded = True\n        except Exception as exc:\n            raise RuntimeError("Aegis kill-switch state file is unreadable; refusing to change firewall policy: " + str(exc))\n\n    active = status.stdout.strip().lower().startswith("status: active")\n    if active:\n        print("UFW is already active. Existing firewall rules were preserved.")\n        if killswitch_recorded:\n            verbose = run([ufw, "status", "verbose"])\n            if not re.search(r"Default:.*deny \\(outgoing\\)", verbose, re.I):\n                run([ufw, "default", "deny", "outgoing"])\n                print("Aegis kill switch was recorded as enabled; outgoing DENY policy has been restored.")\n            else:\n                print("Aegis kill switch outgoing DENY policy is already in force.")\n    else:\n        run([ufw, "default", "deny", "incoming"])\n        if killswitch_recorded:\n            run([ufw, "default", "deny", "outgoing"])\n            print("Restoring UFW with the recorded Aegis kill-switch DENY outgoing policy.")\n        else:\n            run([ufw, "default", "allow", "outgoing"])\n            print("UFW enabled: incoming denied by default; outgoing allowed.")\n        run([ufw, "--force", "enable"])\n        print("Existing UFW rules were not reset or deleted.")\n    print("NOTICE: Basic firewall setup does not create a VPN kill switch.")\n    sys.exit(0)\nexcept Exception as exc:\n    print("FIREWALL_SETUP_ERROR: " + str(exc), file=sys.stderr)\n    sys.exit(1)\n'

UFW_DISABLE_SCRIPT = '\nimport os, fcntl, stat\nfrom pathlib import Path\nos.environ["LC_ALL"] = "C"\n_lockdir = Path("/var/lib/bluecore-aegis")\n_lockdir.mkdir(mode=0o700, parents=True, exist_ok=True)\n_st = _lockdir.lstat()\nif not stat.S_ISDIR(_st.st_mode) or _st.st_uid != 0 or _st.st_mode & 0o022:\n    raise RuntimeError("Unsafe Aegis recovery directory.")\n_lockfd = os.open(_lockdir / "operation.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)\ntry:\n    fcntl.flock(_lockfd, fcntl.LOCK_EX | fcntl.LOCK_NB)\nexcept BlockingIOError:\n    raise SystemExit("Another Aegis firewall operation is running. Retry when finished.")\n\ndef durable_write(path, data):\n    import tempfile, json\n    fd, name = tempfile.mkstemp(dir=path.parent)\n    try:\n        with os.fdopen(fd, "w") as f:\n            json.dump(data, f, indent=2); f.flush(); os.fsync(f.fileno())\n        os.replace(name, path)\n        sync_dir(path.parent)\n    finally:\n        if os.path.exists(name): os.unlink(name)\ndef sync_dir(path):\n    fd = os.open(path, os.O_DIRECTORY)\n    try: os.fsync(fd)\n    finally: os.close(fd)\ndef durable_remove(path):\n    path.unlink(missing_ok=True)\n    sync_dir(path.parent)\ndef rule_presence(ufw, rule):\n    import re, subprocess\n    p = subprocess.run([ufw, "status"], capture_output=True, text=True, timeout=45, check=True)\n    v = rule[3]\n    wanted = [("Anywhere", "Anywhere on " + v), ("Anywhere (v6)", "Anywhere (v6) on " + v)] if len(rule)==6 else [(rule[5]+" "+rule[7]+"/udp", "Anywhere on "+v)]\n    found = []\n    for line in p.stdout.splitlines():\n        body, sep, comment = line.partition("#")\n        a = re.split(r"\\s{2,}", body.strip())\n        if len(a)==3 and a[1]=="ALLOW OUT":\n            src = re.sub(r"^Anywhere on (\\S+) \\(v6\\)$", r"Anywhere (v6) on \\1", a[2])\n            if (a[0],src) in wanted:\n                if not sep or comment.strip()!=rule[-1]: raise RuntimeError("Conflicting existing firewall rule.")\n                found.append((a[0],src))\n    if len(found)!=len(set(found)) or (found and set(found)!=set(wanted)):\n        raise RuntimeError("Duplicate or partial firewall rule; recovery state retained.")\n    return bool(found)\n\nimport shutil\nimport subprocess\nimport sys\ntry:\n    ufw = shutil.which("ufw")\n    if not ufw:\n        print("UFW is not installed; nothing to disable.")\n    else:\n        result = subprocess.run([ufw, "disable"], capture_output=True, text=True, timeout=30)\n        if result.returncode != 0:\n            raise RuntimeError((result.stderr or result.stdout or "UFW disable failed").strip())\n        print((result.stdout or result.stderr or "UFW disabled.").strip())\nexcept Exception as exc:\n    print("FIREWALL_DISABLE_ERROR: " + str(exc), file=sys.stderr)\n    sys.exit(1)\n'


# BlueCore Aegis VPN kill switch.
# The user must explicitly enable/disable this from the Security tab.
# Uses UFW rules only; does not modify routes or NetworkManager profiles.
KILLSWITCH_ENABLE_SCRIPT = '\nimport os, fcntl, stat\nfrom pathlib import Path\nos.environ["LC_ALL"] = "C"\n_lockdir = Path("/var/lib/bluecore-aegis")\n_lockdir.mkdir(mode=0o700, parents=True, exist_ok=True)\n_st = _lockdir.lstat()\nif not stat.S_ISDIR(_st.st_mode) or _st.st_uid != 0 or _st.st_mode & 0o022:\n    raise RuntimeError("Unsafe Aegis recovery directory.")\n_lockfd = os.open(_lockdir / "operation.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)\ntry:\n    fcntl.flock(_lockfd, fcntl.LOCK_EX | fcntl.LOCK_NB)\nexcept BlockingIOError:\n    raise SystemExit("Another Aegis firewall operation is running. Retry when finished.")\n\ndef durable_write(path, data):\n    import tempfile, json\n    fd, name = tempfile.mkstemp(dir=path.parent)\n    try:\n        with os.fdopen(fd, "w") as f:\n            json.dump(data, f, indent=2); f.flush(); os.fsync(f.fileno())\n        os.replace(name, path)\n        sync_dir(path.parent)\n    finally:\n        if os.path.exists(name): os.unlink(name)\ndef sync_dir(path):\n    fd = os.open(path, os.O_DIRECTORY)\n    try: os.fsync(fd)\n    finally: os.close(fd)\ndef durable_remove(path):\n    path.unlink(missing_ok=True)\n    sync_dir(path.parent)\ndef rule_presence(ufw, rule):\n    import re, subprocess\n    p = subprocess.run([ufw, "status"], capture_output=True, text=True, timeout=45, check=True)\n    v = rule[3]\n    wanted = [("Anywhere", "Anywhere on " + v), ("Anywhere (v6)", "Anywhere (v6) on " + v)] if len(rule)==6 else [(rule[5]+" "+rule[7]+"/udp", "Anywhere on "+v)]\n    found = []\n    for line in p.stdout.splitlines():\n        body, sep, comment = line.partition("#")\n        a = re.split(r"\\s{2,}", body.strip())\n        if len(a)==3 and a[1]=="ALLOW OUT":\n            src = re.sub(r"^Anywhere on (\\S+) \\(v6\\)$", r"Anywhere (v6) on \\1", a[2])\n            if (a[0],src) in wanted:\n                if not sep or comment.strip()!=rule[-1]: raise RuntimeError("Conflicting existing firewall rule.")\n                found.append((a[0],src))\n    if len(found)!=len(set(found)) or (found and set(found)!=set(wanted)):\n        raise RuntimeError("Duplicate or partial firewall rule; recovery state retained.")\n    return bool(found)\n\nimport json, os, re, shutil, subprocess, sys, ipaddress\nfrom pathlib import Path\n\nSTATE = Path("/var/lib/bluecore-aegis/killswitch.json")\ndef run(args, check=True):\n    p = subprocess.run(args, text=True, capture_output=True, timeout=45)\n    if check and p.returncode:\n        raise RuntimeError((p.stderr or p.stdout or "Command failed").strip())\n    return (p.stdout or "").strip()\n\ntry:\n    if STATE.with_name("switch.json").exists():\n        raise RuntimeError("Pending protected switch; retry protected switch to recover.")\n    config = json.loads(sys.argv[1])\n    PROFILE = config["Profile"]\n    VPN_IF = config["Tunnel interface"]\n    WIFI_IF = config["Physical interface"]\n    for interface in (VPN_IF, WIFI_IF):\n        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", interface) or interface.startswith("-"):\n            raise RuntimeError("Invalid interface name.")\n    if VPN_IF == WIFI_IF or not PROFILE or config["Protocol"].lower() != "udp":\n        raise RuntimeError("Invalid tunnel configuration.")\n    VPN_ENDPOINT = str(ipaddress.IPv4Address(config["Endpoint"]))\n    GATEWAY = str(ipaddress.IPv4Address(config["Gateway"]))\n    VPN_PORT = str(int(config["Port"]))\n    if not 1 <= int(VPN_PORT) <= 65535:\n        raise RuntimeError("Invalid endpoint port.")\n    active = run(["nmcli", "-t", "--escape", "no", "-f", "NAME,TYPE,DEVICE", "connection", "show", "--active"])\n    if PROFILE + ":wireguard:" + VPN_IF not in active.splitlines():\n        raise RuntimeError("Selected WireGuard profile is not active on the saved interface.")\n    peers = run(["wg", "show", VPN_IF, "endpoints"]).splitlines()\n    if len(peers) != 1 or len(peers[0].split()) != 2 or peers[0].split()[1] != VPN_ENDPOINT + ":" + VPN_PORT:\n        raise RuntimeError("Live endpoint differs from saved configuration. Detect and save again.")\n    mark = run(["wg", "show", VPN_IF, "fwmark"])\n    command = ["ip", "-j", "-4", "route", "get", VPN_ENDPOINT]\n    if mark != "off":\n        command += ["mark", str(int(mark, 0))]\n    routes = json.loads(run(command))\n    if len(routes) != 1 or routes[0].get("dev") != WIFI_IF or routes[0].get("gateway") != GATEWAY:\n        raise RuntimeError("Live endpoint route differs from saved physical interface or gateway.")\n    ufw = shutil.which("ufw")\n    if not ufw:\n        raise RuntimeError("UFW is not installed.")\n    status = run([ufw, "status", "verbose"])\n    if not status.lower().startswith("status: active"):\n        raise RuntimeError("UFW must already be active. Enable the basic firewall first.")\n\n    def expected_rows(rule):\n        interface = rule[3]\n        comment = rule[-1]\n        if len(rule) == 6:\n            return [("Anywhere", "Anywhere on " + interface, comment),\n                    ("Anywhere (v6)", "Anywhere (v6) on " + interface, comment)]\n        return [(rule[5] + " " + rule[7] + "/udp", "Anywhere on " + interface, comment)]\n\n    def verify_rules(rules):\n        rows = []\n        for line in run([ufw, "status"]).splitlines():\n            body, sep, comment = line.partition("#")\n            parts = re.split(r"\\s{2,}", body.strip())\n            if sep and len(parts) == 3 and parts[1] == "ALLOW OUT":\n                source = re.sub(r"^Anywhere on (\\S+) \\(v6\\)$", r"Anywhere (v6) on \\1", parts[2])\n                rows.append((parts[0], source, comment.strip()))\n        for rule in rules:\n            for row in expected_rows(rule):\n                if rows.count(row) != 1:\n                    raise RuntimeError("Exact UFW exception missing or ambiguous: " + str(row) + ". No migration performed.")\n\n    # Reconcile an existing Aegis state against LIVE UFW policy.\n    # Never trust the JSON flag by itself: v3.6 could say enabled while UFW\n    # had been changed back to allow outgoing by a separate firewall action.\n    if STATE.exists():\n        existing = json.loads(STATE.read_text())\n        if not isinstance(existing, dict):\n            raise RuntimeError("Existing kill-switch state is invalid. No firewall changes made.")\n        if existing.get("enabled"):\n            expected = {"profile": PROFILE, "vpn_interface": VPN_IF, "wifi_interface": WIFI_IF, "endpoint": VPN_ENDPOINT, "port": VPN_PORT}\n            if any(str(existing.get(k)) != expected[k] for k in ("profile", "vpn_interface", "wifi_interface")):\n                raise RuntimeError("Profile or interface migration is not supported yet.")\n            live = run([ufw, "status", "verbose"])\n            policy = re.search(r"Default:.*? (allow|deny|reject) \\(outgoing\\)", live, re.I)\n            if not policy:\n                raise RuntimeError("Could not verify outgoing policy.")\n            def make_rules(host, port, gateway):\n                return [\n                    ["allow", "out", "on", VPN_IF, "comment", "BlueCore-Aegis-KillSwitch"],\n                    ["allow", "out", "on", WIFI_IF, "to", host, "port", port, "proto", "udp", "comment", "BlueCore-Aegis-KillSwitch"],\n                    ["allow", "out", "on", WIFI_IF, "to", "255.255.255.255", "port", "67", "proto", "udp", "comment", "BlueCore-Aegis-KillSwitch-DHCP-Broadcast"],\n                    ["allow", "out", "on", WIFI_IF, "to", gateway, "port", "67", "proto", "udp", "comment", "BlueCore-Aegis-KillSwitch-DHCP-Gateway"]]\n            old_rules = existing.get("rules_added", [])\n            old_gateway = str(ipaddress.IPv4Address(old_rules[3][5]))\n            old_host = str(ipaddress.IPv4Address(existing["endpoint"]))\n            old_port = str(int(existing["port"]))\n            if not 1 <= int(old_port) <= 65535 or old_rules != make_rules(old_host, old_port, old_gateway):\n                raise RuntimeError("Invalid recovery rules.")\n            expected_rules = make_rules(VPN_ENDPOINT, VPN_PORT, GATEWAY)\n            journal = STATE.with_name("migration.json")\n            if journal.exists() or old_rules != expected_rules:\n                if policy.group(1).lower() != "deny":\n                    raise RuntimeError("Migration requires existing outgoing DENY policy.")\n                target = dict(existing, **expected, rules_added=expected_rules)\n                def atomic_write(path, data):\n                    import tempfile\n                    fd, name = tempfile.mkstemp(dir=path.parent)\n                    with os.fdopen(fd, "w") as f:\n                        json.dump(data, f, indent=2)\n                        f.flush(); os.fsync(f.fileno())\n                    os.replace(name, path)\n                    fd = os.open(path.parent, os.O_DIRECTORY)\n                    try: os.fsync(fd)\n                    finally: os.close(fd)\n                def count(rule):\n                    wanted = expected_rows(rule)[0]\n                    total = 0\n                    for line in run([ufw, "status"]).splitlines():\n                        body, sep, comment = line.partition("#")\n                        parts = re.split(r"\\s{2,}", body.strip())\n                        if len(parts) == 3 and parts[1] == "ALLOW OUT" and (parts[0], parts[2]) == wanted[:2]:\n                            if not sep or comment.strip() != wanted[2]:\n                                raise RuntimeError("Conflicting non-Aegis exception; migration stopped.")\n                            total += 1\n                    if total > 1: raise RuntimeError("Ambiguous exception.")\n                    return total\n                if journal.exists():\n                    record = json.loads(journal.read_text())\n                    source, pending = record.get("source"), record.get("target")\n                    def validate_record(item):\n                        if not isinstance(item, dict) or item.get("enabled") is not True:\n                            raise RuntimeError("Invalid migration journal state.")\n                        if any(item.get(k) != expected[k] for k in ("profile", "vpn_interface", "wifi_interface")):\n                            raise RuntimeError("Migration journal interface mismatch.")\n                        if item.get("old_outgoing") != existing.get("old_outgoing"):\n                            raise RuntimeError("Migration journal recovery policy mismatch.")\n                        rules = item["rules_added"]\n                        host = str(ipaddress.IPv4Address(item["endpoint"]))\n                        port = str(int(item["port"]))\n                        gateway = str(ipaddress.IPv4Address(rules[3][5]))\n                        if not 1 <= int(port) <= 65535 or rules != make_rules(host, port, gateway):\n                            raise RuntimeError("Invalid migration journal rules.")\n                        return rules\n                    source_rules = validate_record(source)\n                    pending_rules = validate_record(pending)\n                    if existing == pending:\n                        verify_rules(old_rules)\n                        durable_remove(journal)\n                    elif existing != source:\n                        raise RuntimeError("Migration recovery source mismatch.")\n                    elif pending != target:\n                        # Restore the recorded source exceptions before retiring\n                        # abandoned target exceptions. DENY remains in force.\n                        for rule in source_rules:\n                            if rule not in pending_rules and not count(rule):\n                                run([ufw] + rule)\n                        verify_rules(source_rules)\n                        for rule in pending_rules:\n                            if rule not in source_rules and count(rule):\n                                run([ufw, "delete"] + rule)\n                                if count(rule):\n                                    raise RuntimeError("Abandoned exception remains.")\n                        verify_rules(source_rules)\n                        durable_remove(journal)\n                if not journal.exists():\n                    verify_rules(old_rules)\n                    for rule in expected_rules:\n                        if rule not in old_rules and count(rule):\n                            raise RuntimeError("Target exception already exists; ownership ambiguous.")\n                    atomic_write(journal, {"source": existing, "target": target})\n                for rule in expected_rules:\n                    if rule not in old_rules and not count(rule):\n                        run([ufw] + rule)\n                verify_rules(expected_rules)\n                for rule in old_rules:\n                    if rule not in expected_rules and count(rule):\n                        run([ufw, "delete"] + rule)\n                        if count(rule): raise RuntimeError("Old exception remains.")\n                verify_rules(expected_rules)\n                if not re.search(r"Default:.*? deny \\(outgoing\\)", run([ufw, "status", "verbose"]), re.I):\n                    raise RuntimeError("Outgoing policy changed during migration.")\n                atomic_write(STATE, target)\n                durable_remove(journal)\n                print("Protected configuration migration complete. Outgoing DENY and original recovery policy retained.")\n                sys.exit(0)\n            verify_rules(expected_rules)\n\n            if policy.group(1).lower() == "deny":\n                print("BlueCore Aegis kill switch VERIFIED: live UFW outgoing policy is DENY and all five exact exception rows are present.")\n                sys.exit(0)\n\n            run([ufw, "default", "deny", "outgoing"])\n            verified = run([ufw, "status", "verbose"])\n            confirmed = re.search(r"Default:.*? deny \\(outgoing\\)", verified, re.I)\n            if not confirmed:\n                raise RuntimeError("UFW did not confirm outgoing DENY after repair. Keep VPN connected.")\n            print("BlueCore Aegis kill switch REPAIRED: live UFW outgoing policy is now DENY.")\n            print("Existing Aegis exceptions and recovery state were preserved.")\n            sys.exit(0)\n        raise RuntimeError("A previous kill-switch state file exists but is not enabled. Use DISABLE / RESTORE before enabling again.")\n\n    host, port = VPN_ENDPOINT, VPN_PORT\n\n    # Determine current UFW outgoing default so disable can restore it.\n    match = re.search(r"Default:\\s*deny \\(incoming\\),\\s*(allow|deny|reject) \\(outgoing\\)", status, re.I)\n    if not match:\n        raise RuntimeError("Could not safely determine the existing UFW outgoing default.")\n    old_outgoing = match.group(1).lower()\n\n    # Check that UFW IPv6 support is enabled, otherwise do not claim dual-stack protection.\n    ufw_defaults = Path("/etc/default/ufw").read_text(errors="replace")\n    if not re.search(r"^\\s*IPV6\\s*=\\s*yes\\s*$", ufw_defaults, re.M):\n        raise RuntimeError("UFW IPv6 support is not enabled. Refusing incomplete kill-switch setup.")\n\n    rules = [\n        ["allow", "out", "on", VPN_IF, "comment", "BlueCore-Aegis-KillSwitch"],\n        ["allow", "out", "on", WIFI_IF, "to", host, "port", port, "proto", "udp", "comment", "BlueCore-Aegis-KillSwitch"],\n        # DHCP renewal traffic only; ordinary Wi-Fi internet egress remains blocked.\n        ["allow", "out", "on", WIFI_IF, "to", "255.255.255.255", "port", "67", "proto", "udp", "comment", "BlueCore-Aegis-KillSwitch-DHCP-Broadcast"],\n        ["allow", "out", "on", WIFI_IF, "to", GATEWAY, "port", "67", "proto", "udp", "comment", "BlueCore-Aegis-KillSwitch-DHCP-Gateway"]\n    ]\n    for rule in rules:\n        if rule_presence(ufw, rule):\n            raise RuntimeError("Existing matching exception; ownership ambiguous. No changes made.")\n    state = {\n        "enabled": False,\n        "profile": PROFILE,\n        "vpn_interface": VPN_IF,\n        "wifi_interface": WIFI_IF,\n        "endpoint": host,\n        "port": port,\n        "old_outgoing": old_outgoing,\n        "rules_added": []\n    }\n    durable_write(STATE, state)\n    try:\n        for rule in rules:\n            # Record intent before executing; preflight established absence.\n            state["rules_added"].append(rule)\n            durable_write(STATE, state)\n            run([ufw] + rule)\n            if not rule_presence(ufw, rule): raise RuntimeError("Rule creation not verified.")\n        run([ufw, "default", "deny", "outgoing"])\n        verify_rules(rules)\n        if not re.search(r"Default:.* deny \\(outgoing\\)", run([ufw,"status","verbose"]), re.I):\n            raise RuntimeError("Outgoing DENY not verified.")\n        state["enabled"] = True\n        durable_write(STATE, state)\n    except Exception as exc:\n        raise RuntimeError("Setup interrupted; recovery state retained. Use DISABLE / RESTORE: " + str(exc))\n\n    print("BlueCore Aegis VPN kill switch ENABLED.")\n    print("UFW default outgoing policy: DENY.")\n    print("Allowed exceptions: WireGuard endpoint, VPN tunnel, DHCP renewal.")\n    print("Default DENY configured; other existing rules and established flows may affect protection.")\n    print("This configuration is persistent in UFW across reboot.")\nexcept Exception as exc:\n    print("KILLSWITCH_ENABLE_ERROR: " + str(exc), file=sys.stderr)\n    sys.exit(1)\n'

KILLSWITCH_DISABLE_SCRIPT = '\nimport os, fcntl, stat\nfrom pathlib import Path\nos.environ["LC_ALL"] = "C"\n_lockdir = Path("/var/lib/bluecore-aegis")\n_lockdir.mkdir(mode=0o700, parents=True, exist_ok=True)\n_st = _lockdir.lstat()\nif not stat.S_ISDIR(_st.st_mode) or _st.st_uid != 0 or _st.st_mode & 0o022:\n    raise RuntimeError("Unsafe Aegis recovery directory.")\n_lockfd = os.open(_lockdir / "operation.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)\ntry:\n    fcntl.flock(_lockfd, fcntl.LOCK_EX | fcntl.LOCK_NB)\nexcept BlockingIOError:\n    raise SystemExit("Another Aegis firewall operation is running. Retry when finished.")\n\ndef durable_write(path, data):\n    import tempfile, json\n    fd, name = tempfile.mkstemp(dir=path.parent)\n    try:\n        with os.fdopen(fd, "w") as f:\n            json.dump(data, f, indent=2); f.flush(); os.fsync(f.fileno())\n        os.replace(name, path)\n        sync_dir(path.parent)\n    finally:\n        if os.path.exists(name): os.unlink(name)\ndef sync_dir(path):\n    fd = os.open(path, os.O_DIRECTORY)\n    try: os.fsync(fd)\n    finally: os.close(fd)\ndef durable_remove(path):\n    path.unlink(missing_ok=True)\n    sync_dir(path.parent)\ndef rule_presence(ufw, rule):\n    import re, subprocess\n    p = subprocess.run([ufw, "status"], capture_output=True, text=True, timeout=45, check=True)\n    v = rule[3]\n    wanted = [("Anywhere", "Anywhere on " + v), ("Anywhere (v6)", "Anywhere (v6) on " + v)] if len(rule)==6 else [(rule[5]+" "+rule[7]+"/udp", "Anywhere on "+v)]\n    found = []\n    for line in p.stdout.splitlines():\n        body, sep, comment = line.partition("#")\n        a = re.split(r"\\s{2,}", body.strip())\n        if len(a)==3 and a[1]=="ALLOW OUT":\n            src = re.sub(r"^Anywhere on (\\S+) \\(v6\\)$", r"Anywhere (v6) on \\1", a[2])\n            if (a[0],src) in wanted:\n                if not sep or comment.strip()!=rule[-1]: raise RuntimeError("Conflicting existing firewall rule.")\n                found.append((a[0],src))\n    if len(found)!=len(set(found)) or (found and set(found)!=set(wanted)):\n        raise RuntimeError("Duplicate or partial firewall rule; recovery state retained.")\n    return bool(found)\n\nimport json, shutil, subprocess, sys\nfrom pathlib import Path\n\nSTATE = Path("/var/lib/bluecore-aegis/killswitch.json")\n\ndef run(args, check=True):\n    p = subprocess.run(args, text=True, capture_output=True, timeout=45)\n    if check and p.returncode:\n        raise RuntimeError((p.stderr or p.stdout or "Command failed").strip())\n    return (p.stdout or "").strip()\n\ntry:\n    ufw = shutil.which("ufw")\n    if not ufw:\n        raise RuntimeError("UFW is not installed; cannot safely restore recorded state.")\n    if not STATE.exists():\n        print("No BlueCore Aegis kill-switch state is recorded. Nothing changed.")\n        sys.exit(0)\n\n    if STATE.with_name("switch.json").exists():\n        raise RuntimeError("Pending protected switch; retry protected switch to recover.")\n    if STATE.with_name("migration.json").exists():\n        raise RuntimeError("Pending migration: detect and save the current live configuration, then retry ENABLE before restoring.")\n    state = json.loads(STATE.read_text())\n    # Restore outgoing policy first so network access returns immediately.\n    old = state.get("old_outgoing")\n    if old not in ("allow", "deny", "reject"):\n        raise RuntimeError("Saved outgoing policy is invalid. State file retained for recovery.")\n    if not run([ufw,"status"]).lower().startswith("status: active"):\n        raise RuntimeError("Enable UFW before restoring recorded rules.")\n    for rule in state.get("rules_added", []):\n        rule_presence(ufw, rule)\n    run([ufw, "default", old, "outgoing"])\n\n    # Remove only the exact rules recorded by Aegis, never reset UFW.\n    for rule in reversed(state.get("rules_added", [])):\n        if rule_presence(ufw, rule):\n            run([ufw, "delete"] + rule)\n            if rule_presence(ufw, rule): raise RuntimeError("Rule removal not verified.")\n    durable_remove(STATE)\n    print("BlueCore Aegis kill switch DISABLED.")\n    print("Previous UFW outgoing default restored: " + old.upper())\n    print("Only Aegis-added rules were removed; existing rules were preserved.")\nexcept Exception as exc:\n    print("KILLSWITCH_DISABLE_ERROR: " + str(exc), file=sys.stderr)\n    sys.exit(1)\n'


# ==================================================
# COMMAND HANDLING
# ==================================================

PROTECTED_SWITCH_SCRIPT = '\nimport os, fcntl, stat\nfrom pathlib import Path\nos.environ["LC_ALL"] = "C"\n_lockdir = Path("/var/lib/bluecore-aegis")\n_lockdir.mkdir(mode=0o700, parents=True, exist_ok=True)\n_st = _lockdir.lstat()\nif not stat.S_ISDIR(_st.st_mode) or _st.st_uid != 0 or _st.st_mode & 0o022:\n    raise RuntimeError("Unsafe Aegis recovery directory.")\n_lockfd = os.open(_lockdir / "operation.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)\ntry:\n    fcntl.flock(_lockfd, fcntl.LOCK_EX | fcntl.LOCK_NB)\nexcept BlockingIOError:\n    raise SystemExit("Another Aegis firewall operation is running. Retry when finished.")\n\ndef durable_write(path, data):\n    import tempfile, json\n    fd, name = tempfile.mkstemp(dir=path.parent)\n    try:\n        with os.fdopen(fd, "w") as f:\n            json.dump(data, f, indent=2); f.flush(); os.fsync(f.fileno())\n        os.replace(name, path)\n        sync_dir(path.parent)\n    finally:\n        if os.path.exists(name): os.unlink(name)\ndef sync_dir(path):\n    fd = os.open(path, os.O_DIRECTORY)\n    try: os.fsync(fd)\n    finally: os.close(fd)\ndef durable_remove(path):\n    path.unlink(missing_ok=True)\n    sync_dir(path.parent)\ndef rule_presence(ufw, rule):\n    import re, subprocess\n    p = subprocess.run([ufw, "status"], capture_output=True, text=True, timeout=45, check=True)\n    v = rule[3]\n    wanted = [("Anywhere", "Anywhere on " + v), ("Anywhere (v6)", "Anywhere (v6) on " + v)] if len(rule)==6 else [(rule[5]+" "+rule[7]+"/udp", "Anywhere on "+v)]\n    found = []\n    for line in p.stdout.splitlines():\n        body, sep, comment = line.partition("#")\n        a = re.split(r"\\s{2,}", body.strip())\n        if len(a)==3 and a[1]=="ALLOW OUT":\n            src = re.sub(r"^Anywhere on (\\S+) \\(v6\\)$", r"Anywhere (v6) on \\1", a[2])\n            if (a[0],src) in wanted:\n                if not sep or comment.strip()!=rule[-1]: raise RuntimeError("Conflicting existing firewall rule.")\n                found.append((a[0],src))\n    if len(found)!=len(set(found)) or (found and set(found)!=set(wanted)):\n        raise RuntimeError("Duplicate or partial firewall rule; recovery state retained.")\n    return bool(found)\nimport json, os, re, subprocess, sys, ipaddress, tempfile, time\nfrom pathlib import Path\nimport gi\ngi.require_version(\'NM\',\'1.0\')\nfrom gi.repository import NM\nSTATE=Path(\'/var/lib/bluecore-aegis/killswitch.json\')\nJ=STATE.with_name(\'switch.json\')\ndef run(*args):\n    p=subprocess.run(args,capture_output=True,text=True,timeout=45,env=dict(os.environ,LC_ALL=\'C\'))\n    if p.returncode: raise RuntimeError(\'Command failed: \'+args[0]+\' \'+args[1])\n    return p.stdout.strip()\ndef write(path,data):\n    fd,name=tempfile.mkstemp(dir=path.parent)\n    with os.fdopen(fd,\'w\') as f:\n        json.dump(data,f); f.flush(); os.fsync(f.fileno())\n    os.replace(name,path)\n    sync_dir(path.parent)\ndef policy():\n    s=run(\'ufw\',\'status\',\'verbose\')\n    if not s.startswith(\'Status: active\') or not re.search(r\'Default:.* deny \\(outgoing\\)\',s): raise RuntimeError(\'Active outgoing DENY required.\')\ndef rules(s):\n    v,w,h,p=s[\'vpn_interface\'],s[\'wifi_interface\'],s[\'endpoint\'],s[\'port\']\n    g=s[\'rules_added\'][3][5]\n    return [[\'allow\',\'out\',\'on\',v,\'comment\',\'BlueCore-Aegis-KillSwitch\'],[\'allow\',\'out\',\'on\',w,\'to\',h,\'port\',p,\'proto\',\'udp\',\'comment\',\'BlueCore-Aegis-KillSwitch\'],[\'allow\',\'out\',\'on\',w,\'to\',\'255.255.255.255\',\'port\',\'67\',\'proto\',\'udp\',\'comment\',\'BlueCore-Aegis-KillSwitch-DHCP-Broadcast\'],[\'allow\',\'out\',\'on\',w,\'to\',g,\'port\',\'67\',\'proto\',\'udp\',\'comment\',\'BlueCore-Aegis-KillSwitch-DHCP-Gateway\']]\ndef count(r):\n    v=r[3]; wanted=[(\'Anywhere\',\'Anywhere on \'+v),(\'Anywhere (v6)\',\'Anywhere (v6) on \'+v)] if len(r)==6 else [(r[5]+\' \'+r[7]+\'/udp\',\'Anywhere on \'+v)]\n    found=[]\n    for line in run(\'ufw\',\'status\').splitlines():\n        b,sep,c=line.partition(\'#\'); a=re.split(r\'\\s{2,}\',b.strip())\n        if len(a)==3 and a[1]==\'ALLOW OUT\':\n            src=re.sub(r\'^Anywhere on (\\S+) \\(v6\\)$\',r\'Anywhere (v6) on \\1\',a[2])\n            if (a[0],src) in wanted:\n                if not sep or c.strip()!=r[-1]: raise RuntimeError(\'Conflicting firewall rule.\')\n                found.append((a[0],src))\n    if len(found)!=len(set(found)): raise RuntimeError(\'Duplicate firewall rule.\')\n    if found and set(found)!=set(wanted): raise RuntimeError(\'Partial dual-stack rule; manual recovery required.\')\n    return bool(found)\ndef ensure(r,present):\n    policy()\n    if count(r)!=present:\n        run(\'ufw\',*r) if present else run(\'ufw\',\'delete\',*r)\n    if count(r)!=present: raise RuntimeError(\'Firewall verification failed.\')\ndef active():\n    return [x.split(\':\') for x in run(\'nmcli\',\'-t\',\'--escape\',\'no\',\'-f\',\'NAME,TYPE,DEVICE\',\'connection\',\'show\',\'--active\').splitlines() if \':wireguard:\' in x]\ndef activate(s):\n    run(\'nmcli\',\'--wait\',\'30\',\'connection\',\'up\',\'id\',s[\'profile\'])\n    if active()!=[[s[\'profile\'],\'wireguard\',s[\'vpn_interface\']]]: raise RuntimeError(\'Unexpected active tunnel.\')\n    v=s[\'vpn_interface\']; endpoint=run(\'wg\',\'show\',v,\'endpoints\').split()\n    if len(endpoint)!=2 or endpoint[1]!=s[\'endpoint\']+\':\'+s[\'port\']: raise RuntimeError(\'Endpoint mismatch.\')\n    mark=run(\'wg\',\'show\',v,\'fwmark\'); cmd=[\'ip\',\'-j\',\'-4\',\'route\',\'get\',s[\'endpoint\']]\n    if mark!=\'off\': cmd+=[\'mark\',str(int(mark,0))]\n    route=json.loads(run(*cmd))[0]\n    if route.get(\'dev\')!=s[\'wifi_interface\'] or route.get(\'gateway\')!=s[\'rules_added\'][3][5]: raise RuntimeError(\'Physical route mismatch.\')\n    if json.loads(run(\'ip\',\'-j\',\'-4\',\'route\',\'get\',\'1.1.1.1\'))[0].get(\'dev\')!=v: raise RuntimeError(\'Tunnel route mismatch.\')\n    run(\'curl\',\'-4\',\'--interface\',v,\'-fsS\',\'--max-time\',\'15\',\'https://ip.me\')\n    hs=run(\'wg\',\'show\',v,\'latest-handshakes\').split()\n    if len(hs)!=2 or not 0<=time.time()-int(hs[1])<180: raise RuntimeError(\'No recent handshake.\')\ndef auto(s):\n    value=run(\'nmcli\',\'-g\',\'connection.autoconnect\',\'connection\',\'show\',\'id\',s[\'profile\'])\n    if value not in (\'yes\',\'no\'): raise RuntimeError(\'Unknown autoconnect setting.\')\n    return value\ndef set_auto(s,value):\n    if auto(s)!=value: run(\'nmcli\',\'connection\',\'modify\',\'id\',s[\'profile\'],\'connection.autoconnect\',value)\n    if auto(s)!=value: raise RuntimeError(\'Autoconnect verification failed.\')\ndef rollback(a,b,autos=None):\n    policy()\n    for r in a[\'rules_added\']: ensure(r,True)\n    if any(x[0]==b[\'profile\'] for x in active()): run(\'nmcli\',\'--wait\',\'30\',\'connection\',\'down\',\'id\',b[\'profile\'])\n    activate(a)\n    for r in b[\'rules_added\']:\n        if r not in a[\'rules_added\']: ensure(r,False)\n    if autos is not None:\n        set_auto(b,autos[1]); set_auto(a,autos[0])\n    write(STATE,a); durable_remove(J)\ntry:\n    policy()\n    if STATE.with_name(\'migration.json\').exists(): raise RuntimeError(\'Finish pending endpoint migration first.\')\n    if J.exists():\n        rec=json.loads(J.read_text()); rollback(rec[\'source\'],rec[\'target\'],rec.get(\'autoconnect\')); print(\'Previous switch recovered; original tunnel restored. Retry to switch.\',file=sys.stderr); sys.exit(1)\n    a=json.loads(STATE.read_text()); name=sys.argv[1]\n    if a.get(\'enabled\') is not True or a[\'rules_added\']!=rules(a): raise RuntimeError(\'Invalid kill-switch state.\')\n    if active()!=[[a[\'profile\'],\'wireguard\',a[\'vpn_interface\']]]: raise RuntimeError(\'Original tunnel must be active.\')\n    if name==a[\'profile\']: raise RuntimeError(\'Choose another profile.\')\n    client=NM.Client.new(None); matches=[c for c in client.get_connections() if c.get_id()==name]\n    if len(matches)!=1: raise RuntimeError(\'Target profile ambiguous.\')\n    c=matches[0]; v=c.get_interface_name(); wg=c.get_setting(NM.SettingWireGuard.__gtype__)\n    if not wg or not v or not re.fullmatch(r\'[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}\',v) or v in (a[\'vpn_interface\'],a[\'wifi_interface\']) or wg.get_peers_len()!=1: raise RuntimeError(\'Unsupported target interface or peer count.\')\n    peer=wg.get_peer(0); h,p=peer.get_endpoint().rsplit(\':\',1); h=str(ipaddress.IPv4Address(h)); p=str(int(p))\n    if not 1<=int(p)<=65535 or not any(peer.get_allowed_ip(i)==\'0.0.0.0/0\' for i in range(peer.get_allowed_ips_len())): raise RuntimeError(\'IPv4 full tunnel required.\')\n    b=dict(a,profile=name,vpn_interface=v,endpoint=h,port=p); b[\'rules_added\']=rules(b)\n    for r in a[\'rules_added\']:\n        if not count(r): raise RuntimeError(\'Missing original rule.\')\n    for r in b[\'rules_added\']:\n        if r not in a[\'rules_added\'] and count(r): raise RuntimeError(\'Target rule already exists.\')\n    autos=[auto(a),auto(b)]\n    write(J,{\'source\':a,\'target\':b,\'autoconnect\':autos})\n    try:\n        for r in b[\'rules_added\']: ensure(r,True)\n        run(\'nmcli\',\'--wait\',\'30\',\'connection\',\'down\',\'id\',a[\'profile\'])\n        activate(b)\n        for r in a[\'rules_added\']:\n            if r not in b[\'rules_added\']: ensure(r,False)\n        set_auto(a,\'no\'); set_auto(b,\'yes\' if \'yes\' in autos else \'no\')\n        policy(); write(STATE,b); durable_remove(J)\n    except Exception as e:\n        try: rollback(a,b,autos)\n        except Exception: raise RuntimeError(\'Switch and rollback incomplete. DENY retained if UFW unchanged. Retry protected switch to recover.\')\n        raise RuntimeError(\'Switch failed; original tunnel restored: \'+str(e))\n    print(json.dumps({\'message\':\'Switched to \'+name+\'; outgoing DENY retained. Autoconnect preference transferred.\', \'configuration\':{\'Profile\':name,\'Physical interface\':b[\'wifi_interface\'],\'Tunnel interface\':v,\'Endpoint\':h,\'Port\':p,\'Protocol\':\'UDP\',\'Gateway\':b[\'rules_added\'][3][5]}}))\nexcept Exception as e:\n    print(str(e),file=sys.stderr); sys.exit(1)\n'

def run_command(args, timeout=30):

    try:
        result = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout
        )

        return (
            result.returncode == 0,
            result.stdout.strip(),
            result.stderr.strip()
        )

    except Exception as exc:
        return False, "", str(exc)


def import_wireguard_profile(path, name):
    """Create an inactive profile through libnm; never activate it."""
    import re, base64, uuid, configparser
    import gi
    gi.require_version("NM", "1.0")
    from gi.repository import NM, GLib, Gio
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}", name):
        raise ValueError("Use 1–15 letters, digits, underscores, dots or hyphens.")
    if name in ("lo", ".", "..") or Path("/sys/class/net", name).exists():
        raise ValueError("Interface name already in use.")
    cfg = configparser.ConfigParser(interpolation=None, strict=True, inline_comment_prefixes=("#", ";"))
    cfg.read_string(Path(path).read_text(encoding="utf-8-sig"))
    if set(cfg.sections()) != {"Interface", "Peer"} or cfg.defaults():
        raise ValueError("Only single-peer WireGuard configurations are supported.")
    i, p = cfg["Interface"], cfg["Peer"]
    if set(i) - {"privatekey", "address", "dns", "mtu", "listenport"} or set(p) - {"publickey", "presharedkey", "allowedips", "endpoint", "persistentkeepalive"}:
        raise ValueError("Unsupported configuration directive; no profile created.")
    def key(value):
        if len(base64.b64decode(value, validate=True)) != 32:
            raise ValueError("Invalid WireGuard key.")
        return value
    def number(value, low, high):
        n = int(value)
        if not low <= n <= high: raise ValueError("Invalid numeric setting.")
        return n
    addresses = [ipaddress.ip_interface(x.strip()) for x in i["address"].split(",")]
    dns = [ipaddress.ip_address(x.strip()) for x in i.get("dns", "").split(",") if x.strip()]
    allowed = [str(ipaddress.ip_network(x.strip(), strict=False)) for x in p["allowedips"].split(",")]
    host, port = p["endpoint"].rsplit(":", 1)
    endpoint = str(ipaddress.IPv4Address(host)) + ":" + str(number(port, 1, 65535))
    if not any(a.version == 4 for a in addresses) or "0.0.0.0/0" not in allowed:
        raise ValueError("This preview requires an IPv4 full-tunnel profile.")
    client = NM.Client.new(None)
    for existing in client.get_connections():
        if existing.get_id() == name or existing.get_interface_name() == name:
            raise ValueError("Profile or interface name already exists.")
    connection = NM.SimpleConnection.new()
    sc = NM.SettingConnection.new()
    for prop, value in (("id", name), ("uuid", str(uuid.uuid4())), ("type", "wireguard"), ("interface-name", name), ("autoconnect", False)):
        sc.set_property(prop, value)
    connection.add_setting(sc)
    wg = NM.SettingWireGuard.new()
    wg.set_property("private-key", key(i["privatekey"]))
    if "mtu" in i: wg.set_property("mtu", number(i["mtu"], 576, 65535))
    if "listenport" in i: wg.set_property("listen-port", number(i["listenport"], 0, 65535))
    peer = NM.WireGuardPeer.new()
    if not peer.set_public_key(key(p["publickey"]), False): raise ValueError("Invalid public key.")
    if "presharedkey" in p:
        if not peer.set_preshared_key(key(p["presharedkey"]), False): raise ValueError("Invalid preshared key.")
        peer.set_preshared_key_flags(NM.SettingSecretFlags.NONE)
    if not peer.set_endpoint(endpoint, False): raise ValueError("Invalid endpoint.")
    for network in allowed:
        if not peer.append_allowed_ip(network, False): raise ValueError("Invalid allowed IP.")
    peer.set_persistent_keepalive(number(p.get("persistentkeepalive", "0"), 0, 65535))
    wg.append_peer(peer)
    connection.add_setting(wg)
    for version, cls in ((4, NM.SettingIP4Config), (6, NM.SettingIP6Config)):
        setting = cls.new()
        items = [a for a in addresses if a.version == version]
        setting.set_property("method", "manual" if items else "disabled")
        for a in items: setting.add_address(NM.IPAddress.new(2 if version == 4 else 10, str(a.ip), a.network.prefixlen))
        for d in dns:
            if d.version == version:
                if not items: raise ValueError("DNS address family has no tunnel address.")
                setting.add_dns(str(d))
        connection.add_setting(setting)
    connection.verify()
    loop = GLib.MainLoop()
    result = []
    def done(obj, task, *args):
        try: result.append(obj.add_connection_finish(task))
        except Exception: result.append(None)
        finally: loop.quit()
    client.add_connection_async(connection, True, None, done, None)
    loop.run()
    if not result or result[0] is None:
        raise RuntimeError("NetworkManager did not confirm profile creation. Check profiles before retrying.")
    if result[0].get_setting_connection().get_property("autoconnect"):
        raise RuntimeError("Unexpected autoconnect setting; inspect the new profile before use.")
    return name


def get_profiles():

    success, output, error = run_command([
        "nmcli", "-t", "--escape", "no",
        "-f", "NAME,TYPE",
        "connection", "show"
    ])

    if not success:
        return []

    profiles = []

    for line in output.splitlines():

        name, separator, connection_type = line.rpartition(":")

        if separator and connection_type == "wireguard":
            profiles.append(name)

    return profiles


def get_status(profile):

    success, output, error = run_command([
        "nmcli", "-t", "--escape", "no",
        "-f", "NAME,DEVICE",
        "connection", "show", "--active"
    ])

    if not success:
        return None, "", 0, 0

    for line in output.splitlines():

        name, separator, device = line.rpartition(":")

        if separator and name == profile and device:

            base = Path("/sys/class/net") / device / "statistics"

            try:
                received = int(
                    (base / "rx_bytes").read_text()
                )

                sent = int(
                    (base / "tx_bytes").read_text()
                )

            except (OSError, ValueError):
                received = None
                sent = None

            return True, device, received, sent

    return False, "", 0, 0


def get_public_ip(version):

    success, output, error = run_command([
        "curl",
        "-4" if version == 4 else "-6",
        "-fsS",
        "--max-time", "10",
        IP_URL
    ], timeout=15)

    if not success:
        return "Unavailable"

    try:
        address = ipaddress.ip_address(output)

        if address.version == version:
            return str(address)

    except ValueError:
        pass

    return "Unavailable"


def get_route(version):

    target = (
        "1.1.1.1" if version == 4
        else "2606:4700:4700::1111"
    )

    success, output, error = run_command([
        "ip",
        "-4" if version == 4 else "-6",
        "route", "get", target
    ], timeout=5)

    if not success:
        return "No route"

    parts = output.split()

    if "dev" in parts:

        index = parts.index("dev")

        if index + 1 < len(parts):
            return parts[index + 1]

    return "Unknown"


def get_network_details():

    ipv4 = get_public_ip(4)
    ipv6 = get_public_ip(6)

    route4 = get_route(4)
    route6 = get_route(6)

    return ipv4, ipv6, route4, route6


def format_bytes(value):

    if value is None:
        return "Unavailable"

    value = max(0, value)

    for unit in ["B", "KB", "MB", "GB", "TB"]:

        if value < 1024 or unit == "TB":
            return f"{value:.2f} {unit}"

        value /= 1024


def format_duration(seconds):

    seconds = max(0, int(seconds))

    hours, remainder = divmod(seconds, 3600)
    minutes, seconds = divmod(remainder, 60)

    return f"{hours:02d}:{minutes:02d}:{seconds:02d}"


# ==================================================
# WORKER SIGNALS
# ==================================================

class Signals(QObject):

    status = pyqtSignal(str, object)
    ip = pyqtSignal(int, object)
    action = pyqtSignal(bool, str)
    security = pyqtSignal(object)
    firewall_action = pyqtSignal(bool, str)
    killswitch_action = pyqtSignal(bool, str)
    config_result = pyqtSignal(object, str)
    import_result = pyqtSignal(bool, str)
    switch_result = pyqtSignal(bool, str)


# ==================================================
# TERMINAL PANEL
# ==================================================

class TerminalPanel(QFrame):

    def __init__(self, filename):

        super().__init__()

        self.setObjectName("terminalPanel")

        outer = QVBoxLayout(self)
        outer.setContentsMargins(1, 1, 1, 1)
        outer.setSpacing(0)

        header = QFrame()
        header.setObjectName("terminalHeader")

        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(10, 5, 10, 5)
        header_layout.setSpacing(6)

        accent = QFrame()
        accent.setFixedSize(3, 12)
        accent.setStyleSheet(f"background: {CYAN}; border: none;")
        header_layout.addWidget(accent)
        header_layout.addSpacing(5)

        title = QLabel(filename)

        title.setStyleSheet(
            f"color: {MUTED}; font-size: 11px;"
        )

        header_layout.addWidget(title)
        header_layout.addStretch()

        outer.addWidget(header)

        self.body = QVBoxLayout()
        self.body.setContentsMargins(12, 8, 12, 8)
        self.body.setSpacing(6)

        outer.addLayout(self.body)


# ==================================================
# ANIMATED SECURITY SHIELD
# ==================================================

class ShieldWidget(QWidget):

    def __init__(self):

        super().__init__()

        self.setFixedSize(112, 112)

        self.connected = None
        self.angle = 0

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.animate)
        self.timer.start(ANIMATION_INTERVAL)

    def set_status(self, connected):

        self.connected = connected
        self.update()

    def animate(self):

        if not self.isVisible():
            return

        if self.connected is True:

            self.angle = (self.angle + 6) % 360
            self.update()

    def paintEvent(self, event):

        painter = QPainter(self)

        painter.setRenderHint(
            QPainter.RenderHint.Antialiasing
        )

        painter.translate(
            self.width() / 2,
            self.height() / 2
        )

        scale = min(self.width(), self.height()) / 145.0
        painter.scale(scale, scale)

        if self.connected is True:
            color = QColor(GREEN)

        elif self.connected is False:
            color = QColor(RED)

        else:
            color = QColor(MUTED)

        painter.setBrush(Qt.BrushStyle.NoBrush)
        # Angular Aegis emblem, with a rotating segmented perimeter.
        for radius in (53, 64):
            outline = QColor(color)
            outline.setAlpha(55)
            painter.setPen(QPen(outline, 1))
            painter.drawPolygon(QPolygonF([
                QPointF(0, -radius), QPointF(radius, 0),
                QPointF(0, radius), QPointF(-radius, 0)
            ]))

        if self.connected is True:
            painter.save()
            painter.rotate(self.angle)
            painter.setPen(QPen(color, 3))
            for x, y in ((0, -64), (0, 64), (-64, 0), (64, 0)):
                painter.drawEllipse(QPointF(x, y), 2, 2)
            painter.restore()

        shield = QPolygonF([
            QPointF(0, -40), QPointF(32, -27), QPointF(32, 4),
            QPointF(19, 27), QPointF(0, 41), QPointF(-19, 27),
            QPointF(-32, 4), QPointF(-32, -27)
        ])
        fill = QColor(color)
        fill.setAlpha(24)
        painter.setBrush(QBrush(fill))
        painter.setPen(QPen(color, 2))
        painter.drawPolygon(shield)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        if self.connected is True:
            painter.setPen(QPen(color, 3))
            painter.drawPolygon(QPolygonF([
                QPointF(0, -22), QPointF(18, 0),
                QPointF(0, 22), QPointF(-18, 0)
            ]))
            painter.setBrush(QBrush(color))
            painter.drawEllipse(QPointF(0, 0), 5, 5)
        elif self.connected is False:
            painter.setPen(QPen(color, 3))
            painter.drawLine(QPointF(-12, -12), QPointF(12, 12))
            painter.drawLine(QPointF(12, -12), QPointF(-12, 12))
        else:
            painter.drawText(QRectF(-25, -25, 50, 50),
                             Qt.AlignmentFlag.AlignCenter, "?")


# ==================================================
# LIVE TRAFFIC GRAPH
# ==================================================

class TrafficGraph(QWidget):

    def __init__(self):

        super().__init__()

        self.setMinimumHeight(105)

        self.download = deque(
            [0.0] * GRAPH_POINTS,
            maxlen=GRAPH_POINTS
        )

        self.upload = deque(
            [0.0] * GRAPH_POINTS,
            maxlen=GRAPH_POINTS
        )

    def add_sample(self, download, upload):

        self.download.append(max(0, download))
        self.upload.append(max(0, upload))

        self.update()

    def reset(self):

        self.download.clear()
        self.upload.clear()

        self.download.extend([0.0] * GRAPH_POINTS)
        self.upload.extend([0.0] * GRAPH_POINTS)

        self.update()

    def paintEvent(self, event):

        painter = QPainter(self)

        painter.setRenderHint(
            QPainter.RenderHint.Antialiasing
        )

        width = self.width()
        height = self.height()

        painter.fillRect(
            self.rect(),
            QColor(BACKGROUND)
        )

        painter.setPen(QPen(QColor(GRID), 1))

        for x in range(0, width, 25):
            painter.drawLine(x, 0, x, height)

        for y in range(0, height, 20):
            painter.drawLine(0, y, width, y)

        maximum = max(
            max(self.download, default=0),
            max(self.upload, default=0),
            1024
        )

        self.draw_series(
            painter,
            self.download,
            GREEN,
            maximum
        )

        self.draw_series(
            painter,
            self.upload,
            PURPLE,
            maximum
        )

    def draw_series(
        self, painter, values, color, maximum
    ):

        width = self.width() - 2
        height = self.height() - 8

        points = QPolygonF()

        for index, value in enumerate(values):

            x = 1 + (
                index / max(1, GRAPH_POINTS - 1)
            ) * width

            y = height - (
                value / maximum
            ) * (height - 5)

            points.append(QPointF(x, y))

        painter.setPen(QPen(QColor(color), 1.8))
        painter.setBrush(Qt.BrushStyle.NoBrush)

        painter.drawPolyline(points)


# ==================================================
# CUSTOM APPLICATION ICON
# ==================================================

def create_icon():

    pixmap = QPixmap(64, 64)
    pixmap.fill(Qt.GlobalColor.transparent)

    painter = QPainter(pixmap)

    painter.setRenderHint(
        QPainter.RenderHint.Antialiasing
    )

    shield = QPolygonF([
        QPointF(32, 4),
        QPointF(57, 14),
        QPointF(57, 35),
        QPointF(47, 49),
        QPointF(32, 60),
        QPointF(17, 49),
        QPointF(7, 35),
        QPointF(7, 14)
    ])

    painter.setPen(QPen(QColor(CYAN), 3))
    painter.setBrush(QColor("#102e4b"))
    painter.drawPolygon(shield)

    painter.setPen(
        QPen(
            QColor(CYAN),
            4,
            Qt.PenStyle.SolidLine,
            Qt.PenCapStyle.RoundCap
        )
    )

    painter.drawPolygon(QPolygonF([QPointF(32, 17), QPointF(45, 32), QPointF(32, 47), QPointF(19, 32)]))
    painter.setBrush(QColor(CYAN))
    painter.drawEllipse(QPointF(32, 32), 4, 4)

    painter.end()

    return QIcon(pixmap)


# ==================================================
# MAIN APPLICATION
# ==================================================

class VPNControlPanel(QWidget):

    def __init__(self):

        super().__init__()

        self.executor = ThreadPoolExecutor(max_workers=3)
        self.signals = Signals()

        self.signals.status.connect(self.update_status)
        self.signals.ip.connect(self.update_ip)
        self.signals.action.connect(self.action_finished)
        self.signals.security.connect(self.apply_security_results)
        self.signals.firewall_action.connect(self.firewall_action_finished)
        self.signals.killswitch_action.connect(self.killswitch_action_finished)
        self.signals.config_result.connect(self.apply_configuration_detection)
        self.signals.import_result.connect(self.import_finished)
        self.signals.switch_result.connect(self.switch_finished)

        self.busy = False
        self.status_pending = False
        self.ip_pending = False
        self.connected = None

        self.device = ""
        self.session_start = None

        self.previous_rx = None
        self.previous_tx = None
        self.previous_sample_time = None

        self.desired_connected = False
        self.last_reconnect = 0

        self.ip_generation = 0
        self.ip_refresh_requested = False

        self.quitting = False
        self.security_pending = False
        self.security_privileged_scan = False

        self.setWindowTitle(
            f"{APP_NAME} v{APP_VERSION}"
        )

        self.setWindowIcon(create_icon())

        self.resize(WINDOW_WIDTH, WINDOW_HEIGHT)
        self.setMinimumSize(680, 720)

        self.build_interface()
        self.load_profiles()
        self.build_tray()

        self.status_timer = QTimer(self)
        self.status_timer.timeout.connect(
            self.refresh_status
        )
        self.status_timer.start(REFRESH_INTERVAL)

        self.ip_timer = QTimer(self)
        self.ip_timer.timeout.connect(
            self.refresh_ip
        )
        self.ip_timer.start(IP_REFRESH_INTERVAL)

        self.session_timer = QTimer(self)
        self.session_timer.timeout.connect(
            self.update_session
        )
        self.session_timer.start(1000)

        self.refresh_status()
        self.refresh_ip()

    # ==============================================
    # INTERFACE
    # ==============================================

    def build_interface(self):

        self.setStyleSheet(f"""
            QWidget {{
                background: {BACKGROUND};
                color: {TEXT};
                font-family: "{FONT_FAMILY}";
                font-size: {FONT_SIZE}px;
            }}

            QLabel {{
                background: transparent;
            }}

            QFrame#terminalPanel {{
                background: {PANEL};
                border: 1px solid {DARK_GREEN};
                border-radius: 5px;
            }}

            QFrame#terminalHeader {{
                background: {PANEL_HEADER};
                border-bottom: 1px solid {DARK_GREEN};
            }}

            QComboBox {{
                background: #142338;
                color: {CYAN};
                border: 1px solid {DARK_GREEN};
                border-radius: 5px;
                padding: 8px;
            }}

            QComboBox QAbstractItemView {{
                background: {PANEL};
                color: {CYAN};
                selection-background-color: #20496a;
            }}

            QPushButton {{
                background: #142338;
                color: {CYAN};
                border: 1px solid {DARK_GREEN};
                border-radius: 5px;
                padding: 9px;
                font-weight: bold;
            }}

            QPushButton:hover {{
                background: #1c3e60;
                border-color: {CYAN};
            }}

            QPushButton:disabled {{
                background: #111b29;
                color: #60758b;
                border-color: #26374b;
            }}

            QCheckBox {{
                background: transparent;
                color: {TEXT};
                spacing: 8px;
            }}

            QCheckBox::indicator {{
                width: 15px;
                height: 15px;
                background: {BACKGROUND};
                border: 1px solid {DARK_GREEN};
                border-radius: 5px;
            }}

            QCheckBox::indicator:checked {{
                background: {CYAN};
                border-color: {CYAN};
            }}

            QPlainTextEdit {{
                background: {BACKGROUND};
                color: {CYAN};
                border: 1px solid {DARK_GREEN};
                border-radius: 5px;
                padding: 6px;
            }}

            QMenu {{
                background: {PANEL};
                color: {CYAN};
                border: 1px solid {DARK_GREEN};
                border-radius: 5px;
            }}

            QMenu::item:selected {{
                background: #20496a;
            }}

            QTabWidget::pane {{
                border: 1px solid {DARK_GREEN};
                border-radius: 5px;
                background: {BACKGROUND};
                top: -1px;
            }}

            QTabBar::tab {{
                background: #142338;
                color: {MUTED};
                border: 1px solid {DARK_GREEN};
                border-radius: 5px;
                padding: 9px 16px;
                margin-right: 3px;
            }}

            QTabBar::tab:selected {{
                background: #102e4b;
                color: {CYAN};
                border-bottom: 2px solid {CYAN};
            }}
        """)

        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(12, 10, 12, 8)
        root_layout.setSpacing(8)

        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.tabs.setMovable(False)
        root_layout.addWidget(self.tabs)

        vpn_page = QWidget()
        self.vpn_page_layout = QVBoxLayout(vpn_page)
        self.vpn_page_layout.setSizeConstraint(QLayout.SizeConstraint.SetMinimumSize)
        self.vpn_page_layout.setContentsMargins(12, 4, 12, 4)
        self.vpn_page_layout.setSpacing(3)
        # Keep panel minimum sizes intact on shorter screens.
        vpn_scroll = QScrollArea()
        vpn_scroll.setWidgetResizable(True)
        vpn_scroll.setFrameShape(QFrame.Shape.NoFrame)
        vpn_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        vpn_scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        vpn_scroll.setWidget(vpn_page)

        layout = self.vpn_page_layout

        # ------------------------------------------
        # HEADER
        # ------------------------------------------

        header = QHBoxLayout()

        logo = QLabel()
        logo.setPixmap(create_icon().pixmap(45, 45))

        header.addWidget(logo)

        titles = QVBoxLayout()
        titles.setSpacing(2)

        title = QLabel("BLUECORE AEGIS")

        title.setStyleSheet(
            f"color: {CYAN};"
            "font-size: 27px;"
            "font-weight: bold;"
        )

        subtitle = QLabel(
            "VPN SECURITY CENTER  /  BLUECORE TECH"
        )

        subtitle.setStyleSheet(
            f"color: {MUTED}; font-size: 11px;"
        )

        titles.addWidget(title)
        titles.addWidget(subtitle)

        header.addLayout(titles)
        header.addStretch()

        version = QLabel(f"V{APP_VERSION}")

        version.setStyleSheet(
            f"color: {CYAN}; font-weight: bold;"
        )

        header.addWidget(version)

        layout.addLayout(header)

        # ------------------------------------------
        # PROFILE SELECTOR
        # ------------------------------------------

        profile_row = QHBoxLayout()

        profile_title = QLabel("VPN PROFILE")

        profile_title.setStyleSheet(
            f"color: {MUTED};"
        )

        profile_row.addWidget(profile_title)

        self.profile_box = QComboBox()

        self.profile_box.currentTextChanged.connect(
            self.profile_changed
        )

        profile_row.addWidget(self.profile_box, 1)

        layout.addLayout(profile_row)
        self.switch_button = QPushButton("PROTECTED SWITCH TO SELECTED PROFILE")
        self.switch_button.clicked.connect(self.protected_switch)
        layout.addWidget(self.switch_button)

        # ------------------------------------------
        # TUNNEL STATUS
        # ------------------------------------------

        tunnel = TerminalPanel("WIREGUARD_STATUS")

        tunnel_row = QHBoxLayout()

        self.shield = ShieldWidget()
        tunnel_row.addWidget(self.shield)

        status_column = QVBoxLayout()

        status_column.addStretch()

        protocol = QLabel("WIREGUARD TUNNEL")

        protocol.setStyleSheet(
            f"color: {MUTED}; font-size: 12px;"
        )

        status_column.addWidget(protocol)

        self.status_label = QLabel("CHECKING...")

        self.status_label.setStyleSheet(
            f"color: {MUTED};"
            "font-size: 23px;"
            "font-weight: bold;"
        )

        status_column.addWidget(self.status_label)

        self.status_description = QLabel(
            "Checking NetworkManager"
        )

        self.status_description.setWordWrap(True)

        self.status_description.setStyleSheet(
            f"color: {MUTED};"
        )

        status_column.addWidget(
            self.status_description
        )

        self.session_label = QLabel(
            "OBSERVED SESSION  00:00:00"
        )

        self.session_label.setStyleSheet(
            f"color: {CYAN}; font-size: 13px;"
        )

        status_column.addWidget(self.session_label)

        status_column.addStretch()

        tunnel_row.addLayout(status_column, 1)

        tunnel.body.addLayout(tunnel_row)
        tunnel.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Minimum)
        tunnel.setMinimumHeight(tunnel.minimumSizeHint().height())

        layout.addWidget(tunnel)

        # ------------------------------------------
        # NETWORK INFORMATION
        # ------------------------------------------

        network = TerminalPanel("NETWORK_DIAGNOSTICS")

        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(8)
        grid.setColumnStretch(1, 2)
        grid.setColumnStretch(3, 2)

        self.values = {}

        fields = [
            ("Public IPv4", "Checking..."),
            ("Public IPv6", "Checking..."),
            ("Protocol", "WireGuard"),
            ("Interface", "--"),
            ("IPv4 route", "--"),
            ("IPv6 route", "--"),
            ("Received", "0 B"),
            ("Transmitted", "0 B")
        ]

        for index in range(0, len(fields), 2):
            row = index // 2

            for pair_column, (name, value) in enumerate(fields[index:index + 2]):
                label_column = pair_column * 2
                value_column = label_column + 1

                label = QLabel(name.upper())
                label.setMinimumWidth(78)
                label.setStyleSheet(
                    f"color: {MUTED}; font-size: 11px;"
                )

                value_label = QLabel(value)
                value_label.setMinimumWidth(0)
                value_label.setWordWrap(True)
                value_label.setAlignment(
                    Qt.AlignmentFlag.AlignRight |
                    Qt.AlignmentFlag.AlignVCenter
                )
                value_label.setTextInteractionFlags(
                    Qt.TextInteractionFlag.TextSelectableByMouse
                )
                value_label.setStyleSheet(
                    f"color: {CYAN}; font-size: 12px;"
                )

                if name == "Public IPv4":
                    value_label.setStyleSheet(
                        f"color: {CYAN};"
                        "font-size: 16px;"
                        "font-weight: bold;"
                    )

                grid.addWidget(label, row, label_column)
                grid.addWidget(value_label, row, value_column)
                self.values[name] = value_label

        network.body.addLayout(grid)

        self.route_warning = QLabel(
            "Route diagnostics pending"
        )

        self.route_warning.setWordWrap(True)

        self.route_warning.setStyleSheet(
            f"color: {MUTED}; font-size: 11px;"
        )

        network.body.addWidget(self.route_warning)

        layout.addWidget(network)

        # ------------------------------------------
        # TRAFFIC MONITOR
        # ------------------------------------------

        traffic = TerminalPanel("LIVE_TRAFFIC_MONITOR")

        speeds = QHBoxLayout()

        self.download_label = QLabel(
            "DOWNLOAD  0 B/s"
        )

        self.download_label.setStyleSheet(
            f"color: {GREEN}; font-weight: bold;"
        )

        self.upload_label = QLabel(
            "UPLOAD  0 B/s"
        )

        self.upload_label.setStyleSheet(
            f"color: {PURPLE}; font-weight: bold;"
        )

        speeds.addWidget(self.download_label)
        speeds.addStretch()
        speeds.addWidget(self.upload_label)

        traffic.body.addLayout(speeds)

        self.graph = TrafficGraph()

        traffic.body.addWidget(self.graph, 1)
        traffic.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        traffic.setMinimumHeight(traffic.minimumSizeHint().height())

        layout.addWidget(traffic, 1)

        # ------------------------------------------
        # CONTROL BUTTONS
        # ------------------------------------------

        buttons = QHBoxLayout()

        self.connect_button = QPushButton("CONNECT")

        self.connect_button.setStyleSheet(f"""
            QPushButton {{
                background: #102e4b;
                color: {GREEN};
                border: 1px solid {GREEN};
                padding: 11px;
            }}

            QPushButton:hover {{
                background: #19466a;
            }}

            QPushButton:disabled {{
                background: #111b29;
                color: #60758b;
                border: 1px solid #26374b;
            }}
        """)

        self.disconnect_button = QPushButton(
            "DISCONNECT"
        )

        self.disconnect_button.setStyleSheet(f"""
            QPushButton {{
                background: #281014;
                color: {RED};
                border: 1px solid #8a2938;
                padding: 11px;
            }}

            QPushButton:hover {{
                background: #481b23;
            }}

            QPushButton:disabled {{
                background: #111b29;
                color: #60758b;
                border: 1px solid #26374b;
            }}
        """)

        self.connect_button.clicked.connect(
            lambda: self.change_connection(True)
        )

        self.disconnect_button.clicked.connect(
            lambda: self.change_connection(False)
        )

        buttons.addWidget(self.connect_button)
        buttons.addWidget(self.disconnect_button)

        layout.addLayout(buttons)

        # ------------------------------------------
        # EXTRA CONTROLS
        # ------------------------------------------

        extras = QHBoxLayout()

        self.refresh_button = QPushButton("REFRESH")

        self.refresh_button.clicked.connect(
            self.refresh_all
        )

        self.history_button = QPushButton("HISTORY")

        self.history_button.clicked.connect(
            self.show_history
        )

        self.tray_button = QPushButton("HIDE TO TRAY")

        self.tray_button.clicked.connect(
            self.hide_to_tray
        )

        extras.addWidget(self.refresh_button)
        extras.addWidget(self.history_button)
        extras.addWidget(self.tray_button)

        layout.addLayout(extras)

        self.auto_reconnect = QCheckBox(
            "Automatic reconnection"
        )

        self.auto_reconnect.setChecked(
            AUTO_RECONNECT_DEFAULT
        )

        self.auto_reconnect.toggled.connect(
            self.reconnect_changed
        )

        layout.addWidget(self.auto_reconnect)

        # ------------------------------------------
        # MESSAGE AND FOOTER
        # ------------------------------------------

        self.message = QLabel(
            "> System initialized"
        )

        self.message.setWordWrap(True)

        self.message.setStyleSheet(
            f"color: {MUTED}; font-size: 11px;"
        )

        layout.addWidget(self.message)

        footer = QLabel(
            f"DEVELOPED BY BLUECORE TECH  |  AEGIS v{APP_VERSION}"
        )

        footer.setAlignment(
            Qt.AlignmentFlag.AlignCenter
        )

        footer.setStyleSheet(
            f"color: {MUTED}; font-size: 10px;"
        )

        layout.addWidget(footer)

        self.connect_button.setEnabled(False)
        self.disconnect_button.setEnabled(False)

        self.tabs.addTab(vpn_scroll, "VPN CONTROL")
        self.build_security_tab()
        self.build_configuration_tab()

    # ==============================================
    # SECURITY FOUNDATION (READ-ONLY)
    # ==============================================

    def build_configuration_tab(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(14, 14, 14, 14)
        heading = QLabel("NETWORK CONFIGURATION")
        heading.setStyleSheet(f"color: {CYAN}; font-size: 20px; font-weight: bold;")
        layout.addWidget(heading)
        note = QLabel("Detect and save network settings, or import an inactive WireGuard profile. Existing firewall rules and active connections are not modified.")
        note.setWordWrap(True)
        layout.addWidget(note)
        self.config_mode = QComboBox()
        self.config_mode.addItems(["Automatic detection", "Manual configuration"])
        layout.addWidget(self.config_mode)
        panel = TerminalPanel("WIREGUARD_CONFIGURATION")
        grid = QGridLayout()
        self.config_fields = {}
        for row, name in enumerate(("Profile", "Physical interface", "Tunnel interface", "Endpoint", "Port", "Protocol", "Gateway")):
            grid.addWidget(QLabel(name), row, 0)
            field = QLineEdit()
            field.setStyleSheet(f"background: {PANEL}; color: {CYAN}; border: 1px solid {DARK_GREEN}; padding: 7px;")
            grid.addWidget(field, row, 1)
            self.config_fields[name] = field
        panel.body.addLayout(grid)
        layout.addWidget(panel)
        detect = self.config_detect_button = QPushButton("DETECT NETWORK SETTINGS")
        detect.clicked.connect(self.detect_configuration)
        layout.addWidget(detect)
        save = self.config_save_button = QPushButton("VALIDATE / SAVE DRAFT")
        save.clicked.connect(self.save_configuration_draft)
        layout.addWidget(save)
        self.import_button = QPushButton("IMPORT WIREGUARD .CONF")
        self.import_button.clicked.connect(self.choose_wireguard_file)
        layout.addWidget(self.import_button)
        self.config_status = QLabel("No firewall changes will be made.")
        self.config_status.setWordWrap(True)
        layout.addWidget(self.config_status)
        layout.addStretch()
        self.config_mode.currentIndexChanged.connect(self.config_mode_changed)
        self.config_mode_changed()
        self.tabs.addTab(page, "CONFIGURATION")
        self.load_configuration_draft()

    def choose_wireguard_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Import WireGuard configuration", str(Path.home()), "WireGuard (*.conf)")
        if not path:
            return
        name, accepted = QInputDialog.getText(self, "New inactive profile", "Profile/interface name (maximum 15 characters):", text=Path(path).stem[:15])
        if not accepted:
            return
        self.import_button.setEnabled(False)
        self.config_status.setText("Importing inactive profile. Administrator approval may be requested.")
        def worker():
            try:
                result = import_wireguard_profile(path, name.strip())
                self.signals.import_result.emit(True, result)
            except ImportError:
                self.signals.import_result.emit(False, "Importer requires python3-gi and gir1.2-nm-1.0. Existing profiles unchanged.")
            except Exception:
                self.signals.import_result.emit(False, "Import failed or was not confirmed. Check name, configuration format, permissions and existing profiles. No activation requested.")
        try:
            self.executor.submit(worker)
        except RuntimeError:
            self.import_finished(False, "Application is shutting down.")

    def import_finished(self, success, detail):
        self.import_button.setEnabled(True)
        if success:
            # Append only: do not reset the selected profile or reconnect state.
            if self.profile_box.findText(detail) < 0:
                self.profile_box.blockSignals(True)
                self.profile_box.addItem(detail)
                self.profile_box.blockSignals(False)
            self.config_status.setText("Imported " + detail + " with autoconnect disabled. Do not connect it while the existing kill switch is configured for another profile.")
        else:
            self.config_status.setText(detail)

    def load_configuration_draft(self):
        path = BASE_DIR / "Aegis_Configuration_Draft.json"
        try:
            values = json.loads(path.read_text())
            if not isinstance(values, dict):
                raise ValueError("Invalid draft format.")
            mode = values.get("Mode")
            if mode not in ("Automatic detection", "Manual configuration"):
                raise ValueError("Invalid saved mode.")
            if any(not isinstance(values.get(name), str) for name in self.config_fields):
                raise ValueError("Missing or invalid saved fields.")
            self.config_mode.setCurrentText(mode)
            for name, field in self.config_fields.items():
                field.setText(values[name])
            self.config_mode_changed()
            self.config_status.setText("Saved draft restored. Detect again to verify current network settings. No firewall changes made.")
        except FileNotFoundError:
            pass
        except (OSError, ValueError) as exc:
            self.config_status.setText("Draft could not be loaded: " + str(exc))

    def config_mode_changed(self):
        manual = self.config_mode.currentIndex() == 1
        for name, field in self.config_fields.items():
            field.setReadOnly(not manual or name == "Protocol")

    def detect_configuration(self):
        profile = self.profile_box.currentText()
        values = {name: "" for name in self.config_fields}
        values.update({"Profile": profile, "Protocol": "UDP"})
        self.config_detect_button.setEnabled(False)
        self.config_save_button.setEnabled(False)
        self.config_mode.setEnabled(False)
        for field in self.config_fields.values():
            field.setReadOnly(True)
        self.config_status.setText("Detecting network settings; administrator approval may be requested for WireGuard endpoint inspection.")
        def worker():
            try:
                result, detail = self.collect_configuration(profile, values)
            except Exception as exc:
                result, detail = values, str(exc)
            self.signals.config_result.emit(result, detail)
        try:
            self.executor.submit(worker)
        except RuntimeError:
            self.apply_configuration_detection(values, "Application is shutting down.")

    def collect_configuration(self, profile, values):
        import re
        detail = ""
        ok, device, _, _ = get_status(profile)
        if ok:
            values["Tunnel interface"] = device
        else:
            success, out, _ = run_command(["nmcli", "-g", "connection.interface-name", "connection", "show", profile], timeout=3)
            if success and out != "--":
                values["Tunnel interface"] = out
        success, out, _ = run_command(["ip", "-j", "-4", "route", "show", "table", "main", "default"], timeout=3)
        if success:
            try:
                routes = [r for r in json.loads(out) if r.get("dev") and r.get("dev") != values["Tunnel interface"] and r.get("gateway")]
                routes.sort(key=lambda r: r.get("metric", 0))
                if routes and (len(routes) == 1 or routes[0].get("metric", 0) < routes[1].get("metric", 0)):
                    values["Physical interface"] = routes[0]["dev"]
                    values["Gateway"] = routes[0]["gateway"]
            except (ValueError, TypeError, KeyError):
                pass
        # Read endpoints only, never private keys or full WireGuard configuration.
        if ok and device and re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", device) and not device.startswith("-"):
            command = ["wg", "show", device, "endpoints"]
            success, out, error = run_command(command, timeout=3)
            if not success:
                pkexec = shutil.which("pkexec")
                wg = shutil.which("wg")
                if pkexec and wg:
                    success, out, error = run_command([pkexec, wg, "show", device, "endpoints"], timeout=90)
                else:
                    error = "pkexec or wg unavailable."
            lines = out.splitlines() if success else []
            if len(lines) == 1 and len(lines[0].split()) == 2:
                try:
                    host, port = lines[0].split()[1].rsplit(":", 1)
                    address = str(ipaddress.ip_address(host.strip("[]")))
                    if not 1 <= int(port) <= 65535:
                        raise ValueError("Invalid port")
                    values["Endpoint"] = address
                    values["Port"] = str(int(port))
                except ValueError:
                    detail = "Peer has no valid numeric endpoint."
            else:
                detail = "Endpoint inspection failed or was cancelled." if not success else "Expected exactly one WireGuard peer."
        else:
            detail = "Connect the selected WireGuard profile before detecting its endpoint."
        return values, detail

    def apply_configuration_detection(self, values, detail):
        if self.quitting:
            return
        self.config_detect_button.setEnabled(True)
        self.config_save_button.setEnabled(True)
        self.config_mode.setEnabled(True)
        self.config_mode_changed()
        if values["Profile"] != self.profile_box.currentText():
            self.config_status.setText("VPN profile changed during detection. Detect again.")
            return
        for name, value in values.items():
            self.config_fields[name].setText(value)
        missing = [name for name, value in values.items() if not value]
        self.config_status.setText(("Detection incomplete: " + ", ".join(missing) + ". " + detail + " Use manual mode or retry." ) if missing else "Detected configuration. Review before saving. No firewall changes made.")

    def save_configuration_draft(self):
        import re
        values = {name: field.text().strip() for name, field in self.config_fields.items()}
        try:
            if values["Profile"] not in get_profiles():
                raise ValueError("Select an installed WireGuard profile.")
            for name in ("Physical interface", "Tunnel interface"):
                if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", values[name]):
                    raise ValueError("Invalid " + name)
            if values["Physical interface"] == values["Tunnel interface"]:
                raise ValueError("Physical and tunnel interfaces must differ.")
            ipaddress.ip_address(values["Endpoint"])
            ipaddress.IPv4Address(values["Gateway"])
            if not 1 <= int(values["Port"]) <= 65535:
                raise ValueError("Invalid port.")
            values["Protocol"] = "UDP"
            values["Mode"] = self.config_mode.currentText()
            path = BASE_DIR / "Aegis_Configuration_Draft.json"
            path.write_text(json.dumps(values, indent=2) + "\n")
            self.config_status.setText("Draft saved: " + str(path) + ". Not applied to firewall or VPN.")
        except (ValueError, OSError) as exc:
            self.config_status.setText("Draft not saved: " + str(exc))

    def build_security_tab(self):

        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(14, 14, 14, 14)
        layout.setSpacing(12)

        heading = QLabel("SECURITY OVERVIEW")
        heading.setStyleSheet(
            f"color: {CYAN}; font-size: 20px; font-weight: bold;"
        )
        layout.addWidget(heading)

        intro = QLabel(
            "Read-only protection diagnostics. "
            "Privileged firewall inspection requires your explicit approval."
        )
        intro.setWordWrap(True)
        intro.setStyleSheet(f"color: {MUTED}; font-size: 11px;")
        layout.addWidget(intro)

        panel = TerminalPanel("SECURITY_DIAGNOSTICS")
        self.security_rows = {}

        checks = [
            ("VPN TUNNEL", "Checking..."),
            ("IPv4 ROUTE", "Checking..."),
            ("IPv6 ROUTE", "Checking..."),
            ("LOCAL IPv6", "Checking..."),
            ("FIREWALL", "PRIVILEGED SCAN REQUIRED"),
            ("DNS CONFIGURATION", "Not tested")
        ]

        grid = QGridLayout()
        grid.setHorizontalSpacing(18)
        grid.setVerticalSpacing(13)
        grid.setColumnStretch(1, 1)

        for row, (name, initial) in enumerate(checks):
            label = QLabel(name)
            label.setStyleSheet(f"color: {MUTED}; font-size: 11px;")

            value = QLabel(initial)
            value.setWordWrap(True)
            value.setTextInteractionFlags(
                Qt.TextInteractionFlag.TextSelectableByMouse
            )
            value.setStyleSheet(f"color: {YELLOW}; font-size: 12px;")

            grid.addWidget(label, row, 0)
            grid.addWidget(value, row, 1)
            self.security_rows[name] = value

        panel.body.addLayout(grid)
        layout.addWidget(panel)

        note_panel = TerminalPanel("PROTECTION_NOTES")
        note = QLabel(
            "DNS leak testing is not yet implemented. "
            "Privileged scans are read-only. The optional UFW wizard configures basic host "
            "protection (deny incoming, allow outgoing) and preserves existing UFW rules. "
            "It is NOT a VPN kill switch and does not prevent traffic leaving outside the VPN."
        )
        note.setWordWrap(True)
        note.setStyleSheet(f"color: {MUTED}; font-size: 11px;")
        note_panel.body.addWidget(note)
        layout.addWidget(note_panel)

        controls = QHBoxLayout()

        self.security_refresh_button = QPushButton(
            "REFRESH BASIC CHECKS"
        )
        self.security_refresh_button.clicked.connect(
            self.refresh_security_checks
        )
        controls.addWidget(self.security_refresh_button)

        self.security_privileged_button = QPushButton(
            "PRIVILEGED SECURITY SCAN"
        )
        self.security_privileged_button.setToolTip(
            "Requests administrator authentication for read-only firewall inspection."
        )
        self.security_privileged_button.clicked.connect(
            self.run_privileged_security_scan
        )
        controls.addWidget(self.security_privileged_button)
        controls.addStretch()

        layout.addLayout(controls)

        firewall_controls = QHBoxLayout()
        self.firewall_setup_button = QPushButton(
            "INSTALL / ENABLE BASIC FIREWALL"
        )
        self.firewall_setup_button.setToolTip(
            "Optional: install UFW if needed, deny unsolicited incoming traffic, "
            "allow outgoing traffic, and enable UFW. Does not create a VPN kill switch."
        )
        self.firewall_setup_button.clicked.connect(
            self.confirm_firewall_setup
        )
        firewall_controls.addWidget(self.firewall_setup_button)

        self.firewall_disable_button = QPushButton(
            "EMERGENCY: DISABLE UFW"
        )
        self.firewall_disable_button.setToolTip(
            "Emergency recovery: disables UFW without deleting its saved rules."
        )
        self.firewall_disable_button.clicked.connect(
            self.confirm_firewall_disable
        )
        firewall_controls.addWidget(self.firewall_disable_button)
        layout.addLayout(firewall_controls)

        self.firewall_action_status = QLabel(
            "Firewall configuration unchanged. Setup requires your explicit approval."
        )
        self.firewall_action_status.setWordWrap(True)
        self.firewall_action_status.setStyleSheet(
            f"color: {MUTED}; font-size: 11px;"
        )
        layout.addWidget(self.firewall_action_status)

        killswitch_title = QLabel("VPN KILL SWITCH")
        killswitch_title.setStyleSheet(
            f"color: {CYAN}; font-size: 15px; font-weight: bold;"
        )
        layout.addWidget(killswitch_title)

        killswitch_note = QLabel(
            "Blocks direct Wi-Fi internet egress when the VPN tunnel is unavailable. "
            "Allows the validated WireGuard endpoint, tunnel traffic and DHCP renewal to the saved gateway. "
            "Existing protection is retained across application restarts."
        )
        killswitch_note.setWordWrap(True)
        killswitch_note.setStyleSheet(f"color: {MUTED}; font-size: 11px;")
        layout.addWidget(killswitch_note)

        killswitch_controls = QHBoxLayout()
        self.killswitch_enable_button = QPushButton("ENABLE VPN KILL SWITCH")
        self.killswitch_enable_button.clicked.connect(
            self.confirm_killswitch_enable
        )
        killswitch_controls.addWidget(self.killswitch_enable_button)

        self.killswitch_disable_button = QPushButton("DISABLE / RESTORE")
        self.killswitch_disable_button.clicked.connect(
            self.confirm_killswitch_disable
        )
        killswitch_controls.addWidget(self.killswitch_disable_button)
        layout.addLayout(killswitch_controls)

        self.killswitch_status = QLabel("KILL SWITCH: STATE NOT VERIFIED")
        self.killswitch_status.setStyleSheet(
            f"color: {YELLOW}; font-size: 12px; font-weight: bold;"
        )
        layout.addWidget(self.killswitch_status)

        layout.addStretch()

        self.tabs.addTab(page, "SECURITY")

        self.security_timer = QTimer(self)
        self.security_timer.timeout.connect(
            self.refresh_security_checks
        )
        self.security_timer.start(15000)

        self.refresh_security_checks()

    def confirm_firewall_setup(self):
        if self.quitting or self.security_pending:
            return

        if "SSH_CONNECTION" in __import__("os").environ:
            QMessageBox.warning(
                self,
                "Remote session detected",
                "Firewall setup was blocked because this application appears to be running "
                "inside an SSH session. Configure firewall access carefully from a local session."
            )
            return

        answer = QMessageBox.warning(
            self,
            "Enable basic host firewall?",
            "This will install UFW if it is missing, set the default incoming policy to DENY, "
            "set outgoing policy to ALLOW, and enable UFW. Existing UFW rules will not be reset.\n\n"
            "IMPORTANT: This is NOT a VPN kill switch. If ProtonVPN disconnects, ordinary "
            "outgoing traffic may still use your normal connection.\n\n"
            "Continue?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self.run_firewall_action("setup")

    def confirm_firewall_disable(self):
        if self.quitting or self.security_pending:
            return

        answer = QMessageBox.warning(
            self,
            "Emergency firewall disable",
            "This will disable UFW immediately. Saved UFW rules will remain on disk, "
            "but incoming traffic will no longer be filtered by UFW.\n\n"
            "Continue?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self.run_firewall_action("disable")

    def run_firewall_action(self, action):
        if self.quitting:
            return

        pkexec_path = shutil.which("pkexec")
        if not pkexec_path:
            self.firewall_action_status.setText(
                "ERROR: pkexec is not installed. No firewall changes were made."
            )
            self.firewall_action_status.setStyleSheet(
                f"color: {RED}; font-size: 11px;"
            )
            return

        self.firewall_setup_button.setEnabled(False)
        self.firewall_disable_button.setEnabled(False)
        self.firewall_action_status.setText(
            "Waiting for administrator approval..."
        )
        self.firewall_action_status.setStyleSheet(
            f"color: {YELLOW}; font-size: 11px;"
        )

        script = UFW_SETUP_SCRIPT if action == "setup" else UFW_DISABLE_SCRIPT

        def worker():
            try:
                ok, output, error = run_command(
                    [pkexec_path, sys.executable, "-c", script],
                    timeout=360 if action == "setup" else 60
                )
                message = output or error or (
                    "Firewall operation completed." if ok else "Firewall operation failed."
                )
                self.signals.firewall_action.emit(ok, message)
            except Exception as exc:
                self.signals.firewall_action.emit(False, str(exc))

        try:
            self.executor.submit(worker)
        except RuntimeError:
            self.firewall_setup_button.setEnabled(True)
            self.firewall_disable_button.setEnabled(True)
            self.firewall_action_status.setText(
                "ERROR: application is shutting down; no operation started."
            )

    def firewall_action_finished(self, success, message):
        if self.quitting:
            return

        self.firewall_setup_button.setEnabled(True)
        self.firewall_disable_button.setEnabled(True)

        self.firewall_action_status.setText(
            ("> " if success else "ERROR: ") + message[:900]
        )
        self.firewall_action_status.setStyleSheet(
            f"color: {GREEN if success else RED}; font-size: 11px;"
        )

        # Re-run the read-only privileged inspection after a successful change.
        if success:
            self.run_privileged_security_scan()

    def confirm_killswitch_enable(self):
        if self.quitting:
            return
        answer = QMessageBox.warning(
            self,
            "Enable VPN kill switch?",
            "This changes UFW's default outgoing policy to DENY. It adds narrowly scoped "
            "exceptions for the saved and live-validated WireGuard endpoint, tunnel and DHCP renewal. "
            "Direct Wi-Fi internet and local LAN access will be blocked. Existing endpoint or gateway exceptions may be migrated while outgoing DENY remains active.\n\n"
            "Changes require your approval. Keep this application open "
            "and test VPN disconnect/reconnect. An emergency restore button is provided.\n\n"
            "Continue?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel
        )
        if answer == QMessageBox.StandardButton.Yes:
            self.run_killswitch_action("enable")

    def confirm_killswitch_disable(self):
        if self.quitting:
            return
        answer = QMessageBox.warning(
            self,
            "Disable VPN kill switch?",
            "This restores the UFW outgoing default that was recorded before Aegis enabled "
            "the kill switch and removes only Aegis-added rules. Direct internet access may "
            "resume outside the VPN.\n\nContinue?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel
        )
        if answer == QMessageBox.StandardButton.Yes:
            self.run_killswitch_action("disable")

    def run_killswitch_action(self, action):
        arguments = []
        if action == "enable":
            try:
                config = json.loads((BASE_DIR / "Aegis_Configuration_Draft.json").read_text())
                if config["Profile"] != self.profile_box.currentText():
                    raise ValueError("Saved profile differs from selected profile.")
                arguments = [json.dumps(config)]
            except (OSError, ValueError, KeyError, TypeError) as exc:
                self.killswitch_status.setText("Save a valid configuration first: " + str(exc))
                return
        pkexec_path = shutil.which("pkexec")
        if not pkexec_path:
            self.killswitch_status.setText("ERROR: pkexec not installed")
            self.killswitch_status.setStyleSheet(f"color: {RED};")
            return

        self.killswitch_enable_button.setEnabled(False)
        self.killswitch_disable_button.setEnabled(False)
        self.killswitch_status.setText("WAITING FOR ADMINISTRATOR APPROVAL...")
        self.killswitch_status.setStyleSheet(f"color: {YELLOW};")

        script = (
            KILLSWITCH_ENABLE_SCRIPT if action == "enable"
            else KILLSWITCH_DISABLE_SCRIPT
        )

        def worker():
            try:
                ok, output, error = run_command(
                    [pkexec_path, sys.executable, "-c", script] + arguments,
                    timeout=120
                )
                message = output or error or (
                    "Operation completed." if ok else "Operation failed."
                )
                self.signals.killswitch_action.emit(ok, message)
            except Exception as exc:
                self.signals.killswitch_action.emit(False, str(exc))

        try:
            self.executor.submit(worker)
        except RuntimeError:
            self.killswitch_enable_button.setEnabled(True)
            self.killswitch_disable_button.setEnabled(True)
            self.killswitch_status.setText("ERROR: application is shutting down")

    def killswitch_action_finished(self, success, message):
        self.killswitch_enable_button.setEnabled(True)
        self.killswitch_disable_button.setEnabled(True)
        self.killswitch_status.setText(
            ("KILL SWITCH OPERATION COMPLETE: " if success else "KILL SWITCH ERROR: ")
            + message[:700]
        )
        self.killswitch_status.setStyleSheet(
            f"color: {GREEN if success else RED}; font-size: 11px;"
        )
        if success:
            self.run_privileged_security_scan()

    def set_security_value(self, key, value, color=YELLOW):

        label = self.security_rows.get(key)
        if label is not None:
            label.setText(value)
            label.setStyleSheet(
                f"color: {color}; font-size: 12px;"
            )

    def run_privileged_security_scan(self):

        if self.quitting or self.security_pending:
            return

        self.security_privileged_scan = True
        self.refresh_security_checks()

    def refresh_security_checks(self):

        if self.quitting or self.security_pending:
            return

        self.security_pending = True
        self.security_refresh_button.setEnabled(False)
        self.security_privileged_button.setEnabled(False)
        privileged_scan = self.security_privileged_scan
        self.security_privileged_scan = False

        def worker():

            profile = self.profile_box.currentText()

            active_ok, active_output, active_error = run_command([
                "nmcli", "-t", "-f", "NAME,DEVICE",
                "connection", "show", "--active"
            ], timeout=5)

            tunnel_active = False
            tunnel_device = ""
            if active_ok and profile:
                for line in active_output.splitlines():
                    name, separator, device = line.rpartition(":")
                    if separator and name == profile and device:
                        tunnel_active = True
                        tunnel_device = device
                        break

            route4 = get_route(4)
            route6 = get_route(6)

            ipv6_disabled = False
            try:
                ipv6_disabled = (
                    Path("/proc/sys/net/ipv6/conf/wlan0/disable_ipv6")
                    .read_text(encoding="ascii").strip() == "1"
                )
            except OSError:
                pass

            # Firewall inspection is deliberately split into a basic, unprivileged
            # refresh and an explicitly user-requested privileged read-only scan.
            # pkexec is invoked once so the user authenticates only once.
            if privileged_scan:
                pkexec_path = shutil.which("pkexec")
                if not pkexec_path:
                    firewall = "PRIVILEGED SCAN UNAVAILABLE — pkexec not installed"
                    firewall_level = "unknown"
                else:
                    scan_ok, scan_output, scan_error = run_command(
                        [pkexec_path, sys.executable, "-c", PRIVILEGED_SCAN_SCRIPT],
                        timeout=45
                    )
                    if not scan_ok:
                        detail = (scan_error or scan_output or "Authentication cancelled or scan failed")
                        firewall = "PRIVILEGED SCAN FAILED — " + detail[:110]
                        firewall_level = "unknown"
                    else:
                        try:
                            scan = json.loads(scan_output)
                            ufw_data = scan.get("ufw", {})
                            ip4_data = scan.get("ipv4", {})
                            ip6_data = scan.get("ipv6", {})
                            nft_data = scan.get("nft", {})

                            ufw_text = ufw_data.get("stdout", "")
                            ip4_text = ip4_data.get("stdout", "")
                            ip6_text = ip6_data.get("stdout", "")
                            nft_text = nft_data.get("stdout", "")

                            if ufw_data.get("ok") and ufw_text.lower().startswith("status: active"):
                                firewall = "UFW ACTIVE — administrator scan"
                                firewall_level = "protected"
                            else:
                                def input_chain_state(data):
                                    if not data.get("ok"):
                                        return "unknown"
                                    output = data.get("stdout", "")
                                    lines = [line.strip() for line in output.splitlines() if line.strip()]
                                    policy = next((line for line in lines if line.startswith("-P INPUT ")), None)
                                    rules = [line for line in lines if line.startswith("-A INPUT ")]
                                    if policy == "-P INPUT DROP":
                                        return "filtered"
                                    if policy == "-P INPUT ACCEPT" and not rules:
                                        return "open"
                                    if rules:
                                        return "rules"
                                    return "unknown"

                                ip4_state = input_chain_state(ip4_data)
                                ip6_state = input_chain_state(ip6_data)
                                nft_input_lines = [
                                    line.strip() for line in nft_text.splitlines()
                                    if "hook input" in line
                                ] if nft_data.get("ok") else []
                                nft_input_drop = any("policy drop" in line for line in nft_input_lines)
                                nft_input_accept = bool(nft_input_lines) and all(
                                    "policy accept" in line for line in nft_input_lines
                                )

                                if nft_input_drop:
                                    firewall = "NFTABLES INPUT DROP POLICY DETECTED"
                                    firewall_level = "protected"
                                elif ip4_state == "open" and ip6_state == "open" and (not nft_input_lines or nft_input_accept):
                                    firewall = "NO HOST INPUT FIREWALL — IPv4/IPv6 INPUT ACCEPT"
                                    firewall_level = "unprotected"
                                elif "unknown" in (ip4_state, ip6_state):
                                    firewall = "HOST FIREWALL STATUS UNKNOWN — incomplete privileged results"
                                    firewall_level = "unknown"
                                elif "rules" in (ip4_state, ip6_state) or "filtered" in (ip4_state, ip6_state):
                                    firewall = "INPUT FILTER RULES DETECTED — REVIEW REQUIRED"
                                    firewall_level = "review"
                                else:
                                    firewall = "HOST FIREWALL STATUS UNKNOWN"
                                    firewall_level = "unknown"

                                if not ufw_data.get("ok") and "not found" in ufw_data.get("stderr", "").lower():
                                    firewall = "UFW absent; " + firewall
                        except (ValueError, TypeError, AttributeError) as exc:
                            firewall = "PRIVILEGED SCAN RESULT INVALID — " + str(exc)[:90]
                            firewall_level = "unknown"
            else:
                # Keep the last privileged result visible during routine refreshes.
                # Basic checks must not overwrite an administrator-verified result.
                firewall = None
                firewall_level = None

            # resolvectl is not guaranteed to be installed/running on Kali.
            # Fall back to NetworkManager DNS information and resolv.conf.
            dns_ok, dns_output, dns_error = run_command(
                ["resolvectl", "status"], timeout=5
            )

            if dns_ok and dns_output.strip():
                dns_status = "systemd-resolved configuration readable; leak test not run"
            else:
                nm_dns_ok, nm_dns_output, nm_dns_error = run_command(
                    ["nmcli", "-t", "-f", "IP4.DNS,IP6.DNS", "device", "show"],
                    timeout=5
                )

                resolv_conf = ""
                try:
                    resolv_conf = Path("/etc/resolv.conf").read_text(
                        encoding="utf-8", errors="replace"
                    )
                except OSError:
                    pass

                dns_servers = []
                if nm_dns_ok:
                    dns_servers.extend(
                        line.split(":", 1)[1].strip()
                        for line in nm_dns_output.splitlines()
                        if ":" in line and line.split(":", 1)[1].strip()
                    )

                if not dns_servers:
                    dns_servers.extend(
                        line.split()[1]
                        for line in resolv_conf.splitlines()
                        if line.strip().startswith("nameserver ") and len(line.split()) >= 2
                    )

                if dns_servers:
                    dns_status = (
                        "Resolver(s): " + ", ".join(dict.fromkeys(dns_servers))
                        + " — leak test not run"
                    )
                else:
                    dns_status = "DNS resolver could not be identified; leak test not run"

            result = {
                "vpn": tunnel_active,
                "tunnel_device": tunnel_device,
                "route4": route4,
                "route6": route6,
                "ipv6_disabled": ipv6_disabled,
                "firewall": firewall,
                "firewall_level": firewall_level,
                "dns": dns_status
            }

            self.signals.security.emit(result)

        try:
            self.executor.submit(worker)
        except RuntimeError:
            self.security_pending = False
            self.security_refresh_button.setEnabled(True)
            self.security_privileged_button.setEnabled(True)

    def apply_security_results(self, result):

        self.security_pending = False

        vpn = result["vpn"]
        self.set_security_value(
            "VPN TUNNEL",
            "CONNECTED" if vpn else "NOT CONNECTED",
            GREEN if vpn else RED
        )

        route4 = result["route4"]
        self.set_security_value(
            "IPv4 ROUTE",
            route4,
            GREEN if vpn and route4 == result.get("tunnel_device") else YELLOW
        )

        route6 = result["route6"]
        ipv6_disabled = result["ipv6_disabled"]

        if ipv6_disabled and route6 == "No route":
            ipv6_text = "BLOCKED LOCALLY — wlan0 IPv6 disabled"
            ipv6_color = GREEN
        elif route6 == "No route":
            ipv6_text = "No IPv6 route detected"
            ipv6_color = GREEN
        else:
            ipv6_text = f"ROUTE VIA {route6}"
            ipv6_color = RED if route6 == "wlan0" else YELLOW

        self.set_security_value("IPv6 ROUTE", ipv6_text, ipv6_color)
        self.set_security_value(
            "LOCAL IPv6",
            "DISABLED ON wlan0" if ipv6_disabled else "ENABLED / NOT VERIFIED",
            GREEN if ipv6_disabled else YELLOW
        )

        firewall = result.get("firewall")
        if firewall is not None:
            firewall_level = result.get("firewall_level", "unknown")
            if firewall_level == "protected":
                firewall_color = GREEN
            elif firewall_level == "unprotected":
                firewall_color = RED
            elif firewall_level == "review":
                firewall_color = YELLOW
            else:
                firewall_color = YELLOW
            self.set_security_value("FIREWALL", firewall, firewall_color)
        self.set_security_value(
            "DNS CONFIGURATION",
            result["dns"],
            YELLOW
        )
        self.security_refresh_button.setEnabled(True)
        self.security_privileged_button.setEnabled(True)

    # ==============================================
    # SYSTEM TRAY
    # ==============================================

    def build_tray(self):

        self.tray = None

        if not QSystemTrayIcon.isSystemTrayAvailable():

            self.tray_button.setEnabled(False)
            return

        self.tray = QSystemTrayIcon(
            create_icon(),
            self
        )

        self.tray.setToolTip(APP_NAME)

        menu = QMenu(self)

        menu.addAction(
            "Open BlueCore Aegis",
            self.show_window
        )

        menu.addSeparator()

        self.tray_connect = menu.addAction(
            "Connect",
            lambda: self.change_connection(True)
        )

        self.tray_disconnect = menu.addAction(
            "Disconnect",
            lambda: self.change_connection(False)
        )

        self.tray_connect.setEnabled(False)
        self.tray_disconnect.setEnabled(False)

        menu.addAction(
            "Refresh status",
            self.refresh_all
        )

        menu.addSeparator()

        menu.addAction(
            "Exit Aegis",
            self.quit_application
        )

        self.tray.setContextMenu(menu)

        self.tray.activated.connect(
            self.tray_activated
        )

        self.tray.show()

    def tray_activated(self, reason):

        if reason in (
            QSystemTrayIcon.ActivationReason.Trigger,
            QSystemTrayIcon.ActivationReason.DoubleClick
        ):

            self.show_window()

    def show_window(self):

        self.showNormal()
        self.raise_()
        self.activateWindow()

    def hide_to_tray(self):

        if self.tray is not None:
            self.hide()

    def update_controls(self):

        available = bool(
            self.profile_box.currentText()
        )

        can_connect = (
            available
            and not self.busy
            and self.connected is False
        )

        can_disconnect = (
            available
            and not self.busy
            and self.connected is True
        )

        self.connect_button.setEnabled(can_connect)
        self.disconnect_button.setEnabled(can_disconnect)

        if self.tray is not None:

            self.tray_connect.setEnabled(can_connect)
            self.tray_disconnect.setEnabled(can_disconnect)

    # ==============================================
    # HISTORY
    # ==============================================

    def log_event(self, message):

        timestamp = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        line = f"[{timestamp}] {message}"

        try:

            with HISTORY_FILE.open(
                "a", encoding="utf-8"
            ) as file:

                file.write(line + "\n")

        except OSError:
            pass

    def show_history(self):

        dialog = QDialog(self)

        dialog.setWindowTitle(
            "BlueCore Aegis - Connection History"
        )

        dialog.resize(700, 420)

        layout = QVBoxLayout(dialog)

        viewer = QPlainTextEdit()
        viewer.setReadOnly(True)

        try:

            with HISTORY_FILE.open(
                "r", encoding="utf-8"
            ) as file:

                lines = deque(file, maxlen=500)

            viewer.setPlainText(
                "".join(lines)
            )

        except OSError:

            viewer.setPlainText(
                "No connection history available."
            )

        viewer.moveCursor(
            viewer.textCursor().MoveOperation.End
        )

        layout.addWidget(viewer)

        close_button = QPushButton("CLOSE")
        close_button.clicked.connect(dialog.accept)

        layout.addWidget(close_button)

        dialog.exec()

    # ==============================================
    # VPN PROFILES
    # ==============================================

    def load_profiles(self):

        profiles = get_profiles()

        self.profile_box.blockSignals(True)
        self.profile_box.clear()
        self.profile_box.addItems(profiles)

        active_ok, active_out, _ = run_command(["nmcli", "-t", "--escape", "no", "-f", "NAME,TYPE,DEVICE", "connection", "show", "--active"])
        active_profiles = [name for name in profiles if any(line.startswith(name + ":wireguard:") for line in active_out.splitlines())] if active_ok else []
        preferred = active_profiles[0] if len(active_profiles) == 1 else DEFAULT_PROFILE
        if not active_profiles:
            try:
                preferred = json.loads((BASE_DIR / "Aegis_Configuration_Draft.json").read_text()).get("Profile", preferred)
            except (OSError, ValueError, AttributeError):
                pass
        if preferred in profiles:
            self.profile_box.setCurrentText(preferred)

        self.profile_box.blockSignals(False)

        if not profiles:

            self.message.setText(
                "> No WireGuard profiles found."
            )

    def profile_changed(self):

        self.connected = None
        self.device = ""
        self.desired_connected = False

        self.session_start = None

        self.reset_traffic()

        self.shield.set_status(None)

        self.status_label.setText("CHECKING...")

        self.status_label.setStyleSheet(
            f"color: {MUTED};"
            "font-size: 23px;"
            "font-weight: bold;"
        )

        self.status_description.setText(
            "Checking selected profile"
        )

        self.values["Interface"].setText("--")
        self.values["Received"].setText("0 B")
        self.values["Transmitted"].setText("0 B")

        self.invalidate_ip()
        self.update_controls()
        self.refresh_status()
        self.refresh_ip()

    # ==============================================
    # TRAFFIC MONITORING
    # ==============================================

    def reset_traffic(self):

        self.previous_rx = None
        self.previous_tx = None
        self.previous_sample_time = None

        self.graph.reset()

        self.download_label.setText(
            "DOWNLOAD  0 B/s"
        )

        self.upload_label.setText(
            "UPLOAD  0 B/s"
        )

    def update_traffic(self, received, sent):

        if received is None or sent is None:

            self.previous_rx = None
            self.previous_tx = None
            self.previous_sample_time = None

            self.download_label.setText(
                "DOWNLOAD  --"
            )

            self.upload_label.setText(
                "UPLOAD  --"
            )

            return

        now = time.monotonic()

        download_speed = 0.0
        upload_speed = 0.0

        if (
            self.previous_sample_time is not None
            and self.previous_rx is not None
            and self.previous_tx is not None
        ):

            elapsed = (
                now - self.previous_sample_time
            )

            if elapsed > 0:

                download_speed = max(
                    0,
                    received - self.previous_rx
                ) / elapsed

                upload_speed = max(
                    0,
                    sent - self.previous_tx
                ) / elapsed

        self.previous_rx = received
        self.previous_tx = sent
        self.previous_sample_time = now

        self.download_label.setText(
            f"DOWNLOAD  {format_bytes(download_speed)}/s"
        )

        self.upload_label.setText(
            f"UPLOAD  {format_bytes(upload_speed)}/s"
        )

        self.graph.add_sample(
            download_speed,
            upload_speed
        )

    # ==============================================
    # SESSION TIMER
    # ==============================================

    def update_session(self):

        if (
            self.connected is True
            and self.session_start is not None
        ):

            elapsed = (
                time.monotonic() - self.session_start
            )

        else:
            elapsed = 0

        self.session_label.setText(
            f"OBSERVED SESSION  {format_duration(elapsed)}"
        )

    # ==============================================
    # STATUS MONITORING
    # ==============================================

    def refresh_status(self):

        profile = self.profile_box.currentText()

        if (
            self.quitting
            or self.busy
            or self.status_pending
            or not profile
        ):
            return

        self.status_pending = True

        def worker():

            result = get_status(profile)

            self.signals.status.emit(
                profile,
                result
            )

        self.executor.submit(worker)

    def update_status(self, profile, result):

        self.status_pending = False

        if self.quitting:
            return

        if profile != self.profile_box.currentText():

            self.refresh_status()
            return

        if self.busy:
            return

        connected, device, received, sent = result

        previous = self.connected
        previous_device = self.device

        self.connected = connected
        self.device = device

        if connected is True:

            color = GREEN
            status = "TUNNEL ESTABLISHED"

            description = (
                "WireGuard interface active"
            )

            if (
                previous is not True
                or previous_device != device
            ):

                self.session_start = time.monotonic()

                self.reset_traffic()

                self.desired_connected = True

                self.log_event(
                    f"Connected: {profile}"
                )

            self.update_traffic(received, sent)

        elif connected is False:

            color = RED
            status = "SELECTED TUNNEL OFFLINE"

            description = (
                "Selected tunnel disconnected"
            )

            self.session_start = None

            if previous is True:

                self.reset_traffic()

                self.log_event(
                    f"Disconnected: {profile}"
                )

        else:

            color = YELLOW
            status = "STATUS UNKNOWN"

            description = (
                "Unable to query NetworkManager"
            )

            self.previous_sample_time = None

        self.status_label.setText(status)

        self.status_label.setStyleSheet(
            f"color: {color};"
            "font-size: 23px;"
            "font-weight: bold;"
        )

        self.status_description.setText(description)

        self.shield.set_status(connected)

        self.values["Interface"].setText(
            device or "--"
        )

        self.values["Received"].setText(
            format_bytes(received)
        )

        self.values["Transmitted"].setText(
            format_bytes(sent)
        )

        self.update_session()
        self.update_controls()

        if self.tray is not None:

            self.tray.setToolTip(
                f"{APP_NAME}\n{status}\n{profile}"
            )

        if (
            previous != connected
            or previous_device != device
        ):

            self.invalidate_ip()
            self.refresh_ip()

        self.check_auto_reconnect()

    # ==============================================
    # IP AND ROUTE MONITORING
    # ==============================================

    def invalidate_ip(self):

        self.ip_generation += 1

        self.values["Public IPv4"].setText(
            "Checking..."
        )

        self.values["Public IPv6"].setText(
            "Checking..."
        )

        self.values["IPv4 route"].setText("--")
        self.values["IPv6 route"].setText("--")

        self.route_warning.setText(
            "Route diagnostics pending"
        )

        self.route_warning.setStyleSheet(
            f"color: {MUTED}; font-size: 11px;"
        )

    def refresh_ip(self):

        if self.quitting or self.busy:
            return

        if self.ip_pending:

            self.ip_refresh_requested = True
            return

        self.ip_pending = True
        self.ip_refresh_requested = False

        generation = self.ip_generation

        def worker():

            result = get_network_details()

            self.signals.ip.emit(
                generation,
                result
            )

        self.executor.submit(worker)

    def update_ip(self, generation, result):

        self.ip_pending = False

        if self.quitting:
            return

        if generation != self.ip_generation:

            self.refresh_ip()
            return

        ipv4, ipv6, route4, route6 = result

        self.values["Public IPv4"].setText(ipv4)
        self.values["Public IPv6"].setText(ipv6)

        self.values["IPv4 route"].setText(route4)
        self.values["IPv6 route"].setText(route6)

        if self.connected is True:

            warnings = []

            if route4 != self.device:

                warnings.append(
                    "IPv4 route outside selected tunnel"
                )

            if (
                route6 != self.device
                and route6 != "No route"
            ):

                warnings.append(
                    "IPv6 route outside selected tunnel"
                )

            if warnings:

                message = "WARNING: " + " | ".join(
                    warnings
                )

                color = YELLOW

            elif ipv4 == "Unavailable":

                message = (
                    "Tunnel active; public IPv4 "
                    "could not be verified"
                )

                color = YELLOW

            else:

                message = (
                    "Checked routes use tunnel or "
                    "have no route; DNS not tested"
                )

                color = GREEN

        elif self.connected is False:

            message = (
                "Selected profile inactive; IPv4 route: " + route4 + ". Verify active tunnel."
            )

            color = YELLOW

        else:

            message = (
                "Tunnel routing not verified"
            )

            color = YELLOW

        self.route_warning.setText(message)

        self.route_warning.setStyleSheet(
            f"color: {color}; font-size: 11px;"
        )

        if self.ip_refresh_requested:

            self.refresh_ip()

    def refresh_all(self):

        self.refresh_status()
        self.refresh_ip()
        self.refresh_security_checks()

    # ==============================================
    # AUTOMATIC RECONNECTION
    # ==============================================

    def reconnect_changed(self, enabled):

        if enabled:

            self.desired_connected = (
                self.connected is True
            )

            self.message.setText(
                "> Automatic reconnection enabled"
            )

        else:

            self.message.setText(
                "> Automatic reconnection disabled"
            )

    def check_auto_reconnect(self):

        if (
            not self.auto_reconnect.isChecked()
            or not self.desired_connected
            or self.connected is not False
            or self.busy
        ):
            return

        now = time.monotonic()

        if (
            now - self.last_reconnect
            < RECONNECT_DELAY
        ):
            return

        self.last_reconnect = now

        self.log_event(
            "Automatic reconnection requested"
        )

        self.change_connection(True)

    # ==============================================
    # CONNECT / DISCONNECT
    # ==============================================

    def protected_switch(self):
        if self.busy or self.quitting or not self.killswitch_enable_button.isEnabled() or not self.killswitch_disable_button.isEnabled():
            return
        target = self.profile_box.currentText()
        if QMessageBox.question(self, "Protected switch", "Switch to " + target + " with outgoing DENY retained? The current autoconnect preference will transfer to the new profile.") != QMessageBox.StandardButton.Yes:
            return
        self.busy = True
        self.profile_box.setEnabled(False)
        self.tabs.setTabEnabled(1, False)
        self.tabs.setTabEnabled(2, False)
        self.switch_button.setEnabled(False)
        self.update_controls()
        self.message.setText("> Protected switching; administrator approval required...")
        def worker():
            ok, out, err = run_command(["pkexec", sys.executable, "-c", PROTECTED_SWITCH_SCRIPT, target], timeout=900)
            self.signals.switch_result.emit(ok, out or err)
        self.executor.submit(worker)

    def switch_finished(self, ok, detail):
        self.busy = False
        self.tabs.setTabEnabled(1, True)
        self.tabs.setTabEnabled(2, True)
        self.switch_button.setEnabled(True)
        self.auto_reconnect.setChecked(False)
        self.desired_connected = False
        if ok:
            try:
                payload = json.loads(detail)
                values = payload["configuration"]
                values["Mode"] = self.config_mode.currentText()
                for name, field in self.config_fields.items():
                    field.setText(values[name])
                path = BASE_DIR / "Aegis_Configuration_Draft.json"
                temporary = path.with_suffix(".tmp")
                temporary.write_text(json.dumps(values, indent=2) + "\n")
                temporary.replace(path)
                self.config_status.setText("Active configuration synchronized and saved.")
                detail = payload["message"]
                self.killswitch_status.setText("KILL SWITCH: outgoing DENY verified by protected switch.")
                self.killswitch_status.setStyleSheet(f"color: {GREEN};")
            except (ValueError, KeyError, OSError) as exc:
                detail = "Switch completed; configuration synchronization failed: " + str(exc)
                self.config_status.setText(detail)
        else:
            self.config_status.setText("Switch not completed; verify active configuration before saving.")
        self.action_finished(ok, detail)
        self.refresh_security_checks()

    def change_connection(self, connect):

        if self.busy or self.quitting:
            return

        profile = self.profile_box.currentText()

        if not profile:
            return

        if connect and self.connected is not False:
            return

        if not connect and self.connected is not True:
            return

        self.desired_connected = connect
        self.busy = True

        self.invalidate_ip()

        self.profile_box.setEnabled(False)

        self.update_controls()

        action = "up" if connect else "down"

        self.status_label.setText(
            "CONNECTING..." if connect
            else "DISCONNECTING..."
        )

        self.status_label.setStyleSheet(
            f"color: {YELLOW};"
            "font-size: 23px;"
            "font-weight: bold;"
        )

        self.shield.set_status(None)

        self.message.setText(
            "> Executing NetworkManager command..."
        )

        self.log_event(
            f"Requested {action}: {profile}"
        )

        def worker():

            if connect:
                ok, active, err = run_command(["nmcli", "-t", "--escape", "no", "-f", "NAME,TYPE,DEVICE", "connection", "show", "--active"])
                if not ok or any(":wireguard:" in line and not line.startswith(profile + ":wireguard:") for line in active.splitlines()):
                    self.signals.action.emit(False, "Use PROTECTED SWITCH when another tunnel is active.")
                    return
            success, output, error = run_command([
                "nmcli", "--wait", "30",
                "connection", action, "id", profile
            ], timeout=40)

            message = (
                output or "Command completed."
                if success
                else error or "Command failed."
            )

            self.signals.action.emit(
                success,
                message
            )

        self.executor.submit(worker)

    def action_finished(self, success, message):

        self.busy = False

        if self.quitting:
            return

        self.profile_box.setEnabled(True)

        self.message.setText(
            "> " + message
        )

        color = GREEN if success else RED

        self.message.setStyleSheet(
            f"color: {color}; font-size: 11px;"
        )

        self.log_event(
            "Command successful"
            if success
            else "Command failed"
        )

        self.connected = None

        self.invalidate_ip()

        self.refresh_status()
        self.refresh_ip()

    # ==============================================
    # SHUTDOWN
    # ==============================================

    def quit_application(self):

        if self.quitting:
            return

        self.quitting = True

        self.status_timer.stop()
        self.ip_timer.stop()
        self.session_timer.stop()
        self.shield.timer.stop()
        if hasattr(self, "security_timer"):
            self.security_timer.stop()

        if self.tray is not None:
            self.tray.hide()

        self.executor.shutdown(
            wait=False,
            cancel_futures=True
        )

        QApplication.instance().quit()

    def closeEvent(self, event):

        self.quit_application()
        event.accept()


# ==================================================
# START APPLICATION
# ==================================================

if __name__ == "__main__":

    app = QApplication(sys.argv)

    app.setStyle("Fusion")
    app.setApplicationName(APP_NAME)
    app.setWindowIcon(create_icon())

    app.setFont(
        QFont(FONT_FAMILY, 10)
    )

    app.setQuitOnLastWindowClosed(False)

    window = VPNControlPanel()
    window.show()

    sys.exit(app.exec())
