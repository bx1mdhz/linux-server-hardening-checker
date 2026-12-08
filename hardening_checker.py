#!/usr/bin/env python3
"""Linux Server Hardening Checker — core checker module.

Defensive / legal only. Audits ONLY the local Linux machine you own or
have written permission to audit. All checks are local reads of config
files and log files — this tool never connects to, scans, or touches
another server. It contains no exploit code.

Two layers:
  * analyze_snapshot(snapshot) — pure, deterministic, offline. Takes a
    dict of already-parsed data (SSH config, firewall state, users, ...)
    and returns checks + a 0-100 score. Used by tests, the CLI and the UI.
  * collect_local_snapshot() — reads the real local files
    (/etc/ssh/sshd_config, /etc/passwd, /etc/group, /etc/login.defs,
    /var/log/auth.log, ...) on a Linux machine. Every read is guarded:
    a missing file or a denied permission reports "not available"
    instead of crashing.
"""
import json
import os
import re
import stat
import subprocess
from datetime import datetime
from pathlib import Path

# --- scoring weights (total = 100) ------------------------------------------
CHECKS = [
    ("ssh_root_login", "SSH root login disabled", 15),
    ("ssh_password_auth", "SSH password login disabled", 15),
    ("ssh_port", "SSH runs on a non-default port", 5),
    ("ssh_protocol", "SSH protocol 2 only", 5),
    ("firewall", "Firewall is active", 10),
    ("pending_updates", "System updates are up to date", 10),
    ("sudo_users", "Few users have sudo (admin) rights", 10),
    ("world_writable", "No world-writable files in key folders", 10),
    ("failed_logins", "No flood of failed logins", 10),
    ("password_policy", "Passwords expire in 90 days or less", 5),
    ("unattended_upgrades", "Automatic security updates are on", 5),
]
WEIGHTS = dict((cid, w) for cid, _title, w in CHECKS)

KEY_DIRS = ["/etc", "/usr/local/bin", "/opt", "/var/www", "/srv"]

FAILED_LOGIN_RE = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from "
    r"(\d+\.\d+\.\d+\.\d+)")
SSHD_KV_RE = re.compile(r"^\s*([A-Za-z]+)\s+(\S+)")


def _check(cid, status, points, detail, fix):
    """One check result. status: pass / warn / fail / na."""
    return {
        "id": cid,
        "title": dict((c, t) for c, t, _w in CHECKS)[cid],
        "status": status,
        "points": points,
        "max_points": WEIGHTS[cid],
        "detail": detail,
        "fix": fix,
    }


def _na(cid, detail):
    return _check(cid, "na", 0, detail,
                  "Could not read this setting on this machine — check it "
                  "by hand (you may need root / sudo).")


def analyze_snapshot(snapshot):
    """Score a parsed server snapshot. Fully deterministic, offline.

    snapshot keys (all optional — missing data becomes "n/a"):
      ssh: dict of sshd_config keys (PermitRootLogin, PasswordAuthentication,
           Port, Protocol)
      firewall: {"ufw": "active"|"inactive"|"missing",
                 "firewalld": "active"|"inactive"|"missing",
                 "iptables_rules": int}
      updates: {"manager": "apt"|"dnf", "pending": int,
                "security_pending": int}
      users: {"sudo_users": [names], "total_users": int}
      world_writable: {"count": int, "files": [paths]}
      auth_log: {"failed_logins": int,
                 "top_ips": [{"ip": str, "count": int}]}
      password_policy: {"PASS_MAX_DAYS": int, ...}
      unattended_upgrades: "enabled"|"disabled"|"unknown"

    Returns {"score": int 0-100, "checks": [...], "summary": {...}}.
    """
    snap = snapshot or {}
    checks = []

    # --- SSH -----------------------------------------------------------------
    ssh = snap.get("ssh") or {}
    root_login = str(ssh.get("PermitRootLogin", "")).strip().lower()
    if not root_login:
        checks.append(_na("ssh_root_login",
                          "PermitRootLogin not found in sshd_config."))
    elif root_login == "no":
        checks.append(_check("ssh_root_login", "pass", 15,
                             "Root login over SSH is disabled.",
                             "Nothing to do — keep it disabled."))
    elif root_login in ("prohibit-password", "without-password"):
        checks.append(_check("ssh_root_login", "warn", 7,
                             "Root login is allowed only with an SSH key.",
                             "Set PermitRootLogin no in /etc/ssh/sshd_config "
                             "and restart sshd, so nobody can log in as root "
                             "at all."))
    else:
        checks.append(_check("ssh_root_login", "fail", 0,
                             "Root login over SSH is allowed "
                             f"({root_login}). Attackers always try root.",
                             "Set PermitRootLogin no in /etc/ssh/sshd_config "
                             "and restart sshd."))

    pw_auth = str(ssh.get("PasswordAuthentication", "")).strip().lower()
    if not pw_auth:
        checks.append(_na("ssh_password_auth",
                          "PasswordAuthentication not found in sshd_config."))
    elif pw_auth == "no":
        checks.append(_check("ssh_password_auth", "pass", 15,
                             "SSH password login is disabled — keys only.",
                             "Nothing to do — keep it disabled."))
    else:
        checks.append(_check("ssh_password_auth", "fail", 0,
                             "SSH password login is allowed. Passwords can "
                             "be guessed by bots.",
                             "Set PasswordAuthentication no in "
                             "/etc/ssh/sshd_config, add your SSH key first, "
                             "then restart sshd."))

    port = str(ssh.get("Port", "")).strip()
    if not port:
        checks.append(_na("ssh_port", "Port not found in sshd_config."))
    elif port == "22":
        checks.append(_check("ssh_port", "fail", 0,
                             "SSH runs on the default port 22, the first "
                             "port every bot tries.",
                             "Change Port in /etc/ssh/sshd_config to a "
                             "number like 2222 and restart sshd."))
    else:
        checks.append(_check("ssh_port", "pass", 5,
                             f"SSH runs on port {port}, not the default 22.",
                             "Nothing to do."))

    proto = str(ssh.get("Protocol", "")).strip()
    if not proto:
        checks.append(_na("ssh_protocol",
                          "Protocol not set in sshd_config (modern OpenSSH "
                          "defaults to 2, but it was not written in the "
                          "file)."))
    elif proto == "2":
        checks.append(_check("ssh_protocol", "pass", 5,
                             "SSH uses protocol 2 only.",
                             "Nothing to do."))
    else:
        checks.append(_check("ssh_protocol", "fail", 0,
                             f"SSH protocol is {proto}. Protocol 1 is old "
                             "and unsafe.",
                             "Set Protocol 2 in /etc/ssh/sshd_config and "
                             "restart sshd."))

    # --- Firewall ------------------------------------------------------------
    fw = snap.get("firewall") or {}
    ufw = str(fw.get("ufw", "")).strip().lower()
    fwd = str(fw.get("firewalld", "")).strip().lower()
    rules = fw.get("iptables_rules")
    if ufw == "active" or fwd == "active":
        which = "ufw" if ufw == "active" else "firewalld"
        checks.append(_check("firewall", "pass", 10,
                             f"Firewall is active ({which}).",
                             "Nothing to do — keep it on."))
    elif isinstance(rules, int) and rules > 0:
        checks.append(_check("firewall", "pass", 10,
                             f"iptables has {rules} rules loaded.",
                             "Nothing to do — keep the rules."))
    elif ufw == "inactive" or fwd == "inactive":
        checks.append(_check("firewall", "warn", 5,
                             "A firewall is installed but it is turned off.",
                             "Turn it on: sudo ufw enable  (or: "
                             "sudo systemctl start firewalld)."))
    elif not fw:
        checks.append(_na("firewall",
                          "No firewall information found on this machine."))
    else:
        checks.append(_check("firewall", "fail", 0,
                             "No active firewall found (no ufw, no "
                             "firewalld, no iptables rules).",
                             "Install and turn on a firewall: "
                             "sudo apt install ufw && sudo ufw enable."))

    # --- Pending updates -----------------------------------------------------
    upd = snap.get("updates") or {}
    pending = upd.get("pending")
    if pending is None:
        checks.append(_na("pending_updates",
                          "Could not count pending updates."))
    elif pending == 0:
        checks.append(_check("pending_updates", "pass", 10,
                             "No pending updates — the system is up to date.",
                             "Nothing to do."))
    elif pending <= 10:
        checks.append(_check("pending_updates", "warn", 5,
                             f"{pending} update(s) waiting to be installed.",
                             "Install them: sudo apt update && "
                             "sudo apt upgrade  (or: sudo dnf update)."))
    else:
        sec = upd.get("security_pending")
        extra = (f" ({sec} are security updates)" if isinstance(sec, int)
                 else "")
        checks.append(_check("pending_updates", "fail", 0,
                             f"{pending} updates waiting{extra}. Old "
                             "software has known holes.",
                             "Install them now: sudo apt update && "
                             "sudo apt upgrade  (or: sudo dnf update)."))

    # --- Sudo users ----------------------------------------------------------
    users = snap.get("users") or {}
    sudo_users = users.get("sudo_users")
    if sudo_users is None:
        checks.append(_na("sudo_users",
                          "Could not read the sudo user list."))
    else:
        n = len(sudo_users)
        names = ", ".join(sudo_users) if sudo_users else "none"
        if n <= 2:
            checks.append(_check("sudo_users", "pass", 10,
                                 f"{n} user(s) have sudo rights: {names}.",
                                 "Nothing to do — keep the list short."))
        elif n <= 5:
            checks.append(_check("sudo_users", "warn", 5,
                                 f"{n} users have sudo rights: {names}.",
                                 "Remove sudo from people who do not need "
                                 "it: sudo deluser NAME sudo."))
        else:
            checks.append(_check("sudo_users", "fail", 0,
                                 f"{n} users have sudo rights: {names}. "
                                 "Every admin account is a way in.",
                                 "Remove sudo from people who do not need "
                                 "it: sudo deluser NAME sudo."))

    # --- World-writable files ------------------------------------------------
    ww = snap.get("world_writable") or {}
    count = ww.get("count")
    if count is None:
        checks.append(_na("world_writable",
                          "Could not scan for world-writable files."))
    elif count == 0:
        checks.append(_check("world_writable", "pass", 10,
                             "No world-writable files in key folders.",
                             "Nothing to do."))
    else:
        files = ww.get("files") or []
        shown = ", ".join(files[:3])
        if count <= 5:
            checks.append(_check("world_writable", "warn", 5,
                                 f"{count} world-writable file(s): {shown}."
                                 " Anyone on the server can change them.",
                                 "Fix the permissions: "
                                 "sudo chmod o-w FILE  for each file."))
        else:
            checks.append(_check("world_writable", "fail", 0,
                                 f"{count} world-writable files, e.g. "
                                 f"{shown}. Anyone on the server can change "
                                 "them.",
                                 "Fix the permissions: "
                                 "sudo chmod o-w FILE  for each file."))

    # --- Failed logins -------------------------------------------------------
    auth = snap.get("auth_log") or {}
    failed = auth.get("failed_logins")
    if failed is None:
        checks.append(_na("failed_logins",
                          "Could not read the login log (auth.log)."))
    else:
        top = auth.get("top_ips") or []
        top_txt = ""
        if top:
            top_txt = (" Worst IP: " + top[0]["ip"] + " (" +
                       str(top[0]["count"]) + " tries).")
        if failed == 0:
            checks.append(_check("failed_logins", "pass", 10,
                                 "No failed logins found in the log.",
                                 "Nothing to do."))
        elif failed <= 10:
            checks.append(_check("failed_logins", "warn", 5,
                                 f"{failed} failed login(s) in the log."
                                 + top_txt,
                                 "Check the usernames tried. If they are "
                                 "not yours, block the IP at the firewall "
                                 "and install fail2ban."))
        else:
            checks.append(_check("failed_logins", "fail", 0,
                                 f"{failed} failed logins in the log."
                                 + top_txt + " This looks like bots guessing "
                                 "passwords.",
                                 "Block the worst IP at the firewall, "
                                 "install fail2ban, and turn off SSH "
                                 "password login."))

    # --- Password policy -----------------------------------------------------
    pol = snap.get("password_policy") or {}
    max_days = pol.get("PASS_MAX_DAYS")
    if max_days is None:
        checks.append(_na("password_policy",
                          "PASS_MAX_DAYS not found in /etc/login.defs."))
    elif max_days <= 90:
        checks.append(_check("password_policy", "pass", 5,
                             f"Passwords expire after {max_days} days.",
                             "Nothing to do."))
    elif max_days <= 180:
        checks.append(_check("password_policy", "warn", 2,
                             f"Passwords expire only after {max_days} days.",
                             "Set PASS_MAX_DAYS 90 in /etc/login.defs so "
                             "old passwords stop working sooner."))
    else:
        checks.append(_check("password_policy", "fail", 0,
                             f"Passwords expire after {max_days} days "
                             "(or never). Stolen passwords stay valid.",
                             "Set PASS_MAX_DAYS 90 in /etc/login.defs."))

    # --- Unattended upgrades -------------------------------------------------
    uu = str(snap.get("unattended_upgrades", "")).strip().lower()
    if uu in ("", "unknown"):
        checks.append(_na("unattended_upgrades",
                          "Could not tell if automatic security updates "
                          "are on."))
    elif uu == "enabled":
        checks.append(_check("unattended_upgrades", "pass", 5,
                             "Automatic security updates are turned on.",
                             "Nothing to do."))
    else:
        checks.append(_check("unattended_upgrades", "fail", 0,
                             "Automatic security updates are off. Security "
                             "fixes wait until someone installs them.",
                             "Turn them on: sudo apt install "
                             "unattended-upgrades && "
                             "sudo dpkg-reconfigure -plow "
                             "unattended-upgrades."))

    earned = sum(c["points"] for c in checks if c["status"] != "na")
    possible = sum(c["max_points"] for c in checks if c["status"] != "na")
    score = round(earned * 100 / possible) if possible else 0
    summary = {
        "pass": sum(1 for c in checks if c["status"] == "pass"),
        "warn": sum(1 for c in checks if c["status"] == "warn"),
        "fail": sum(1 for c in checks if c["status"] == "fail"),
        "na": sum(1 for c in checks if c["status"] == "na"),
        "total": len(checks),
        "hostname": snap.get("hostname") or "unknown",
    }
    return {"score": score, "checks": checks, "summary": summary}


def grade(score):
    """Simple word for a score."""
    if score >= 90:
        return "Excellent — well hardened"
    if score >= 70:
        return "Good — a few things to fix"
    if score >= 50:
        return "Weak — fix the red items soon"
    return "Dangerous — fix the red items now"


# --- parsing helpers (pure, offline) ----------------------------------------

def parse_sshd_config(text):
    """Parse sshd_config text into a dict. First value wins per key."""
    cfg = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = SSHD_KV_RE.match(line)
        if m and m.group(1) not in cfg:
            cfg[m.group(1)] = m.group(2)
    return cfg


def parse_auth_log(text):
    """Count failed SSH logins in auth.log text, grouped by IP."""
    failed = 0
    by_ip = {}
    for line in text.splitlines():
        m = FAILED_LOGIN_RE.search(line)
        if m:
            failed += 1
            by_ip[m.group(2)] = by_ip.get(m.group(2), 0) + 1
    top_ips = [{"ip": ip, "count": n}
               for ip, n in sorted(by_ip.items(), key=lambda kv: -kv[1])]
    return {"failed_logins": failed, "top_ips": top_ips,
            "lines_parsed": len(text.splitlines())}


def parse_login_defs(text):
    """Parse /etc/login.defs text into a dict of int settings."""
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[0].startswith("PASS_"):
            try:
                out[parts[0]] = int(parts[1])
            except ValueError:
                pass
    return out


def parse_passwd(text):
    """Return the list of normal (non-system) usernames from /etc/passwd."""
    users = []
    for line in text.splitlines():
        parts = line.split(":")
        if len(parts) >= 3:
            try:
                uid = int(parts[2])
            except ValueError:
                continue
            if uid >= 1000 and parts[0] != "nobody":
                users.append(parts[0])
    return users


def parse_group(text, group_name="sudo"):
    """Return members of one group from /etc/group text."""
    for line in text.splitlines():
        parts = line.strip().split(":")
        if len(parts) >= 4 and parts[0] == group_name:
            return [u for u in parts[3].split(",") if u]
    return []


# --- local collection (reads THIS machine only, never the network) -----------

def _read_text(path):
    try:
        return Path(path).read_text(encoding="utf-8", errors="ignore")
    except (OSError, PermissionError):
        return None


def _run(cmd, timeout=10):
    """Run a local command, return stdout or None. Never raises."""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout)
        return proc.stdout
    except (OSError, subprocess.SubprocessError):
        return None


def _count_pending_updates():
    """Parse apt/dnf output for pending updates. Returns dict or {}."""
    out = _run(["apt", "list", "--upgradable"], timeout=30)
    if out is not None:
        lines = [l for l in out.splitlines()
                 if "/" in l and "upgradable" in l]
        sec = sum(1 for l in lines if "-security" in l)
        return {"manager": "apt", "pending": len(lines),
                "security_pending": sec}
    out = _run(["dnf", "check-update", "--quiet"], timeout=30)
    if out is not None:
        lines = [l for l in out.splitlines() if l.strip()]
        return {"manager": "dnf", "pending": len(lines),
                "security_pending": None}
    return {}


def _firewall_state():
    """Check ufw / firewalld / iptables on this machine."""
    state = {}
    out = _run(["ufw", "status"], timeout=10)
    if out is None:
        state["ufw"] = "missing"
    else:
        state["ufw"] = ("active" if "Status: active" in out
                        else "inactive")
    out = _run(["firewall-cmd", "--state"], timeout=10)
    if out is None:
        state["firewalld"] = "missing"
    else:
        state["firewalld"] = ("active" if out.strip() == "running"
                              else "inactive")
    out = _run(["iptables", "-S"], timeout=10)
    if out is not None:
        rules = [l for l in out.splitlines()
                 if l.startswith("-A") and "INPUT" in l]
        state["iptables_rules"] = len(rules)
    return state


def _scan_world_writable(dirs=None, max_files=50):
    """Find world-writable files in key folders (local only, bounded)."""
    found = []
    for base in (dirs or KEY_DIRS):
        try:
            for root, dirnames, filenames in os.walk(base):
                # Stay shallow: do not walk the whole disk.
                depth = root.count(os.sep) - base.count(os.sep)
                if depth > 3:
                    dirnames[:] = []
                    continue
                for name in filenames:
                    try:
                        p = os.path.join(root, name)
                        mode = os.lstat(p).st_mode
                        if mode & stat.S_IWOTH and not stat.S_ISLNK(mode):
                            found.append(p)
                            if len(found) >= max_files:
                                return {"count": len(found),
                                        "files": found}
                    except OSError:
                        continue
        except OSError:
            continue
    return {"count": len(found), "files": found}


def collect_local_snapshot():
    """Build a snapshot from THIS machine's files. Never crashes.

    Missing files / missing permissions / missing tools are recorded as
    absent data (the analyzer reports them as "n/a").
    """
    snap = {"hostname": os.uname().nodename if hasattr(os, "uname")
            else "localhost"}

    sshd = _read_text("/etc/ssh/sshd_config")
    snap["ssh"] = parse_sshd_config(sshd) if sshd is not None else {}

    snap["firewall"] = _firewall_state()
    snap["updates"] = _count_pending_updates()

    passwd = _read_text("/etc/passwd")
    group = _read_text("/etc/group")
    sudo_users = None
    if group is not None:
        sudo_users = parse_group(group, "sudo") or parse_group(group, "wheel")
    total = len(parse_passwd(passwd)) if passwd is not None else None
    snap["users"] = {"sudo_users": sudo_users, "total_users": total}

    snap["world_writable"] = _scan_world_writable()

    auth = None
    for path in ("/var/log/auth.log", "/var/log/secure"):
        auth = _read_text(path)
        if auth is not None:
            break
    snap["auth_log"] = parse_auth_log(auth) if auth is not None else {}

    defs = _read_text("/etc/login.defs")
    snap["password_policy"] = parse_login_defs(defs) if defs else {}

    uu = _read_text("/etc/apt/apt.conf.d/20auto-upgrades")
    if uu and "Unattended-Upgrade \"1\"" in uu:
        snap["unattended_upgrades"] = "enabled"
    elif uu is not None:
        snap["unattended_upgrades"] = "disabled"
    else:
        snap["unattended_upgrades"] = "unknown"
    return snap


def load_demo_snapshot():
    """Load the bundled fake demo snapshot."""
    path = Path(__file__).parent / "demo_data" / "sample_snapshot.json"
    return json.loads(path.read_text(encoding="utf-8"))


def render_report_markdown(result, source_name="server"):
    """Markdown report for an analyze_snapshot() result."""
    lines = ["# Linux Server Hardening Checker — Audit Report", "",
             f"- **Server:** {result['summary']['hostname']}",
             f"- **Source:** {source_name}",
             f"- **Score:** {result['score']}/100 — "
             f"{grade(result['score'])}",
             f"- **Generated:** "
             f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
             f"- **Passed:** {result['summary']['pass']}  "
             f"**Warnings:** {result['summary']['warn']}  "
             f"**Failed:** {result['summary']['fail']}  "
             f"**Not available:** {result['summary']['na']}", "",
             "| Status | Check | Points | Detail | What to do |",
             "|---|---|---|---|---|"]
    for c in result["checks"]:
        lines.append(f"| {c['status'].upper()} | {c['title']} | "
                     f"{c['points']}/{c['max_points']} | {c['detail']} | "
                     f"{c['fix']} |")
    lines += ["",
              "## How to fix the red items",
              "",
              "Work through the failed checks from the top of the table. "
              "After each change, restart the service if the fix says so "
              "(for SSH: `sudo systemctl restart sshd`), then run the audit "
              "again to see the new score.",
              "",
              "> Legal note: only audit servers you own or have written "
              "permission to audit. This tool only reads local files — it "
              "never scans another server and contains no exploit code."]
    return "\n".join(lines) + "\n"
