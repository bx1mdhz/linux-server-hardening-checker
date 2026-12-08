# Linux Server Hardening Checker v1

Audit your OWN Linux server: SSH config, firewall, pending updates, sudo
users, world-writable files, failed logins, password policy and automatic
security updates. Each check has a weight, the result is a score from
0 to 100, and every failed check comes with a fix in simple English.

> ⚠️ **Legal warning — read this first.**
> Only audit servers **you own** or have **written permission** to audit.
> This tool only reads files on the local machine (`/etc/ssh/sshd_config`,
> `/etc/passwd`, `/etc/group`, `/etc/login.defs`, `/var/log/auth.log`).
> It never connects to, scans, or touches another server, and it contains
> no exploit code.

## What it checks

| Check | Weight | Pass | Fail |
|---|---|---|---|
| SSH root login disabled | 15 | `PermitRootLogin no` | `PermitRootLogin yes` |
| SSH password login disabled | 15 | `PasswordAuthentication no` | `PasswordAuthentication yes` |
| SSH on a non-default port | 5 | Port is not 22 | Port 22 |
| SSH protocol 2 only | 5 | `Protocol 2` | Protocol 1 |
| Firewall is active | 10 | ufw / firewalld active, or iptables rules | No firewall at all |
| System updates up to date | 10 | 0 pending | 10+ pending |
| Few users have sudo rights | 10 | 2 or fewer | More than 5 |
| No world-writable files | 10 | 0 in key folders | More than 5 |
| No flood of failed logins | 10 | 0 in auth.log | More than 10 |
| Passwords expire in ≤ 90 days | 5 | `PASS_MAX_DAYS` ≤ 90 | `PASS_MAX_DAYS` > 180 |
| Automatic security updates on | 5 | unattended-upgrades enabled | Disabled |

A check that cannot be read (missing file, no permission) is reported as
“not available” and left out of the score — the tool never crashes on a
machine that is missing a file.

## Run it

```bash
cd linux-server-hardening-checker
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
# Open http://127.0.0.1:3131
```

Click **Run demo audit** to see the bundled fake (deliberately badly
configured) server — it scores 20/100. Click **Audit this machine** to
audit the computer the tool runs on. Each audit is saved in SQLite; open
one to see every check and its fix, or download the Markdown report.

## CLI

```bash
python hardening_tool.py audit --demo
python hardening_tool.py audit --local
python hardening_tool.py audit --snapshot demo_data/sample_snapshot.json
python hardening_tool.py list
python hardening_tool.py stats
python hardening_tool.py report --output report.md
python hardening_tool.py report --id 1 --output report.md
```

## Files

| File | What it does |
|---|---|
| `app.py` | Flask web UI on port 3131 (audit buttons, score, checks table, report) |
| `hardening_tool.py` | Command-line interface |
| `hardening_checker.py` | Pure scoring (`analyze_snapshot`), parsers, local file collection |
| `db.py` | SQLite audits store (`hardening.db`) |
| `demo_data/` | Bundled fake snapshot, sshd_config and auth.log (all fake data) |
| `templates/`, `static/` | Web UI (dark theme) |
| `tests/test_hardening_checker.py` | Unit tests (pytest) |

## How the score works

`analyze_snapshot(snapshot)` takes a dict of already-parsed data and
returns `{"score": 0-100, "checks": [...], "summary": {...}}`. It is fully
deterministic and offline, so the same snapshot always gives the same
score. `collect_local_snapshot()` builds that dict from the real local
files — run it on a Linux machine; on any other machine (or without
permission) each unreadable part becomes “not available”.

## Test it

```bash
pip install -r requirements-dev.txt
pytest -q
```

## License

MIT — Mohamed Kadim, 2026. Defensive use only.

---

![Signature — KADIM Mohamed](static/signature.svg)

**BY: KADIM Mohamed**
