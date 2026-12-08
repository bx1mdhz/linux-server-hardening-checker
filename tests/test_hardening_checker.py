"""Tests for Linux Server Hardening Checker v1. All deterministic, offline."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

import db as dbmod  # noqa: E402
import hardening_checker as hc  # noqa: E402

BASE = Path(__file__).parent.parent


def hardened_snapshot():
    """A well-hardened server — should score 90+."""
    return {
        "hostname": "good-server",
        "ssh": {"PermitRootLogin": "no", "PasswordAuthentication": "no",
                "Port": "2222", "Protocol": "2"},
        "firewall": {"ufw": "active", "firewalld": "missing",
                     "iptables_rules": 8},
        "updates": {"manager": "apt", "pending": 0, "security_pending": 0},
        "users": {"sudo_users": ["kadim"], "total_users": 3},
        "world_writable": {"count": 0, "files": []},
        "auth_log": {"failed_logins": 0, "top_ips": []},
        "password_policy": {"PASS_MAX_DAYS": 90, "PASS_MIN_DAYS": 0,
                            "PASS_WARN_AGE": 7},
        "unattended_upgrades": "enabled",
    }


def check_by_id(result, cid):
    return next(c for c in result["checks"] if c["id"] == cid)


def test_hardened_server_scores_90_or_more():
    result = hc.analyze_snapshot(hardened_snapshot())
    assert result["score"] >= 90
    assert result["score"] == 100
    assert result["summary"]["fail"] == 0
    assert result["summary"]["warn"] == 0


def test_root_login_enabled_loses_15_points():
    snap = hardened_snapshot()
    snap["ssh"]["PermitRootLogin"] = "yes"
    result = hc.analyze_snapshot(snap)
    assert result["score"] == 85
    c = check_by_id(result, "ssh_root_login")
    assert c["status"] == "fail"
    assert c["points"] == 0
    assert "PermitRootLogin no" in c["fix"]


def test_root_login_key_only_is_only_a_warning():
    snap = hardened_snapshot()
    snap["ssh"]["PermitRootLogin"] = "prohibit-password"
    result = hc.analyze_snapshot(snap)
    c = check_by_id(result, "ssh_root_login")
    assert c["status"] == "warn"
    assert c["points"] == 7


def test_password_auth_enabled_loses_15_points():
    snap = hardened_snapshot()
    snap["ssh"]["PasswordAuthentication"] = "yes"
    result = hc.analyze_snapshot(snap)
    assert result["score"] == 85
    c = check_by_id(result, "ssh_password_auth")
    assert c["status"] == "fail"
    assert c["points"] == 0


def test_default_ssh_port_loses_points():
    snap = hardened_snapshot()
    snap["ssh"]["Port"] = "22"
    result = hc.analyze_snapshot(snap)
    assert result["score"] == 95
    assert check_by_id(result, "ssh_port")["status"] == "fail"


def test_no_firewall_fails():
    snap = hardened_snapshot()
    snap["firewall"] = {"ufw": "missing", "firewalld": "missing",
                        "iptables_rules": 0}
    result = hc.analyze_snapshot(snap)
    assert result["score"] == 90
    c = check_by_id(result, "firewall")
    assert c["status"] == "fail"
    assert c["points"] == 0


def test_firewall_installed_but_off_is_a_warning():
    snap = hardened_snapshot()
    snap["firewall"] = {"ufw": "inactive", "firewalld": "missing",
                        "iptables_rules": 0}
    result = hc.analyze_snapshot(snap)
    c = check_by_id(result, "firewall")
    assert c["status"] == "warn"
    assert c["points"] == 5


def test_world_writable_files_flagged():
    snap = hardened_snapshot()
    snap["world_writable"] = {"count": 3,
                              "files": ["/etc/shop-config.ini",
                                        "/var/www/html/settings.php"]}
    result = hc.analyze_snapshot(snap)
    c = check_by_id(result, "world_writable")
    assert c["status"] == "warn"
    assert c["points"] == 5
    assert "/etc/shop-config.ini" in c["detail"]


def test_many_world_writable_files_fail():
    snap = hardened_snapshot()
    snap["world_writable"] = {"count": 12, "files": ["/etc/a.conf"]}
    result = hc.analyze_snapshot(snap)
    assert check_by_id(result, "world_writable")["status"] == "fail"
    assert result["score"] == 90


def test_many_pending_updates_fail():
    snap = hardened_snapshot()
    snap["updates"] = {"manager": "apt", "pending": 23,
                       "security_pending": 7}
    result = hc.analyze_snapshot(snap)
    c = check_by_id(result, "pending_updates")
    assert c["status"] == "fail"
    assert c["points"] == 0
    assert "23" in c["detail"]


def test_few_pending_updates_is_a_warning():
    snap = hardened_snapshot()
    snap["updates"] = {"manager": "apt", "pending": 4,
                       "security_pending": 1}
    result = hc.analyze_snapshot(snap)
    assert check_by_id(result, "pending_updates")["status"] == "warn"


def test_too_many_sudo_users_flagged():
    snap = hardened_snapshot()
    snap["users"] = {"sudo_users": ["kadim", "admin", "backup",
                                    "temp_user", "guest", "old"],
                     "total_users": 8}
    result = hc.analyze_snapshot(snap)
    c = check_by_id(result, "sudo_users")
    assert c["status"] == "fail"
    assert c["points"] == 0


def test_many_failed_logins_fail():
    snap = hardened_snapshot()
    snap["auth_log"] = {"failed_logins": 47,
                        "top_ips": [{"ip": "203.0.113.45", "count": 31}]}
    result = hc.analyze_snapshot(snap)
    c = check_by_id(result, "failed_logins")
    assert c["status"] == "fail"
    assert c["points"] == 0
    assert "203.0.113.45" in c["detail"]


def test_password_never_expires_fails():
    snap = hardened_snapshot()
    snap["password_policy"] = {"PASS_MAX_DAYS": 99999}
    result = hc.analyze_snapshot(snap)
    c = check_by_id(result, "password_policy")
    assert c["status"] == "fail"
    assert c["points"] == 0


def test_unattended_upgrades_off_fails():
    snap = hardened_snapshot()
    snap["unattended_upgrades"] = "disabled"
    result = hc.analyze_snapshot(snap)
    assert check_by_id(result, "unattended_upgrades")["status"] == "fail"
    assert result["score"] == 95


def test_missing_data_is_na_not_a_crash():
    result = hc.analyze_snapshot({})
    assert result["score"] == 0  # nothing to score
    assert all(c["status"] == "na" for c in result["checks"])
    assert result["summary"]["na"] == len(result["checks"])
    # Empty / None snapshot also works.
    assert hc.analyze_snapshot(None)["score"] == 0


def test_demo_snapshot_scores_20():
    snap = hc.load_demo_snapshot()
    result = hc.analyze_snapshot(snap)
    assert result["score"] == 20
    assert result["summary"]["fail"] == 7
    assert result["summary"]["warn"] == 3
    assert result["summary"]["pass"] == 1


def test_demo_snapshot_file_matches_sample_auth_log():
    snap = hc.load_demo_snapshot()
    log = (BASE / "demo_data" / "sample_auth.log").read_text()
    parsed = hc.parse_auth_log(log)
    assert parsed["failed_logins"] == snap["auth_log"]["failed_logins"]
    assert parsed["top_ips"][0]["ip"] == snap["auth_log"]["top_ips"][0]["ip"]
    assert parsed["top_ips"][0]["count"] == \
        snap["auth_log"]["top_ips"][0]["count"]


def test_parse_sshd_config():
    text = (BASE / "demo_data" / "sample_sshd_config").read_text()
    cfg = hc.parse_sshd_config(text)
    assert cfg["PermitRootLogin"] == "yes"
    assert cfg["PasswordAuthentication"] == "yes"
    assert cfg["Port"] == "22"
    assert cfg["Protocol"] == "2"
    # Comments and blank lines are ignored.
    assert hc.parse_sshd_config("# Port 9999\nPort 2222")["Port"] == "2222"


def test_parse_auth_log_counts_failed_logins():
    text = (BASE / "demo_data" / "sample_auth.log").read_text()
    parsed = hc.parse_auth_log(text)
    assert parsed["failed_logins"] == 13
    assert parsed["top_ips"][0] == {"ip": "203.0.113.45", "count": 9}
    assert parsed["lines_parsed"] == 15


def test_parse_login_defs_and_groups():
    defs = hc.parse_login_defs("PASS_MAX_DAYS\t90\nPASS_MIN_DAYS\t0\n"
                               "# comment\nFOO bar\n")
    assert defs == {"PASS_MAX_DAYS": 90, "PASS_MIN_DAYS": 0}
    assert hc.parse_group("sudo:x:27:kadim,admin\nwheel:x:0:\n",
                          "sudo") == ["kadim", "admin"]
    assert hc.parse_group("sudo:x:27:kadim\n", "wheel") == []
    assert hc.parse_passwd("kadim:x:1000:1000::/home/kadim:/bin/bash\n"
                           "daemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n"
                           ) == ["kadim"]


def test_collect_local_snapshot_never_crashes(tmp_path, monkeypatch):
    # Point every file read at an empty folder: everything must be "n/a".
    import hardening_checker as hcmod
    monkeypatch.setattr(hcmod, "_read_text", lambda p: None)
    monkeypatch.setattr(hcmod, "_run", lambda cmd, timeout=10: None)
    monkeypatch.setattr(hcmod, "_scan_world_writable",
                        lambda dirs=None, max_files=50: {"count": None,
                                                         "files": []})
    snap = hcmod.collect_local_snapshot()
    result = hcmod.analyze_snapshot(snap)
    # Nothing readable: every check is n/a, score 0, no crash.
    assert result["summary"]["na"] >= 8
    assert result["score"] == 0


def test_report_markdown_contains_score_and_fixes():
    result = hc.analyze_snapshot(hc.load_demo_snapshot())
    md = hc.render_report_markdown(result, source_name="demo")
    assert "# Linux Server Hardening Checker" in md
    assert "20/100" in md
    assert "PermitRootLogin no" in md
    assert "only audit servers you own" in md


def test_db_save_list_and_get(tmp_path):
    db_path = tmp_path / "test.db"
    result = hc.analyze_snapshot(hc.load_demo_snapshot())
    audit_id = dbmod.save_audit(result, "demo", path=db_path)
    assert audit_id == 1
    audits = dbmod.list_audits(path=db_path)
    assert len(audits) == 1
    assert audits[0]["score"] == 20
    audit = dbmod.get_audit(audit_id, path=db_path)
    assert audit["result"]["score"] == 20
    assert audit["hostname"] == "demo-shop-server"
    assert dbmod.get_audit(999, path=db_path) is None
    s = dbmod.stats(path=db_path)
    assert s["total"] == 1
    assert s["best_score"] == 20
    assert s["latest_score"] == 20


def test_cli_audit_demo_and_report(tmp_path, monkeypatch, capsys):
    import hardening_tool as tool
    monkeypatch.setattr(dbmod, "DB_PATH", tmp_path / "cli.db")
    monkeypatch.setattr(tool.dbmod, "DB_PATH", tmp_path / "cli.db")
    assert tool.main(["audit", "--demo"]) == 0
    out = capsys.readouterr().out
    assert "Score:  20/100" in out
    assert "Saved as audit #1" in out
    assert tool.main(["report", "--output", str(tmp_path / "r.md")]) == 0
    assert "20/100" in (tmp_path / "r.md").read_text()
    assert tool.main(["list"]) == 0
    assert tool.main(["stats"]) == 0
    out = capsys.readouterr().out
    assert "Total audits: 1" in out
    # Snapshot file mode.
    assert tool.main(["audit", "--snapshot",
                      str(BASE / "demo_data" / "sample_snapshot.json")]) == 0


def test_flask_index_demo_audit_and_report(tmp_path, monkeypatch):
    import app as appmod
    monkeypatch.setattr(dbmod, "DB_PATH", tmp_path / "web.db")
    monkeypatch.setattr(appmod.dbmod, "DB_PATH", tmp_path / "web.db")
    appmod.app.config["TESTING"] = True
    client = appmod.app.test_client()
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"Linux Server Hardening Checker" in resp.data
    resp = client.post("/audit-demo", follow_redirects=True)
    assert resp.status_code == 200
    assert b"20/100" in resp.data
    assert b"PermitRootLogin" in resp.data
    resp = client.get("/report/1")
    assert resp.status_code == 200
    assert b"20/100" in resp.data
    resp = client.get("/audit/999")
    assert resp.status_code == 404
