#!/usr/bin/env python3
"""Linux Server Hardening Checker v1 — Flask web UI.

Defensive / legal only. Audits ONLY the local machine you own or have
written permission to audit. Local file reads only — this tool never
connects to, scans, or touches another server. No exploit code.
"""
from pathlib import Path

from flask import Flask, redirect, render_template, request, url_for

import db as dbmod
import hardening_checker as hc

app = Flask(__name__)
app.secret_key = "hardening-checker-local-only-change-me"

BASE = Path(__file__).parent


@app.route("/", methods=["GET"])
def index():
    audits = dbmod.list_audits(limit=20)
    latest = dbmod.get_audit(audits[0]["id"]) if audits else None
    return render_template("index.html", audits=audits, latest=latest,
                           stats=dbmod.stats(), message=None)


@app.route("/audit-demo", methods=["POST"])
def audit_demo():
    result = hc.analyze_snapshot(hc.load_demo_snapshot())
    audit_id = dbmod.save_audit(result, "demo")
    return redirect(url_for("audit_detail", audit_id=audit_id))


@app.route("/audit-local", methods=["POST"])
def audit_local():
    result = hc.analyze_snapshot(hc.collect_local_snapshot())
    audit_id = dbmod.save_audit(result, "local")
    return redirect(url_for("audit_detail", audit_id=audit_id))


@app.route("/audit/<int:audit_id>", methods=["GET"])
def audit_detail(audit_id):
    audit = dbmod.get_audit(audit_id)
    if not audit:
        return "Audit not found.", 404
    return render_template("audit.html", audit=audit,
                           grade=hc.grade(audit["score"]))


@app.route("/report/<int:audit_id>", methods=["GET"])
def report(audit_id):
    audit = dbmod.get_audit(audit_id)
    if not audit:
        return "Audit not found.", 404
    md = hc.render_report_markdown(
        audit["result"],
        source_name=f"audit #{audit['id']} ({audit['source']})")
    return md, 200, {
        "Content-Type": "text/markdown; charset=utf-8",
        "Content-Disposition":
            f"attachment; filename=hardening-report-{audit_id}.md",
    }


if __name__ == "__main__":
    print("Linux Server Hardening Checker v1 — http://127.0.0.1:3131")
    print("Defensive use only: audit only servers you own or may audit.")
    app.run(host="127.0.0.1", port=3131, debug=False)
