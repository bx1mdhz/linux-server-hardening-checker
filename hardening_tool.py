#!/usr/bin/env python3
"""Linux Server Hardening Checker — command-line interface.

Defensive only: audits ONLY the local machine you own or have written
permission to audit. Local file reads only — never scans another server.
"""
import argparse
import json
import sys
from pathlib import Path

import db as dbmod
import hardening_checker as hc


def _show(result):
    print(f"Server: {result['summary']['hostname']}")
    print(f"Score:  {result['score']}/100 — {hc.grade(result['score'])}")
    s = result["summary"]
    print(f"Passed: {s['pass']}  Warnings: {s['warn']}  "
          f"Failed: {s['fail']}  Not available: {s['na']}")
    for c in result["checks"]:
        mark = {"pass": "OK  ", "warn": "WARN", "fail": "FAIL",
                "na": "N/A "}[c["status"]]
        print(f"[{mark}] {c['points']:>2}/{c['max_points']:<2} {c['title']}")
        print(f"       {c['detail']}")
        if c["status"] in ("warn", "fail"):
            print(f"       Fix: {c['fix']}")


def cmd_audit(args):
    if args.demo:
        snap = hc.load_demo_snapshot()
        source = "demo"
    elif args.local:
        snap = hc.collect_local_snapshot()
        source = "local"
    elif args.snapshot:
        snap = json.loads(Path(args.snapshot).read_text(encoding="utf-8"))
        source = f"snapshot:{args.snapshot}"
    else:
        print("Choose one: --demo, --local, or --snapshot FILE")
        return 1
    result = hc.analyze_snapshot(snap)
    audit_id = dbmod.save_audit(result, source)
    _show(result)
    print(f"Saved as audit #{audit_id} (source: {source}).")
    return 0


def cmd_report(args):
    if args.id is not None:
        audit = dbmod.get_audit(args.id)
        if not audit:
            print(f"No audit with id {args.id}.")
            return 1
    else:
        audits = dbmod.list_audits(limit=1)
        if not audits:
            print("No audits saved yet. Run: python hardening_tool.py audit --demo")
            return 1
        audit = dbmod.get_audit(audits[0]["id"])
    md = hc.render_report_markdown(audit["result"],
                                   source_name=f"audit #{audit['id']} "
                                               f"({audit['source']})")
    if args.output:
        Path(args.output).write_text(md, encoding="utf-8")
        print(f"Report written to {args.output}")
    else:
        print(md)
    return 0


def cmd_list(args):
    audits = dbmod.list_audits(limit=args.limit)
    if not audits:
        print("No audits yet.")
        return 0
    for a in audits:
        print(f"[{a['id']}] {a['created_at']} {a['source']:12} "
              f"{a['hostname']:20} score {a['score']}/100 "
              f"(pass {a['passed']}, warn {a['warned']}, "
              f"fail {a['failed']}, n/a {a['na']})")
    return 0


def cmd_stats(_args):
    s = dbmod.stats()
    print(f"Total audits: {s['total']}")
    print(f"Best score:   {s['best_score']}")
    print(f"Latest score: {s['latest_score']}")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Linux Server Hardening Checker — audit your OWN "
                    "Linux server only (local checks, no remote scans).")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("audit", help="Run an audit and save it")
    p.add_argument("--demo", action="store_true",
                   help="Audit the bundled fake demo server")
    p.add_argument("--local", action="store_true",
                   help="Audit THIS machine (local files only)")
    p.add_argument("--snapshot",
                   help="Audit a snapshot JSON file, e.g. "
                        "demo_data/sample_snapshot.json")
    p.set_defaults(func=cmd_audit)

    p = sub.add_parser("report", help="Markdown report of an audit")
    p.add_argument("--id", type=int, help="Audit id (default: latest)")
    p.add_argument("--output", help="Write report to this file")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("list", help="List saved audits")
    p.add_argument("--limit", type=int, default=20)
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("stats", help="Show audit counts and scores")
    p.set_defaults(func=cmd_stats)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
