"""siidekick-audit: verify, export and read the signed audit log.

    siidekick-audit verify audit/audit.jsonl [--pin KEY_ID] [--no-head]
    siidekick-audit export audit/audit.jsonl --format ecs|ocsf|json [--out FILE]
    siidekick-audit view   audit/audit.jsonl [--run RUN_ID] [--decision BLOCK] [--last 50]

verify exits 0 when the log is intact, 1 otherwise, and prints the first bad record and what is wrong.
"""

import argparse
import json
import os
import sys
from pathlib import Path

from siidekick.audit import verify

SEVERITY = {"ALLOW": 1, "MONITOR": 3, "STEP_UP": 5, "BLOCK": 8}


def _records(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def cmd_verify(args) -> int:
    pins = [p for p in (args.pin or []) + os.environ.get("SIIDEKICK_AUDIT_PIN", "").split(",") if p]
    res = verify(Path(args.log), pins=pins or None, require_head=not args.no_head)
    if res.ok:
        print(
            f"AUDIT OK: {res.records} records, hash chain and Ed25519 signatures valid, signed head matches "
            f"(keys: {', '.join(res.keys)})"
        )
        for note in res.notes:
            print(f"note: {note}")
        return 0
    print(f"AUDIT FAILED after {res.records} good records: {res.problems[0]}")
    return 1


def to_ecs(r: dict) -> dict:
    """Elastic Common Schema, ready for a SIEM (one JSON object per line)."""
    decision = r.get("decision", "")
    return {
        "@timestamp": r.get("ts"),
        "event": {
            "kind": "alert" if decision in ("BLOCK", "STEP_UP") else "event",
            "category": ["intrusion_detection"] if decision == "BLOCK" else ["iam"],
            "type": ["denied"] if decision == "BLOCK" else ["allowed"],
            "action": r.get("tool"),
            "outcome": "failure" if decision == "BLOCK" or r.get("approved") is False else "success",
            "severity": SEVERITY.get(decision, 0),
            "risk_score": r.get("risk_score"),
            "reason": r.get("reason"),
            "sequence": r.get("seq"),
            "hash": r.get("hash"),
            "id": r.get("hash", "")[:32],
        },
        "user": {"name": r.get("agent")},
        "rule": {"id": ",".join(r.get("policy_ids", []) or []), "name": decision},
        "threat": {"indicator": [s.get("id") for s in r.get("signals", []) or []]},
        "labels": {
            "run_id": r.get("run_id"),
            "resource": r.get("resource"),
            "classification": r.get("classification"),
            "action": r.get("action"),
            "trust_score": r.get("trust_score"),
            "executed": r.get("executed"),
        },
        "message": r.get("reason"),
        "siidekick": {k: r.get(k) for k in ("args", "remediation", "approved", "signals", "prev_hash", "sig")},
    }


def to_ocsf(r: dict) -> dict:
    """OCSF 1.x API Activity (class 6003), the shape SIEM pipelines that speak OCSF expect."""
    decision = r.get("decision", "")
    return {
        "class_uid": 6003,
        "category_uid": 6,
        "activity_name": r.get("tool"),
        "time": r.get("ts"),
        "severity_id": {"ALLOW": 1, "MONITOR": 2, "STEP_UP": 3, "BLOCK": 4}.get(decision, 0),
        "status": "Failure" if decision == "BLOCK" else "Success",
        "disposition": {
            "ALLOW": "Allowed",
            "MONITOR": "Logged",
            "STEP_UP": "Approved" if r.get("approved") else "Blocked",
            "BLOCK": "Blocked",
        }.get(decision, "Unknown"),
        "actor": {"user": {"name": r.get("agent")}},
        "api": {"operation": r.get("tool"), "request": {"data": r.get("args")}},
        "resources": [{"name": r.get("resource"), "data_classification": r.get("classification")}],
        "message": r.get("reason"),
        "risk_score": r.get("risk_score"),
        "metadata": {"sequence": r.get("seq"), "uid": r.get("hash"), "product": {"name": "Siidekick"}},
        "unmapped": {"run_id": r.get("run_id"), "signals": r.get("signals"), "policy_ids": r.get("policy_ids")},
    }


def cmd_export(args) -> int:
    path = Path(args.log)
    res = verify(path, require_head=False)
    if not res.ok:
        print(f"refusing to export an unverified log: {res.problems[0]}", file=sys.stderr)
        return 1
    conv = {"ecs": to_ecs, "ocsf": to_ocsf, "json": lambda r: r}[args.format]
    lines = [json.dumps(conv(r), ensure_ascii=False) for r in _records(path)]
    out = "\n".join(lines) + "\n"
    if args.out:
        Path(args.out).write_text(out, encoding="utf-8")
        print(f"wrote {len(lines)} {args.format.upper()} events to {args.out}")
    else:
        sys.stdout.write(out)
    return 0


def cmd_view(args) -> int:
    recs = _records(Path(args.log))
    if args.run:
        recs = [r for r in recs if r.get("run_id") == args.run]
    if args.decision:
        recs = [r for r in recs if r.get("decision") == args.decision.upper()]
    for r in recs[-args.last :]:
        mark = {"ALLOW": " ", "MONITOR": "~", "STEP_UP": "?", "BLOCK": "X"}.get(r.get("decision"), " ")
        print(
            f"[{mark}] #{r.get('seq'):>5}  {str(r.get('ts'))[11:23]}  {r.get('agent', ''):<9} "
            f"{r.get('tool', ''):<24} {r.get('decision', ''):<8} risk {r.get('risk_score', '-')!s:>3}"
        )
        print(f"        {r.get('reason', '')}")
        if r.get("remediation"):
            print(f"        fix: {r['remediation']}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="siidekick-audit", description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", help="check the hash chain, signatures and signed head")
    v.add_argument("log")
    v.add_argument("--pin", action="append", help="only accept this signing key id (repeatable)")
    v.add_argument("--no-head", action="store_true", help="do not require the signed head (skips truncation check)")
    v.set_defaults(fn=cmd_verify)
    e = sub.add_parser("export", help="SIEM export")
    e.add_argument("log")
    e.add_argument("--format", choices=["ecs", "ocsf", "json"], default="ecs")
    e.add_argument("--out")
    e.set_defaults(fn=cmd_export)
    w = sub.add_parser("view", help="human-readable view")
    w.add_argument("log")
    w.add_argument("--run")
    w.add_argument("--decision")
    w.add_argument("--last", type=int, default=50)
    w.set_defaults(fn=cmd_view)
    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
