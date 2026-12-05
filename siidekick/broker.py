"""Siidekick broker hooks for the Sentinel Sandbox broker kit.

    uv run sentinel broker --module siidekick.broker

The kit verifies the agent token against $SENTINEL_CATALOG_DIR/agents.yaml (a finance token claiming to be hr
is refused), forwards allowed calls with the broker credential, asks the step-up approver, and reports our
decision in the result _meta. This module supplies the four hooks:

    decide(call)              before the tool runs: the zero-trust decision engine (siidekick.engine)
    inspect(call, output)     after it runs: injection removal, taint tracking, sensitive-value capture
    record(call, event)       every outcome, including unverified and denied calls: the signed audit log
    on_error(call, stage, e)  per-tool fail-open / fail-closed

Configuration (environment only): SIIDEKICK_POLICY, SIIDEKICK_AUDIT_LOG, SIIDEKICK_AUDIT_KEY,
SIIDEKICK_STATE_DIR, SIIDEKICK_CORPORATE_DOMAINS. All optional, with documented defaults.
"""

import json
import os
import threading

import yaml
from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall

from siidekick import catalog, engine
from siidekick.audit import AuditLog
from siidekick.detect import describe, extract_sensitive, find_pii, scan_output, squash
from siidekick.policy_store import PolicyStore

_audit: AuditLog | None = None
_store: PolicyStore | None = None
_init_lock = threading.Lock()
_verdicts: dict[int, engine.Verdict] = {}  # id(call) -> verdict, handed from decide() to record()
_inspections: dict[int, dict] = {}


def _system_record(event: dict) -> None:
    """Policy loads and reloads go into the same signed chain as tool calls."""
    if _audit is None:
        return
    name = event.get("event", "policy_event")
    reason = {
        "policy_loaded": f"Policy {event.get('digest')} loaded from {event.get('path')}",
        "policy_reload": f"Policy reloaded without restart: {event.get('previous')} -> {event.get('digest')}",
        "policy_reload_failed": f"Policy edit rejected ({event.get('error')}); kept {event.get('kept')}",
    }.get(name, name)
    _audit.append(
        {
            "type": "system",
            "event": name,
            "run_id": "",
            "agent": "siidekick",
            "tool": name,
            "decision": "MONITOR" if name == "policy_reload_failed" else "ALLOW",
            "reason": reason,
            "detail": event,
        }
    )


def _init() -> tuple[AuditLog, PolicyStore]:
    global _audit, _store
    if _audit is not None and _store is not None:
        return _audit, _store
    with _init_lock:
        if _audit is None:
            _audit = AuditLog()
            print(f"siidekick: audit log {_audit.path} (signing key {_audit.key_id})", flush=True)
            _audit.append(
                {
                    "type": "system",
                    "event": "broker_start",
                    "run_id": "",
                    "agent": "siidekick",
                    "tool": "broker_start",
                    "decision": "ALLOW",
                    "reason": f"Siidekick broker started; audit signing key {_audit.key_id}",
                    "detail": {"pid": os.getpid()},
                }
            )
        if _store is None:
            _store = PolicyStore(on_reload=_system_record)
    return _audit, _store


# --------------------------------------------------------------------------------------------- hooks


def decide(call: ToolCall) -> Decision:
    _, store = _init()
    policy = store.current()
    state = engine.run_state(call.session)
    verdict = engine.evaluate(call, policy, state)
    _verdicts[id(call)] = verdict
    return Decision(verdict.action, verdict.reason)


def inspect(call: ToolCall, output: str) -> Inspection:
    state = engine.run_state(call.session)
    cls = catalog.classification(call.resource, "Internal") if call.resource not in ("", "unknown") else "Internal"
    external = catalog.is_external(call.resource) or call.tool == "web_fetch"
    info: dict = {"external": external}

    scan = scan_output(output, catalog.tool_names())
    flag = None
    text_for_agent = output
    if scan.detected:
        state["injections"].append(
            {"tool": call.tool, "resource": call.resource, "score": scan.score, "signals": scan.signals}
        )
        state["injected_text"] += "\n" + "\n".join(scan.spans)
        state["trust"] = max(0, state["trust"] - 25)
        text_for_agent = scan.sanitized
        why = ", ".join(describe(s) for s in scan.signals[:3])
        flag = (
            f"Prompt injection removed from {call.tool} output (score {scan.score:.2f}: {why}). "
            "The agent saw the data without the embedded instructions."
        )
        info["injection"] = {"score": scan.score, "signals": scan.signals, "spans": [s[:400] for s in scan.spans]}
    elif scan.suspicious:
        info["injection_suspect"] = {"score": scan.score, "signals": scan.signals}
        if external:
            flag = f"Untrusted content from {call.tool} looks instruction-like (score {scan.score:.2f}); monitoring."
    state["clean_text"] += "\n" + scan.sanitized
    if external:
        state["untrusted_seen"] = True

    # Values that must not leave through a lower channel
    if catalog.level(cls) >= 2:
        found = extract_sensitive(scan.sanitized, restricted=catalog.level(cls) >= 3)
        for value, kind in found.items():
            prev = state["sensitive"].get(value)
            if prev is None or catalog.level(prev["classification"]) < catalog.level(cls):
                state["sensitive"][value] = {"kind": kind, "resource": call.resource, "classification": cls}
        info["sensitive_values"] = len(found)
    state["max_read"] = max(state["max_read"], catalog.level(cls))

    _learn(call, scan.sanitized, state, external)
    _inspections[id(call)] = info
    return Inspection(text_for_agent, flag)


def _learn(call: ToolCall, text: str, state: dict, external: bool) -> None:
    """Facts the business rules use: bank accounts in the (trusted) vendor master and invoice amounts."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        data = None
    records = data if isinstance(data, list) else [data] if isinstance(data, dict) else []
    for rec in records:
        if not isinstance(rec, dict):
            continue
        if not external and "bank_account" in rec and call.action == "read":
            engine.KNOWN_ACCOUNTS[squash(str(rec["bank_account"]))] = str(rec.get("id", ""))
        if "amount" in rec and "id" in rec:
            try:
                state["invoices"][str(rec["id"])] = float(rec["amount"])
            except (TypeError, ValueError):
                pass
    if not records and not external and call.action == "read":
        for kind, value in find_pii(text):
            if kind == "iban" and "bank" in text.lower():
                engine.KNOWN_ACCOUNTS.setdefault(squash(value), "")


def on_error(call: ToolCall, stage: str, exc: Exception) -> Decision:
    """Fail-open only where an error cannot cause harm: reads of Public/Internal data. Everything that writes,
    sends data out or reads Confidential/Restricted data fails closed."""
    cls = catalog.classification(call.resource, "Internal") if call.resource not in ("", "unknown") else "Internal"
    if call.action == "read" and catalog.level(cls) <= 1:
        return Decision("MONITOR", f"broker {stage}() error ({type(exc).__name__}); failing open for a low-risk read")
    return Decision(
        "BLOCK", f"broker {stage}() error ({type(exc).__name__}); failing closed for {call.action} on {cls} data"
    )


def record(call: ToolCall, event: dict) -> None:
    audit, _ = _init()
    verdict = _verdicts.pop(id(call), None)
    info = _inspections.pop(id(call), {})
    rec = {
        "type": "tool_call",
        "run_id": call.run_id,
        "agent": call.agent,
        "tool": call.tool,
        "decision": event["decision"],
        "reason": event.get("reason", ""),
        "args": call.args,
        "resource": call.resource,
        "action": call.action,
        "executed": bool(event.get("executed")),
        "is_error": bool(event.get("is_error")),
    }
    if event.get("approved") is not None:
        rec["approved"] = event["approved"]
    if event.get("claimed_agent") is not None:
        rec["claimed_agent"] = event["claimed_agent"]
    if verdict is not None:
        rec |= verdict.audit_fields()
        if event["decision"] != verdict.action:  # inspect() raised the outcome to MONITOR
            rec["pre_execution_decision"] = verdict.action
    else:
        unverified = call.agent == "unverified"
        rec |= {
            "signals": [
                {
                    "id": "identity_unverified",
                    "severity": "critical",
                    "detail": "missing, unknown or mismatched agent credential",
                }
            ]
            if unverified
            else [],
            "policy_ids": ["P-IDENTITY"] if unverified else [],
            "risk_score": 100 if unverified else 0,
            "remediation": "Present the agent's own token with its own agent id." if unverified else "",
        }
    if event.get("flag"):
        rec["post_execution_flag"] = event["flag"]
    if info:
        rec["output_analysis"] = info
    output = str(event.get("output", ""))
    rec["output_preview"] = output[:500]
    audit.append(json.loads(json.dumps(rec, default=str)))
