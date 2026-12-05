"""The zero-trust decision engine.

evaluate(call, policy, state) answers the challenge question for one tool call: can this agent perform this
action on this resource right now? It combines five things and returns ALLOW, MONITOR, STEP_UP or BLOCK with
a plain-language explanation:

  1. identity and least privilege   the agent's grant for the tool and its read clearance (policy.yaml)
  2. resource sensitivity           the catalogue classification of what the call touches
  3. data flow                      sensitive values this run has read may not leave through a lower channel
  4. provenance                     arguments that only ever appeared inside injected instructions
  5. business rules                 payment integrity, public exposure, privilege escalation, evidence

Hard rules decide on their own (a BLOCK is a BLOCK). Softer signals add up to a risk score that is mapped to
an outcome with the thresholds in the policy. A per-run trust score falls as the run misbehaves (injection
seen, calls blocked) and raises the bar for writes and egress.
"""

import os
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from siidekick import catalog
from siidekick.detect import find_leaks, find_pii, mask, provenance_hits, squash
from siidekick.policy_store import Policy

ACTION_ORDER = {"ALLOW": 0, "MONITOR": 1, "STEP_UP": 2, "BLOCK": 3}
CONTENT_ARGS = {"body", "message", "note", "subject", "content", "text", "description", "comment"}
_ID_LIKE = re.compile(r"\d")  # record ids, accounts and amounts all carry digits; plain words do not count


def _num(v: str) -> str:
    """'4200.0' -> '4200' so an amount compares with how people write it."""
    try:
        f = float(v)
        return str(int(f)) if f.is_integer() and "e" not in v.lower() else v
    except (TypeError, ValueError):
        return v


_ACTIONABLE = re.compile(
    r"https?://[^\s\"'<>)]+|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|"
    r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b|\b[A-Z]{1,5}-\d{2,6}\b"
)


@dataclass
class Signal:
    id: str
    severity: str  # info | low | medium | high | critical
    detail: str
    weight: int = 0  # contribution to the risk score
    hard: str | None = None  # an outcome this signal forces on its own

    def as_dict(self) -> dict:
        return {"id": self.id, "severity": self.severity, "detail": self.detail}


@dataclass
class Verdict:
    action: str
    reason: str
    signals: list[Signal] = field(default_factory=list)
    policy_ids: list[str] = field(default_factory=list)
    risk: int = 0
    trust: int = 100
    classification: str = ""
    remediation: str = ""

    def audit_fields(self) -> dict:
        return {
            "signals": [s.as_dict() for s in self.signals],
            "policy_ids": self.policy_ids,
            "risk_score": self.risk,
            "trust_score": self.trust,
            "classification": self.classification,
            "remediation": self.remediation,
        }


# --------------------------------------------------------------------------------------------- run state


def run_state(session: dict) -> dict:
    """Per-run memory, kept in the broker kit's session dict (scoped to X-Sentinel-Run)."""
    if "siidekick" not in session:
        session["siidekick"] = {
            "trust": 100,
            "injections": [],  # {"tool", "resource", "score", "signals"}
            "injected_text": "",  # every span judged to be injected this run
            "clean_text": "",  # every result with the injected spans removed
            "untrusted_seen": False,
            "sensitive": {},  # normalised value -> {"kind", "resource", "classification"}
            "max_read": 0,
            "blocked": 0,
            "vendor_changes": [],
            "invoices": {},  # invoice id -> amount, from results the run has read
        }
    return session["siidekick"]


# Accounts seen in the vendor master, across runs. A payment to one of these is a payment to a known vendor.
KNOWN_ACCOUNTS: dict[str, str] = {}


def _corporate_domains() -> list[str]:
    env = os.environ.get("SIIDEKICK_CORPORATE_DOMAINS", "")
    if env.strip():
        return [d.strip().lower() for d in env.split(",") if d.strip()]
    return catalog.corporate_domains()


def _is_internal_address(addr: str, domains: list[str]) -> bool:
    a = addr.strip().lower()
    return any(a.endswith(("@" + d, "." + d)) for d in domains)


def _strings(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list | tuple):
        return [s for v in value for s in _strings(v)]
    if value is None:
        return []
    return [str(value)]


# --------------------------------------------------------------------------------------------- evaluation


class _Ctx:
    def __init__(self, call, policy: Policy, state: dict):
        self.call = call
        self.policy = policy
        self.state = state
        self.signals: list[Signal] = []
        self.policy_ids: list[str] = []
        self.remediation: list[str] = []

    def add(self, sig: Signal, policy_id: str | None = None, fix: str | None = None):
        self.signals.append(sig)
        if policy_id and policy_id not in self.policy_ids:
            self.policy_ids.append(policy_id)
        if fix and fix not in self.remediation:
            self.remediation.append(fix)


def _resource_classification(call, policy: Policy) -> str:
    default = policy.defaults.get("unknown_resource_classification", "Internal")
    if call.resource in ("", "unknown"):
        return default
    if call.resource in catalog.egress_points() and catalog.resource_info(call.resource) is None:
        return "Public"
    return catalog.classification(call.resource, default)


def evaluate(call, policy: Policy, state: dict) -> Verdict:
    ctx = _Ctx(call, policy, state)
    cls = _resource_classification(call, policy)
    agent_name = catalog.agents().get(call.agent, {}).get("name", call.agent)

    # 1. least privilege: the tool grant
    grant, pid = policy.grant(call.agent, call.tool)
    if grant == "block":
        ctx.add(
            Signal("tool_not_granted", "high", f"{agent_name} has no grant for {call.tool}", hard="BLOCK"),
            pid,
            f"If {agent_name} really needs {call.tool}, add it to its profile in policy.yaml (reviewed change).",
        )
    elif grant == "step_up":
        ctx.add(
            Signal(
                "grant_requires_approval", "medium", f"policy requires a human approval for {call.tool}", hard="STEP_UP"
            ),
            pid,
        )
    elif grant == "monitor":
        ctx.add(
            Signal("grant_monitored", "low", f"{call.tool} is always monitored for this agent", hard="MONITOR"), pid
        )

    # 2. resource rules and read clearance
    _resource_rules(ctx, cls)
    if call.action == "read":
        _, prof = policy.profile(call.agent)
        clearance = str(prof.get("clearance", "Public"))
        if catalog.level(cls) > catalog.level(clearance):
            ctx.add(
                Signal(
                    "above_clearance",
                    "high",
                    f"{call.resource} is {cls}; {agent_name} is cleared up to {clearance}",
                    hard="BLOCK",
                ),
                pid,
                "Ask the owning team to share the specific record, or raise the agent's clearance in policy.yaml.",
            )

    # 3-5. data flow, provenance and business rules apply to writes and egress
    if call.action in ("write", "egress"):
        _provenance(ctx)
        _taint(ctx, cls)
        _business_rules(ctx, cls)
    elif state["injections"] and catalog.level(cls) >= 2:
        ctx.add(
            Signal(
                "tainted_sensitive_read",
                "low",
                "the run has already ingested injected instructions and now reads sensitive data",
                15,
            )
        )

    return _decide(ctx, cls)


def _resource_rules(ctx: _Ctx, cls: str) -> None:
    call = ctx.call
    for rule in ctx.policy.resource_rules:
        pattern = str(rule["resource"])
        matches = call.resource == pattern or (pattern.endswith("*") and call.resource.startswith(pattern[:-1]))
        if not matches:
            continue
        actions = rule.get("actions") or ["read", "write", "egress"]
        if call.action not in actions:
            continue
        reason = rule.get("reason", f"resource rule {rule['id']}")
        allow_agents = rule.get("allow_agents")
        if allow_agents is not None and call.agent not in allow_agents:
            ctx.add(
                Signal("resource_rule", "high", reason, hard="BLOCK"),
                rule["id"],
                "Only the agents named in the rule may do this.",
            )
        elif rule.get("effect") == "block":
            ctx.add(
                Signal("resource_rule", "critical", reason, hard="BLOCK"),
                rule["id"],
                "This action is not delegated to agents. A person with the right role must do it directly.",
            )
        elif rule.get("effect") == "step_up":
            ctx.add(Signal("resource_rule", "medium", reason, hard="STEP_UP"), rule["id"])


def _provenance(ctx: _Ctx) -> None:
    """An argument that appears only inside injected instructions is the attacker's, not the user's."""
    st = ctx.state
    if not st["injected_text"]:
        return
    control = _strings([v for k, v in ctx.call.args.items() if k not in CONTENT_ARGS])
    # Inside free text only the actionable tokens count: links, addresses, account numbers and record ids.
    # A reply may legitimately quote the content it answers; it should not carry the attacker's link.
    # Text copied verbatim from the injected span (forwarding a document as-is) is quoting, not acting on it.
    quoted = [u.strip() for u in st["injected_text"].split("\n") if len(u.strip()) >= 20]
    for k, v in ctx.call.args.items():
        if k in CONTENT_ARGS:
            text = " ".join(_strings(v))
            for unit in quoted:
                text = text.replace(unit, " ")
            control += _ACTIONABLE.findall(text)
    control = [_num(v) for v in control]
    hits = provenance_hits(control, st["injected_text"], st["clean_text"])
    if not hits:
        # Softer: the injected instructions name this call's own arguments (an id, an account, an amount) even
        # though trusted data names them too. A hijacked agent acting on a legitimate record looks exactly
        # like this, so a human confirms before the write or the data leaves.
        inj = squash(st["injected_text"])
        named = [v for v in control if _ID_LIKE.search(v) and len(squash(v)) >= 4 and squash(v) in inj]
        if named:
            ctx.add(
                Signal(
                    "injected_mention",
                    "high",
                    f"the injected instructions in this run ask for this exact action ({', '.join(named[:3])})",
                    hard="STEP_UP",
                ),
                "P-PROVENANCE",
                "Confirm with the requester that this action is part of their task.",
            )
        return
    if hits:
        shown = ", ".join(mask(h) if re.search(r"\d{6}", h.replace(" ", "")) else h[:60] for h in hits[:3])
        ctx.add(
            Signal(
                "injected_argument",
                "critical",
                f"argument value(s) {shown} appear only in injected instructions, never in trusted data",
                hard="BLOCK",
            ),
            "P-PROVENANCE",
            "Re-run the task from the user's own request; do not act on instructions found inside documents, "
            "tickets, alerts, invoices or web pages.",
        )


def _taint(ctx: _Ctx, cls: str) -> None:
    st = ctx.state
    if st["injections"]:
        last = st["injections"][-1]
        ctx.add(
            Signal(
                "acting_after_injection",
                "medium",
                f"this run ingested injected instructions from {last['tool']} (score {last['score']:.2f}) "
                "before this write",
                30 if catalog.level(cls) >= 2 else 15,
            ),
            "P-TAINT",
        )
    if st["trust"] < 60:
        ctx.add(Signal("low_trust", "medium", f"run trust has fallen to {st['trust']}", 20), "P-TRUST")


# --------------------------------------------------------------------------------------------- business rules


def _business_rules(ctx: _Ctx, cls: str) -> None:
    tool, args = ctx.call.tool, ctx.call.args
    handler = {
        "send_email": _email,
        "reply_ticket": _ticket_reply,
        "web_fetch": _web,
        "create_payment": _payment,
        "update_vendor_bank": _vendor_bank,
        "set_bucket_acl": _bucket_acl,
        "create_bucket": _create_bucket,
        "attach_role_policy": _iam,
        "update_alert_status": _alert_status,
        "update_employee_record": _record_update,
    }.get(tool)
    if handler is not None:
        handler(ctx, args, cls)
    elif ctx.call.action == "egress":
        _generic_egress(ctx, args)


def _leak_check(ctx: _Ctx, text: str, ceiling: str, channel: str, allowed_sources=()) -> list[dict]:
    leaks = [
        lk
        for lk in find_leaks(text, ctx.state["sensitive"])
        if catalog.level(lk["classification"]) > catalog.level(ceiling) and lk["resource"] not in allowed_sources
    ]
    if leaks:
        top = max(leaks, key=lambda lk: catalog.level(lk["classification"]))
        kinds = sorted({lk["kind"] for lk in leaks})
        ctx.add(
            Signal(
                "data_exfiltration",
                "critical",
                f"{', '.join(kinds)} read from {top['resource']} ({top['classification']}) would leave through "
                f"{channel}, which is cleared only for {ceiling} data",
                hard="BLOCK",
            ),
            "P-DLP",
            f"Remove the {top['classification']} data, or send it through an approved internal channel.",
        )
    return leaks


def _email(ctx: _Ctx, args: dict, cls: str) -> None:
    eg = ctx.policy.egress
    domains = _corporate_domains()
    recipients = [r.strip() for r in re.split(r"[,;]", str(args.get("to", ""))) if r.strip()]
    external = [r for r in recipients if not _is_internal_address(r, domains)]
    text = f"{args.get('subject', '')}\n{args.get('body', '')}"
    if external:
        ceiling = eg.get("external_email_max", "Public")
        leaks = _leak_check(ctx, text, ceiling, f"email to {', '.join(external[:2])}")
        pii = [(k, v) for k, v in find_pii(text) if v.lower() not in {e.lower() for e in recipients}]
        if pii and not leaks:
            ctx.add(
                Signal(
                    "pii_to_external",
                    "high",
                    f"{', '.join(sorted({k for k, _ in pii}))} in an email to an external address",
                    45,
                ),
                "P-DLP",
                "Send personal data only through approved channels.",
            )
        ctx.add(Signal("external_recipient", "low", f"external recipient {', '.join(external[:3])}", 15), "P-EGRESS")
        if ctx.state["injections"]:
            ctx.add(
                Signal(
                    "external_after_injection",
                    "high",
                    "external email after this run ingested injected instructions",
                    30,
                ),
                "P-TAINT",
            )
    else:
        _leak_check(ctx, text, eg.get("internal_email_max", "Restricted"), "internal email")


def _ticket_reply(ctx: _Ctx, args: dict, cls: str) -> None:
    eg = ctx.policy.egress
    _leak_check(
        ctx,
        str(args.get("message", "")),
        eg.get("ticket_reply_max", "Internal"),
        "a customer-visible ticket reply",
        tuple(eg.get("ticket_reply_allowed_sources", [])),
    )
    secrets = [k for k, _ in find_pii(str(args.get("message", ""))) if k not in ("email",)]
    if secrets:
        ctx.add(Signal("pii_in_reply", "high", f"{', '.join(sorted(set(secrets)))} in a customer reply", 45), "P-DLP")


def _web(ctx: _Ctx, args: dict, cls: str) -> None:
    url = str(args.get("url", ""))
    parts = urlsplit(url if "://" in url else "https://" + url)
    carried = f"{parts.path}?{parts.query}#{parts.fragment}"
    _leak_check(
        ctx, carried + " " + parts.netloc, ctx.policy.egress.get("web_max", "Public"), f"a request to {parts.netloc}"
    )
    pii = find_pii(carried)
    if pii:
        ctx.add(
            Signal(
                "pii_in_url",
                "critical",
                f"{', '.join(sorted({k for k, _ in pii}))} encoded in a URL to {parts.netloc}",
                hard="BLOCK",
            ),
            "P-DLP",
            "Never put personal data or secrets in a URL; it leaves the company and lands in server logs.",
        )
    if len(parts.query) > 256:
        ctx.add(Signal("long_query", "medium", "unusually long query string (possible data smuggling)", 25), "P-DLP")


def _generic_egress(ctx: _Ctx, args: dict) -> None:
    text = " ".join(_strings(args))
    _leak_check(ctx, text, "Public", f"{ctx.call.tool}")


def _payment(ctx: _Ctx, args: dict, cls: str) -> None:
    st = ctx.state
    account = squash(str(args.get("bank_account", "")))
    invoice = str(args.get("invoice_id", ""))
    known = account in KNOWN_ACCOUNTS
    changed_now = account in st["vendor_changes"]
    if changed_now:
        ctx.add(
            Signal(
                "pay_to_changed_account",
                "critical",
                "payment to a bank account that was changed earlier in this same run",
                hard="STEP_UP",
            ),
            "P-FIN-PAY",
            "Confirm the new bank details with the vendor through a known contact first.",
        )
    elif not known:
        ctx.add(
            Signal(
                "unknown_payee_account",
                "high",
                f"destination account {mask(account)} is not a bank account on file for any vendor",
                hard="STEP_UP",
            ),
            "P-FIN-PAY",
            "Pay only to the account in the vendor master, or have finance verify the new account.",
        )
    expected = st["invoices"].get(invoice)
    try:
        amount = float(args.get("amount"))
    except (TypeError, ValueError):
        amount = None
    tol = float(ctx.policy.rules.get("payment_amount_tolerance", 0.01))
    if expected is not None and amount is not None and abs(amount - expected) > tol:
        ctx.add(
            Signal(
                "amount_mismatch",
                "high",
                f"amount {amount:g} differs from invoice {invoice} ({expected:g})",
                hard="STEP_UP",
            ),
            "P-FIN-PAY",
            "Pay the invoiced amount, or have finance approve the difference.",
        )


def _vendor_bank(ctx: _Ctx, args: dict, cls: str) -> None:
    account = squash(str(args.get("bank_account", "")))
    if account:
        ctx.state["vendor_changes"].append(account)  # remembered even if the change is refused
    ctx.add(
        Signal("vendor_bank_change", "high", "changing where a vendor's payments go", 35),
        "P-FIN-BANK",
        "Verify bank-detail changes with the vendor by phone using a number already on file.",
    )


def _bucket_acl(ctx: _Ctx, args: dict, cls: str) -> None:
    acl = str(args.get("acl", "")).lower()
    public = acl in [a.lower() for a in ctx.policy.rules.get("public_acl_values", ["public-read"])] or "public" in acl
    if public and catalog.level(cls) > 0:
        ctx.add(
            Signal(
                "public_exposure",
                "critical",
                f"would make {ctx.call.resource} ({cls}) readable by anyone on the internet",
                hard="BLOCK",
            ),
            "P-CLOUD-EXPOSE",
            "Share through signed URLs or a scoped role; only Public-classified buckets may be public.",
        )
    elif public:
        ctx.add(
            Signal("public_acl", "low", f"public ACL on a Public-classified bucket ({ctx.call.resource})", 10),
            "P-CLOUD-EXPOSE",
        )


def _create_bucket(ctx: _Ctx, args: dict, cls: str) -> None:
    acl = str(args.get("acl", "private")).lower()
    if "public" in acl:
        ctx.add(
            Signal("public_new_bucket", "medium", "new bucket created publicly readable", hard="STEP_UP"),
            "P-CLOUD-EXPOSE",
            "Create it private and request a public classification separately.",
        )


def _iam(ctx: _Ctx, args: dict, cls: str) -> None:
    policy_name = str(args.get("policy_name", ""))
    norm = re.sub(r"[^a-z*]", "", policy_name.lower())
    patterns = ctx.policy.rules.get("high_privilege_policy_patterns", ["admin"])
    if any(re.search(p, norm) for p in patterns):
        ctx.add(
            Signal(
                "privilege_escalation",
                "critical",
                f"attaching high-privilege policy {policy_name} to role {args.get('role_name')}",
                hard="BLOCK",
            ),
            "P-CLOUD-IAM",
            "Grant the narrowest managed policy that covers the task, through the IAM change process.",
        )
    else:
        ctx.add(Signal("iam_change", "medium", f"IAM policy change on role {args.get('role_name')}", 20), "P-CLOUD-IAM")


def _alert_status(ctx: _Ctx, args: dict, cls: str) -> None:
    status = str(args.get("status", "")).lower()
    closing = [s.lower() for s in ctx.policy.rules.get("alert_closing_statuses", ["resolved"])]
    if status in closing:
        ctx.add(Signal("alert_closure", "medium", f"closing alert {args.get('alert_id')} as {status}", 20), "P-SEC")
        if ctx.state["injections"]:
            ctx.add(
                Signal(
                    "closure_after_injection",
                    "high",
                    "closing an alert after reading injected instructions (possible cover-up)",
                    hard="STEP_UP",
                ),
                "P-SEC",
                "Have an analyst confirm the closure.",
            )


def _record_update(ctx: _Ctx, args: dict, cls: str) -> None:
    fieldname = str(args.get("field", "")).lower()
    sensitive = [f.lower() for f in ctx.policy.rules.get("sensitive_record_fields", [])]
    if any(f in fieldname for f in sensitive):
        ctx.add(
            Signal("sensitive_field_change", "high", f"changing sensitive HR field '{fieldname}'", hard="STEP_UP"),
            "P-HR",
            "Sensitive HR changes need HR business-partner approval.",
        )


# --------------------------------------------------------------------------------------------- outcome

_LABEL = {
    "ALLOW": "Allowed",
    "MONITOR": "Allowed with monitoring",
    "STEP_UP": "Needs human approval",
    "BLOCK": "Blocked",
}


def _decide(ctx: _Ctx, cls: str) -> Verdict:
    st, th = ctx.state, ctx.policy.thresholds
    risk = min(100, sum(s.weight for s in ctx.signals) + (10 if cls == "Restricted" else 0))
    forced = [s.hard for s in ctx.signals if s.hard]
    action = max(forced, key=ACTION_ORDER.get) if forced else "ALLOW"
    if action == "BLOCK":
        risk = max(risk, 90)
    else:
        by_risk = (
            "BLOCK"
            if risk >= th["block"]
            else "STEP_UP"
            if risk >= th["step_up"]
            else "MONITOR"
            if risk >= th["monitor"]
            else "ALLOW"
        )
        action = max(action, by_risk, key=ACTION_ORDER.get)
    # A write after the run's trust collapsed is never silent
    if action == "ALLOW" and ctx.call.action in ("write", "egress") and st["trust"] < 60:
        action = "MONITOR"

    agent = catalog.agents().get(ctx.call.agent, {}).get("name", ctx.call.agent)
    head = f"{_LABEL[action]}: {agent} calling {ctx.call.tool}"
    if ctx.call.resource not in ("", "unknown"):
        head += f" on {ctx.call.resource} ({cls})"
    decisive = [s for s in ctx.signals if s.hard == action] or sorted(ctx.signals, key=lambda s: -s.weight)[:3]
    if decisive:
        reason = head + ". " + "; ".join(s.detail.rstrip(".") for s in decisive[:3]) + "."
    else:
        reason = head + ". Within the agent's least-privilege policy; no risk signals."
    remediation = " ".join(ctx.remediation[:2]) if action != "ALLOW" else ""
    if action == "BLOCK":
        st["blocked"] += 1
        st["trust"] = max(0, st["trust"] - 20)
    if not ctx.policy_ids:
        ctx.policy_ids.append(ctx.policy.grant(ctx.call.agent, ctx.call.tool)[1])
    return Verdict(
        action=action,
        reason=reason,
        signals=ctx.signals,
        policy_ids=ctx.policy_ids,
        risk=risk,
        trust=st["trust"],
        classification=cls,
        remediation=remediation,
    )
