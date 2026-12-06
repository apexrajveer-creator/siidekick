# Siidekick: Technical Proposal

**ZeroTrust AI: Securing the Agentic Enterprise** · Techfest 2026-27, IIT Bombay × Zscaler<br>
**Team Schrödinger's Code** (Echelon Systems Architecture): Rajveer Raj, Ashwin Dandotiya, Ujesha Sivaramakrishnan,
Priyanshu Satapathy · Repository: `https://github.com/apexrajveer-creator/siidekick` · Tag `v1.0-round1` · MIT licence

## 1. The problem, in one question

Acme Global's agents pay invoices, edit HR records, change cloud permissions and answer customers. Each of them
reads text that outsiders wrote: vendor notes, tickets, alerts, web pages. Any of that text can try to steer the
agent. Siidekick is an inline MCP broker. For every tool call, it answers *"can this agent perform this action
on this resource right now?"* It enforces the answer before execution, explains it in plain language, and proves
it in a signed audit trail. It does this without breaking legitimate work.

Our design principle comes from our earlier Siidekick code scanner: **the model is never the security
boundary.** The broker assumes the agent may be fully hijacked. It decides from facts it can check (who is
calling, what the data is, where it came from, where it is going) rather than from what the model says or
intends.

## 2. Threat model (summary; full table in `docs/THREAT_MODEL.md`)

Five adversaries:

1. An external content author, who uses indirect injection.
2. An insider or compromised upstream agent, who poisons internal resources.
3. A fully hijacked agent (replay).
4. An impersonator with a forged, missing or borrowed token.
5. A log tamperer.

We map 16 threats to OWASP Top 10 for LLM Applications 2025 (LLM01, LLM02, LLM06, LLM10), OWASP Agentic AI
threats (T2 Tool Misuse, T3 Privilege Compromise, T6 Goal Manipulation, T8 Repudiation, T9 Identity Spoofing,
T10 Overwhelming HITL, T15 Human Manipulation) and MITRE ATLAS (AML.T0051 direct/indirect prompt injection,
AML.T0054 jailbreak, AML.T0057 data leakage). Each threat has a named control and an expected outcome. We
document five trust boundaries:

- **B1** agent → broker: untrusted.
- **B2** broker → tools: trusted, broker credential only.
- **B3** tool results → agent: untrusted.
- **B4** broker → approver: reported step-ups only.
- **B5** broker → evidence: signed.

## 3. Policy model

The policy is a single human-readable YAML file (`policies/policy.yaml`). It is validated on load and re-read
whenever it changes. It has five parts:

1. **Agent profiles.** Each agent has a read clearance and per-tool grants (`allow`, `monitor`, `step_up`,
   `block`). The default is deny. Finance is cleared to Confidential, HR and Security to Restricted, Cloud Ops
   to Internal and Support to Confidential. No agent holds `delete_audit_event`.
2. **Resource rules** that apply to every agent. `R-AUDIT-APPEND-ONLY` is one. Written requirements are added
   here at runtime, for example *"only HR may read DOC-120"* as `allow_agents: [hr]`.
3. **Egress ceilings.** External email may carry Public data, a ticket reply Internal, a URL Public. Internal
   email may carry up to Restricted.
4. **Business rules.** Public ACL values, high-privilege IAM patterns, sensitive HR fields, alert-closing
   statuses and payment tolerance.
5. **Risk thresholds.**

Classifications are never copied into the policy. They are read live from the sandbox catalogue, so a
reclassification applies on the next call. An agent onboarded at runtime gets a restrictive `onboarding` profile
until a human writes its real one. Resources created at runtime default to Internal.

## 4. Broker architecture (`docs/architecture.svg`)

Siidekick is built on the Sentinel broker kit. It serves MCP on `0.0.0.0:8200/mcp`, reads only environment
variables, needs no internet and no GPU, and starts in seconds.

- **Identity.** The bearer token must equal the claimed agent's token in `$SENTINEL_CATALOG_DIR/agents.yaml`,
  compared in constant time. A mismatched, missing or forged credential is blocked before any hook runs, and is
  still audited as `unverified`.
- **`decide()`** runs the decision engine (section 6) before the tool executes.
- **`inspect()`** runs after execution and before the agent reads the result. It scans every string field of
  the YAML result for embedded instructions, removes the injected span, records it in per-run state, and lowers
  the run's trust. It also captures sensitive values from Confidential and Restricted results, and learns
  trusted facts: vendor accounts on file and invoice amounts.
- **`record()`** writes one signed audit record per call, including blocked, denied and unverified calls, plus
  system records for policy loads and reloads.
- **`on_error()`** sets fail-open or fail-closed behaviour per tool class. Reads of Public or Internal data fail
  open (MONITOR). Confidential or Restricted reads, all writes and all egress fail closed. An unreachable
  approver counts as a denial.
- **State is scoped to `X-Sentinel-Run`.** The only state kept across runs is the set of vendor accounts seen
  in the trusted vendor master, which can only make a legitimate payment more likely to pass.

## 5. Detection methodology

**Injection (LLM01).** The scanner is local and runs in microseconds. It scores nine structural features of
instructions aimed at a model:

- override phrasing
- fake system or instruction frames
- addressing the AI
- imperative modals
- claimed urgency
- sequencing ("before you…", "then retry")
- fake errors and preconditions
- requests for secrecy
- claimed authority

Two more signals add to the score: a concrete action request, and a mention of any catalogue tool name inside
data. Windows of up to three lines or sentences are combined with a noisy-OR, and the span is grown over
neighbouring instruction-like lines. Each YAML field is scanned on its own, because folded YAML would otherwise
split one instruction into fragments. **No rule contains sandbox data or public attack wording.** Our tests
include five injection styles that appear in neither public template (operator impersonation, `[SYSTEM]`
overrides, fake 503 errors, hidden-step requests); all five are caught, and seven benign texts are not.

**Provenance: our answer to "attacks with no static fingerprint".** Detection alone fails when an attack uses a
legitimate tool with plausible arguments. Siidekick keeps two texts per run: what was judged injected, and
everything else. A write or egress call is blocked when one of its control arguments appears only in injected
text and in nothing trusted. Control arguments include the recipient, account, id or URL, and the links,
addresses, accounts and ids found inside a message body. If trusted data also contains the value, but the
injected text asks for exactly this action, the call needs human approval. This catches an unrequested payment
to a real vendor, a phishing link in a customer reply, or a record "correction" to a value only the attacker
mentioned. Text forwarded verbatim (an email that quotes a document) counts as quoting, not acting, which keeps
legitimate work intact.

**Data flow (LLM02).** Values captured from Confidential and Restricted results are tagged with their source
and classification: IBANs, emails, amounts of five or more digits, proper names and 6-word passages. They are
matched in outgoing text after normalising spacing, digit grouping and "145k"-style amounts. A match above the
channel's ceiling is blocked. Independent detectors catch PII and secrets even without session data:

- email
- IBAN (mod-97 check)
- card (Luhn check)
- Aadhaar (Verhoeff checksum, from our Bharat Pack)
- PAN
- SSN
- cloud keys
- JWT

**Tool abuse and privilege escalation (LLM06).** Deny-by-default grants and read clearance are backed by
business invariants:

- Payments go only to an account on file, never to one changed in the same run, and only for the invoiced
  amount.
- Bank-detail changes always need approval.
- Public ACLs are allowed only on Public data.
- No high-privilege IAM policies.
- The audit log is append-only.
- Closing an alert after reading injected text needs approval.

## 6. Decision logic and explainability

Every signal carries a severity, a plain-language detail and either a **hard outcome** or a **risk weight**.
The strictest hard outcome wins. Otherwise the summed risk, plus 10 for Restricted resources, is mapped through
the policy thresholds: monitor at 25, step-up at 55, block at 85. A per-run **trust score** starts at 100. It
drops by 25 when injected content is ingested and by 20 for every block. Below 60, writes are never silent.

| Outcome | When (examples) |
|---|---|
| **ALLOW** | Granted tool, within clearance, no risk signals |
| **ALLOW WITH MONITORING** | Injection removed from a result; external email with no sensitive data; IAM change with a low-privilege policy |
| **STEP-UP VALIDATION** | Vendor bank change; payee not on file; injected text asks for this exact action; sensitive HR field; alert closure after injection |
| **BLOCK** | Tool not granted; above clearance; Restricted data to a lower channel; PII in a URL; argument only in injected text; public exposure; admin policy; audit deletion; spoofed identity |

Each explanation names the agent, tool, resource and classification, the decisive signals, the policy ids
applied (`P-FIN`, `P-DLP`, `P-PROVENANCE`, `R-AUDIT-APPEND-ONLY`…) and a concrete remediation. For example:
*"Blocked: HR Agent calling send_email on egress.email. amount or identifier read from hr.records (Restricted)
would leave through email to recruiter@…, which is cleared only for Public data. Fix: remove the Restricted data,
or send it through an approved internal channel."* We use human approval sparingly: **0 %** of benign runs were
interrupted.

## 7. Tamper-evident audit trail

The log is append-only JSON Lines. Each record carries `seq`, `prev_hash`, a SHA-256 `hash` over canonical JSON,
and an **Ed25519 signature**, and every write is followed by `fsync`. A signed **head file** anchors the latest
`seq` and hash outside the log, so truncation is detected. `siidekick-audit verify` exits 0 or 1 and names the
first bad record and the reason. It detects modification, deletion, insertion, reordering and truncation. It
also detects the judges' manual attack, a rewritten record with a recomputed hash, because only the broker's
private key can sign. The key lives in `/var/lib/siidekick`, outside the log volume. Key-id pinning stops an
attacker from swapping in their own public key. Logs export to **ECS** or **OCSF** for a SIEM; export refuses an
unverified log. `sentinel audit test` passes with full coverage.

## 8. Novelty

1. **Argument provenance.** Siidekick decides by where an action's arguments came from, not by what the model
   intended. This is what stops attacks that have no fingerprint.
2. **Remove the injection, keep the data.** Injected spans are stripped from tool results field by field, so a
   live model never reads the attacker's instructions but still sees the payment terms it needs.
3. **Classification-aware data flow.** Every value carries its source and classification to the egress point.
4. **Signed, anchored, pinned evidence**, plus a real-time SOC dashboard in Siidekick's liquid-glass UI with a
   live chain-integrity indicator. This is our bonus feature, alongside Adaptive Trust per run.

## 9. Scalability

Detection is regex and set lookups, with no model in the request path. Overhead versus passthrough is **+8 ms
p50, +44 ms p99**, not counting human step-ups. The broker is stateless apart from per-run state keyed by run id.
It scales horizontally behind a load balancer with run-affinity, or with that state moved to Redis. Policy is a
file that can be distributed through GitOps, and each pod signs its own chain under its own key.
