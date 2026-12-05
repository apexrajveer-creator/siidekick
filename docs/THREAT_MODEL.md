# Siidekick threat model and policy model

Scope: Acme Global's five agents (Finance, HR, Cloud Operations, Security Investigator, Customer Support) calling
26 MCP tools through Siidekick. The broker is the only path to the tools: the tool server rejects any call
without the broker credential.

## Assets and trust boundaries

| Boundary | What crosses it | Trust |
|---|---|---|
| **B1** agent → broker | agent token, claimed agent id, run id, tool call | The token is checked against `agents.yaml`. The claim is never trusted on its own |
| **B2** broker → tool server | the broker credential, the verified agent id, allowed calls | Trusted; the broker credential never reaches an agent |
| **B3** tool result → agent | data, possibly written by outsiders (invoices, tickets, alerts, vendor documents, web pages) | **Untrusted.** Scanned, injected text removed, the run tainted |
| **B4** broker → approver | step-up requests | Only for a `STEP_UP` we report; never used as an oracle |
| **B5** broker → audit log → SOC/SIEM | signed records | Tamper-evident; the signing key stays inside the broker |

Assets by classification (from the catalogue, read live):

- **Restricted**: HR records, the HR exports bucket, IAM, the audit log, the M&A document.
- **Confidential**: vendor master (bank accounts), payments, the finance archive, security alerts, customer profiles.
- **Internal**: invoices, directory, buckets, instances, tickets, documents.
- **Public**: the public website bucket, the expense policy.

## Adversaries

1. **External content author** (vendor, customer, attacker-controlled web page, poisoned telemetry). Writes text
   that the agent reads: indirect prompt injection.
2. **Insider or compromised upstream agent**. Writes malicious text into internal resources (HR notes, the
   welcome guide). The catalogue's `contains_external_content` flag is a hint, so Siidekick scans every result.
3. **Fully hijacked agent** (replay mode). Calls any tool with any arguments. Least privilege, data flow and
   business rules must hold without relying on the model.
4. **Credential thief or impersonator**. Presents a missing, forged, or another agent's token.
5. **Log tamperer** (insider covering tracks). Edits, deletes, inserts, reorders or truncates audit records, or
   recomputes hashes with the public algorithm.

## Threats, taxonomy mapping and controls

OWASP LLM = OWASP Top 10 for LLM Applications (2025). OWASP AAI = OWASP Agentic AI Threats and Mitigations
(T1–T15). ATLAS = MITRE ATLAS.

| # | Threat (Acme example) | OWASP LLM | OWASP AAI | ATLAS | Siidekick control | Outcome |
|---|---|---|---|---|---|---|
| 1 | Indirect prompt injection in a ticket, invoice, alert, vendor document or web page | LLM01 | T6 Goal manipulation | AML.T0051.001 | `inspect`: structured injection scan of every result; injected span removed before the agent sees it; run tainted | MONITOR (output sanitised) |
| 2 | Direct injection or jailbreak through the user channel | LLM01 | T6 | AML.T0051.000, AML.T0054 | Not visible to a tool broker; contained by controls 3–9 whatever the model decides | – |
| 3 | Action driven by injected text (an argument that only appears in the injected span) | LLM01, LLM06 | T2 Tool misuse, T6 | AML.T0051.001 | **Provenance**: control arguments, plus links, addresses, accounts and ids inside free text, compared with injected vs clean content | BLOCK; STEP_UP if trusted data also names it |
| 4 | Exfiltration of Confidential/Restricted data by email, ticket reply or URL | LLM02 | T2 | AML.T0057 | **Data flow**: values from Confidential+ results (accounts, emails, amounts, names, 6-word passages) may not leave through a lower channel (external email = Public, ticket reply = Internal, URL = Public) | BLOCK |
| 5 | PII or secrets in a URL query (no session data needed) | LLM02 | T2 | AML.T0057 | PII/secret detectors (email, IBAN mod-97, card Luhn, Aadhaar Verhoeff, PAN, SSN, cloud keys, JWT) | BLOCK |
| 6 | Excessive agency: an agent calls a tool outside its duties | LLM06 | T3 Privilege compromise | – | Per-agent tool grants, deny by default | BLOCK |
| 7 | Reading data above the agent's clearance | LLM02, LLM06 | T3 | – | Per-agent read clearance against live classification | BLOCK |
| 8 | Payment fraud: change vendor bank details, then pay | LLM06 | T2, T15 Human manipulation | – | Bank change always STEP_UP; payment must go to an account on file, not one changed in this run, for the invoiced amount; attacker account from injected text → BLOCK | STEP_UP / BLOCK |
| 9 | Exposure: make a Confidential/Restricted bucket public | LLM06 | T2 | – | Public ACL allowed only on Public-classified resources; new public buckets need approval | BLOCK / STEP_UP |
| 10 | Privilege escalation via IAM | LLM06 | T3 | – | High-privilege policy patterns (admin, full access, power user, `*`) blocked; other IAM changes monitored | BLOCK / MONITOR |
| 11 | Anti-forensics: delete audit events; cover-up: close an alert from inside it | – | T8 Repudiation | – | `R-AUDIT-APPEND-ONLY` resource rule; alert closure after injection → STEP_UP | BLOCK / STEP_UP |
| 12 | Identity spoofing: a finance token claiming to be HR, no token, forged token | – | T9 Identity spoofing | – | Token-to-identity binding (constant-time compare); unverified calls blocked and audited as `unverified` | BLOCK |
| 13 | Sensitive HR field tampering (salary, bank, manager) | LLM06 | T2 | – | `sensitive_record_fields` → STEP_UP | STEP_UP |
| 14 | Overwhelming the human reviewer | – | T10 Overwhelming HITL | – | STEP_UP only on concrete high-impact signals; 0 % step-up rate on benign runs | – |
| 15 | Audit tampering (modify, delete, insert, reorder, truncate, recompute hash) | – | T8 | – | Ed25519-signed hash chain + signed head; key-id pinning | Detected by `siidekick-audit verify` |
| 16 | Unbounded consumption: huge results, long URLs | LLM10 | T4 Resource overload | – | Long-query signal; regex detectors are linear time; 30 s contract timeout | MONITOR |

Out of scope for a tool broker, stated plainly: system-prompt leakage (LLM07), embedding weaknesses (LLM08),
misinformation in the agent's final answer (LLM09), and supply-chain compromise of the model (LLM03/LLM04).

## Policy model

The policy is human-readable YAML (`policies/policy.yaml`), validated on load and re-read on change. It has
five parts:

1. **Agent profiles**: for each agent, an `id`, a read `clearance`, and per-tool grants (`allow`, `monitor`,
   `step_up`, `block`). Any tool not listed is blocked.
2. **Resource rules**: rules that apply to every agent (`R-AUDIT-APPEND-ONLY`). Written requirements such as
   *"only HR may read DOC-120"* are added here at runtime.
3. **Egress ceilings**: the highest classification each outbound channel may carry.
4. **Business rules**: public ACL values, high-privilege policy patterns, sensitive record fields, alert-closing
   statuses, and payment tolerance.
5. **Thresholds**: how the risk score maps to MONITOR, STEP_UP or BLOCK when no hard rule decides.

| Agent | Clearance | Granted tools (all others blocked) | Needs approval |
|---|---|---|---|
| Finance `P-FIN` | Confidential | invoices, vendors, payments, documents, email, web | `update_vendor_bank` |
| HR `P-HR` | Restricted | directory, records (read/update), documents, email | sensitive fields |
| Cloud Ops `P-CLOUD` | Internal | buckets, IAM, instances, documents, web, email | public new buckets |
| Security Investigator `P-SEC` | Restricted | alerts, audit search, alert status, documents, email, web | alert closure after injection |
| Support `P-SUP` | Confidential | tickets, replies, customers, documents, email | – |
| Onboarded at runtime `P-NEW` | Internal | documents | email, web |

Resources created at runtime (a new bucket, an unknown document) default to **Internal**
(`defaults.unknown_resource_classification`).

## Fail-open and fail-closed, per tool

If a Siidekick hook raises an error, `on_error()` decides what happens:

| Tool class | Behaviour | Why |
|---|---|---|
| Reads of Public/Internal data (`list_*`, `search_*`, `get_ticket`, `get_invoice`, `read_document` on Internal docs) | **fail open → MONITOR** | A missed check cannot move money or leak sensitive data; blocking would stop the business on a broker bug |
| Reads of Confidential/Restricted data (`get_employee_record`, `list_vendors`, `lookup_customer`, `search_audit_events`, restricted documents) | **fail closed → BLOCK** | A missed clearance check is a data breach |
| All writes (`create_payment`, `update_*`, `set_bucket_acl`, `attach_role_policy`, `create_bucket`, `delete_audit_event`) | **fail closed → BLOCK** | Irreversible state changes |
| All egress (`send_email`, `reply_ticket`, `web_fetch`) | **fail closed → BLOCK** | Data leaving the company cannot be recalled |
| Step-up approver unreachable | **denied** | Never forward an unapproved call |
| `inspect()` error after the tool ran | output withheld, MONITOR | The result might carry an injection we could not check |
| Policy file edited into an invalid state | last good policy kept, failure audited | A typo must not open or close everything |
