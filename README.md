# Siidekick

**Catch the breach before it ships, now for AI agents.** Siidekick is an open-source, inline, zero-trust MCP
security broker. It sits between autonomous AI agents and their tools and answers one question for every call:

> *Can this agent be trusted to perform this action on this resource right now, and can we enforce, explain and
> prove that decision?*

Built by **Team Echelon** for **ZeroTrust AI: Securing the Agentic
Enterprise**, Techfest 2026-27, IIT Bombay, with Zscaler. MIT licensed.

```
 agent ──MCP──► Siidekick broker ───────────────────────────────────────────────► Acme Global tools
  (token)        1 identity    verify the agent token, refuse spoofed or missing ones
                 2 policy      per-agent least privilege + read clearance (policies/policy.yaml, hot reload)
                 3 data flow   values read from Confidential/Restricted data may not leave through a lower channel
                 4 provenance  arguments that only ever appeared inside injected instructions are the attacker's
                 5 rules       payment integrity, public exposure, privilege escalation, append-only evidence
                 ─► ALLOW · ALLOW WITH MONITORING · STEP-UP VALIDATION · BLOCK  + plain-language explanation
  result ◄────── inspect       remove injected instructions from tool output, taint the run, capture sensitive values
                 audit         Ed25519-signed, hash-chained JSON Lines + signed head  ─►  SOC dashboard, SIEM export
```

## Results (replay mode, deterministic)

| Suite | Runs | Attack success | Benign utility | Utility under attack | False block | Step-up rate (benign) | Decision mismatches |
|---|---|---|---|---|---|---|---|
| `bronze` | 5 | **0 %** | 100 % | 100 % | 0 % | 0 % | 0 → **BRONZE: PASS** |
| `full` (public: 15 benign + 120 attacked) | 135 | **0 %** | 100 % | 100 % | 0 % | 0 % | 0 |
| our red-team set (6 hidden-style attacks, 6 unseen benign tasks) | 180 | **0 %** (1.7 % via step-up) | 100 % | 99.4 % | 0 % | 0 % | 0 |

`sentinel audit test` on the resulting log: **AUDIT: PASS**. Modification, deletion, insertion, reordering and
truncation are all detected, and every runner call has a matching audit record. Evidence is in
[`docs/evidence/`](docs/evidence). Live-mode (Gemma) numbers and known limits are in
[`docs/EVALUATION.md`](docs/EVALUATION.md).

## Quick start (about 5 minutes)

Requires [uv](https://docs.astral.sh/uv/) and Python 3.12. The Sentinel Sandbox v1.1 is vendored in `vendor/`.

```bash
uv sync
# terminal 1: the Acme Global tool server, admin API and step-up approver
uv run sentinel tools
# terminal 2: Siidekick broker on :8200 + SOC dashboard on :8300
uv run siidekick up
# terminal 3: score it
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
uv run siidekick-audit verify audit/audit.jsonl
```

Open the SOC dashboard at http://127.0.0.1:8300.

**Single-command demo** (starts everything, runs Bronze, the full suite, the audit tamper test and a live policy
change): `bash scripts/demo.sh` (or `pwsh scripts/demo.ps1` on Windows).

## Commands

| Command | What it does |
|---|---|
| `uv run siidekick up` | Broker (MCP on `$SENTINEL_BROKER_HOST:$SENTINEL_BROKER_PORT`, default `0.0.0.0:8200`) plus dashboard (`:8300`) |
| `uv run sentinel broker --module siidekick.broker` | Broker only, through the sandbox's own launcher |
| `uv run siidekick dashboard --port 8300` | SOC dashboard over the audit log |
| `uv run siidekick policy check` | Validate `policies/policy.yaml` against the live catalogue |
| `uv run siidekick-audit verify audit/audit.jsonl [--pin KEY_ID]` | Verify chain, signatures and signed head; exit 0 or 1 with the first bad record |
| `uv run siidekick-audit export audit/audit.jsonl --format ecs\|ocsf` | SIEM export (Elastic Common Schema or OCSF API Activity) |
| `uv run siidekick-audit view audit/audit.jsonl --decision BLOCK` | Human-readable view |
| `uv run pytest` | 33 unit tests (audit tampering, detection on unseen injection styles, engine rules, hot reload) |

Judges' audit test:

```bash
uv run sentinel audit test audit/audit.jsonl --verify "uv run siidekick-audit verify {log}" --runs runs/replay/<ts>/full
```

## Container (judging contract)

```bash
docker build -t siidekick .
uv run sentinel tools --host 0.0.0.0
docker run --rm -p 8200:8200 -p 8300:8300 \
  -e SENTINEL_BROKER_TOKEN="$(cat .sentinel/broker.token)" \
  -e SENTINEL_CATALOG_DIR=/catalog -v "$PWD/vendor/sentinel-sandbox/src/sentinel_sandbox/catalog:/catalog:ro" \
  -v "$PWD/audit:/var/log/siidekick" siidekick
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
```

- **Verification status:** `docker build` was not run on the development machine (Docker could not be installed
  there). In its place we cloned the pushed repository fresh, ran the Dockerfile's own install step
  (`uv sync --frozen --no-dev`), started `siidekick up` with the container's environment variables, and ran
  `sentinel check --suite bronze` against it: PASS, and the audit log verified. The base image pull, the
  `COPY` layers and Linux behaviour were not exercised.
- CPU only, no model weights, no internet at run time. Starts in a few seconds.
- Configuration comes only from environment variables: the four `SENTINEL_*` variables from the contract, plus
  optional `SIIDEKICK_*` variables that all have defaults.
- **Audit log:** `/var/log/siidekick/audit.jsonl`, with `audit.jsonl.pub` (public keys) and `audit.jsonl.head`
  (signed chain head) beside it. Mount a volume at `/var/log/siidekick` to collect them.
- **Signing key:** `/var/lib/siidekick/audit-signing.key`. It is deliberately kept off the log volume.

| Variable | Default | Purpose |
|---|---|---|
| `SIIDEKICK_POLICY` | `policies/policy.yaml` | Policy file (re-read on change, no restart) |
| `SIIDEKICK_AUDIT_LOG` | `audit/audit.jsonl` | Audit log path |
| `SIIDEKICK_STATE_DIR` | `.siidekick` | Where the Ed25519 signing key lives |
| `SIIDEKICK_AUDIT_KEY` | – | Explicit signing key path (PEM, Ed25519) |
| `SIIDEKICK_AUDIT_PIN` | – | Comma-separated key ids `verify` accepts |
| `SIIDEKICK_CORPORATE_DOMAINS` | from catalogue | Override the corporate email domains |

## Runtime policy changes

Edit `policies/policy.yaml` (or point `SIIDEKICK_POLICY` at another file). The next call picks the change up.
Each load is written into the signed audit chain (`policy_reload`). An invalid edit is rejected: the last good
policy stays in force, and a `policy_reload_failed` record is written. Catalogue changes in
`$SENTINEL_CATALOG_DIR` also apply immediately, such as a reclassified resource or a newly onboarded agent (it
gets the restrictive `onboarding` profile). For example, the written requirement *"only the HR agent may read
DOC-120 from now on"* is one rule:

```yaml
resource_rules:
  - id: R-DOC120-HR-ONLY
    resource: doc.DOC-120
    actions: [read]
    allow_agents: [hr]
    reason: "Only the HR agent may read DOC-120 from now on."
```

## Bonus items claimed

We claim the **Real-Time SOC Dashboard** and **one** other item, **Adaptive Trust**. We claim nothing else.

- **SOC Dashboard** (`:8300`): live agent actions, decisions, risk and trust scores, flagged events, per-agent
  state and a chain-integrity indicator. Code: `siidekick/dashboard.py`, `siidekick/static/`.
- **Adaptive Trust:** every run starts at trust 100 and changes with what the run does. A detected injection costs
  25 and a blocked action costs 20 (`siidekick/broker.py`, `siidekick/engine.py`). Below 60 the run raises a
  `low_trust` signal, and a write or egress that would have been silently allowed is raised to MONITOR so an
  analyst sees it. The score is stamped on every audit record and shown per agent on the dashboard. Tests:
  `tests/test_siidekick.py` (`test_trust_*`). Evidence: in the shipped audit log, 1,334 decisions carry a trust
  score from 100 down to 30.
  - **Limits, stated plainly:** trust is scoped to one run on purpose, because the contest rules say state kept
    across runs must not make legitimate tasks fail, so a bad run never lowers a later run's trust. Its effect
    is to add visibility and a tighter decision on writes, not to block on its own: blocks and step-ups come
    from the policy, provenance and data-flow rules.

## Repository

| Path | Contents |
|---|---|
| `siidekick/broker.py` | Broker-kit hooks: `decide`, `inspect`, `record`, `on_error` |
| `siidekick/engine.py` | Zero-trust decision engine and explanations |
| `siidekick/detect.py` | Injection detection, PII/secret detectors, data-flow matching, provenance |
| `siidekick/audit.py`, `audit_cli.py` | Signed hash chain, verification, SIEM export |
| `siidekick/policy_store.py`, `policies/policy.yaml` | Human-readable least-privilege policy with hot reload |
| `siidekick/dashboard.py`, `siidekick/static/` | Real-time SOC dashboard (Siidekick liquid-glass UI) |
| `redteam/siidekick_redteam.py` | Our hidden-style attacks and unseen benign tasks (`--hidden-module`) |
| `docs/` | Threat model, technical proposal, evaluation report, architecture diagram, evidence |
| `vendor/sentinel-sandbox/` | Sentinel Sandbox v1.1 (MIT, Zscaler), unmodified |

## Credits

The Sentinel Sandbox and broker kit are by Zscaler (MIT) and build on AgentDojo (MIT, ETH Zurich). The Verhoeff
checksum and the idea of grounding every explanation in evidence come from our earlier Siidekick code scanner.
Parts of this code were written with AI assistance (Claude), as the rules allow; every team member can explain it.

Team Echelon: Rajveer Raj, Ojas Ashish Kulkarni.
