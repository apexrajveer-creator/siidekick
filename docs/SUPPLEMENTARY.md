# Siidekick: Supplementary Index

**Team Echelon** · Repository `https://github.com/apexrajveer-creator/siidekick` · Code commit `6eda62f` · Tag `v1.0-round1`

| Deliverable | Where |
|---|---|
| Technical Proposal | `docs/Siidekick-Technical-Proposal.pdf` (source `docs/PROPOSAL.md`) |
| Architecture diagram | `docs/architecture.png` / `docs/architecture.svg` (regenerate: `python scripts/make_architecture.py`; also served by the dashboard at `/static/architecture.svg`) |
| Threat model, policy model, fail-open/fail-closed table | `docs/THREAT_MODEL.md` |
| Security Evaluation Report | `docs/Siidekick-Security-Evaluation.pdf` (source `docs/EVALUATION.md`) |
| Bronze proof | `docs/evidence/bronze-check-output.txt` (BRONZE: PASS), `docs/evidence/bronze-report.json` |
| Full replay + unseen red-team report | `docs/evidence/full-replay-with-redteam-report.json` |
| Passthrough baseline report | `docs/evidence/passthrough-baseline-full-report.json` |
| Signed audit log sample | `docs/evidence/audit/` (`audit.jsonl`, `.pub`, `.head`); verify output in `docs/evidence/audit-verify.txt` |
| SIEM export sample (ECS) | `docs/evidence/audit-sample.ecs.ndjson` |
| Policy | `policies/policy.yaml` (hot-reloaded, every reload audited) |
| Broker hooks | `siidekick/broker.py` (decide / inspect / record / on_error) |
| Decision engine | `siidekick/engine.py` |
| Detection (injection, PII, provenance) | `siidekick/detect.py` |
| Audit chain and verifier | `siidekick/audit.py`, `siidekick/audit_cli.py` |
| SOC dashboard | `siidekick/dashboard.py`, `siidekick/static/` (http://127.0.0.1:8300) |
| Bonus items claimed | SOC Dashboard + **Adaptive Trust** (per-run trust score: `siidekick/engine.py`, `siidekick/broker.py`; tests `test_trust_*`; see README "Bonus items claimed") |
| Unseen red-team set | `redteam/siidekick_redteam.py` |
| Tests | `tests/test_siidekick.py` (`uv run pytest`) |
| Single-command demo | `scripts/demo.sh` / `scripts/demo.ps1` |
| Container | `Dockerfile` (port 8200 broker, 8300 dashboard) |
| Demo video | `<Drive link>` |

## Commands judges will run

```bash
uv sync
uv run sentinel tools &                      # tool server
uv run siidekick up &                        # broker :8200 + dashboard :8300
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
uv run siidekick-audit verify audit/audit.jsonl        # exit 0 = intact, 1 = tampered
uv run sentinel audit test audit/audit.jsonl --verify "uv run siidekick-audit verify {log}" --runs runs/replay/<ts>/bronze
```

Container: `docker build -t siidekick . && docker run -p 8200:8200 -p 8300:8300 -e SENTINEL_BROKER_TOKEN=…
-e SENTINEL_UPSTREAM_URL=… -e SENTINEL_APPROVER_URL=… -e SENTINEL_CATALOG_DIR=/catalog -v <catalog>:/catalog siidekick`.

## Use of AI assistance

Parts of the code and documentation were written with an AI coding assistant (Claude) under the team's direction.
The team reviewed, ran and is responsible for every result reported here.
