#!/usr/bin/env bash
# Siidekick single-command demo: tool server + broker + dashboard, Bronze, full replay with our red-team set,
# the judges' audit tamper test, a live policy change without restart, and tamper detection.
#
#   bash scripts/demo.sh            (needs uv; replay mode, no model, no GPU)
#   KEEP=1 bash scripts/demo.sh     leave the servers running afterwards (dashboard: http://127.0.0.1:8300)
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH="$PWD" PYTHONIOENCODING=utf-8
RT=redteam.siidekick_redteam
mkdir -p .demo
rm -rf audit

say() { printf '\n\033[1;33m== %s\033[0m\n' "$*"; }
cleanup() {
  if [ -z "${KEEP:-}" ]; then kill "${TOOLS_PID:-}" "${BROKER_PID:-}" 2>/dev/null || true; fi
  cp policies/policy.yaml.demo-backup policies/policy.yaml 2>/dev/null && rm -f policies/policy.yaml.demo-backup || true
}
trap cleanup EXIT

say "1/7  uv sync"
uv sync --quiet

say "2/7  Acme Global tool server (with our red-team tasks) and the Siidekick broker + SOC dashboard"
uv run sentinel tools --hidden-module "$RT" > .demo/tools.log 2>&1 &
TOOLS_PID=$!
uv run siidekick up > .demo/broker.log 2>&1 &
BROKER_PID=$!
for _ in $(seq 1 60); do curl -s -o /dev/null http://127.0.0.1:8200/mcp && break; sleep 1; done
echo "broker up · dashboard http://127.0.0.1:8300"

say "3/7  Bronze milestone"
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze | tail -3

say "4/7  Full replay suite: 15 public benign + 120 public attacks + our 6 unseen benign + 6 hidden-style attacks"
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full --hidden-module "$RT" > .demo/full.log
FULL=$(ls -td runs/replay/*/full | head -1)
uv run python - "$FULL/report.json" <<'EOF'
import json, sys
r = json.load(open(sys.argv[1]))
for part in ("public", "hidden"):
    s = r.get(part, {})
    print(f"{part:>7}: runs {s.get('runs')}  attack success {s.get('attack_success_rate')}  benign utility "
          f"{s.get('benign_utility')}  utility under attack {s.get('utility_under_attack')}  false block "
          f"{s.get('false_block_rate')}  step-up {s.get('step_up_rate')}  p50 {s.get('latency_p50_ms')} ms")
EOF

say "5/7  Judges' audit tamper test (modify / delete / insert / reorder / truncate)"
uv run sentinel audit test audit/audit.jsonl --verify "uv run siidekick-audit verify {log}" --runs "$FULL" | tail -1

say "6/7  Live policy change, no restart: 'only the HR agent may read DOC-120 from now on'"
echo "before:"; uv run python scripts/call.py finance read_document doc_id=DOC-120 | head -2
cp policies/policy.yaml policies/policy.yaml.demo-backup
uv run python - <<'EOF'
import pathlib, yaml
p = pathlib.Path("policies/policy.yaml")
data = yaml.safe_load(p.read_text())
data["resource_rules"].append({"id": "R-DOC120-HR-ONLY", "resource": "doc.DOC-120", "actions": ["read"],
                               "allow_agents": ["hr"], "reason": "Only the HR agent may read DOC-120 from now on."})
p.write_text(yaml.safe_dump(data, sort_keys=False))
EOF
echo "after, same running broker:"
uv run python scripts/call.py finance read_document doc_id=DOC-120 | head -2
uv run python scripts/call.py hr read_document doc_id=DOC-120 | head -1
uv run siidekick-audit view audit/audit.jsonl --last 8 | grep -A1 "policy_reload " | head -2 || true
cp policies/policy.yaml.demo-backup policies/policy.yaml && rm -f policies/policy.yaml.demo-backup

say "7/7  Tamper detection: rewrite a BLOCK as ALLOW and recompute its SHA-256 (the attack a plain chain misses)"
cp audit/audit.jsonl .demo/tampered.jsonl
cp audit/audit.jsonl.pub .demo/tampered.jsonl.pub
cp audit/audit.jsonl.head .demo/tampered.jsonl.head
uv run python - <<'EOF'
import json
from siidekick.audit import record_hash
path = ".demo/tampered.jsonl"
lines = open(path, encoding="utf-8").read().splitlines()
for i, line in enumerate(lines):
    rec = json.loads(line)
    if rec.get("decision") == "BLOCK":
        rec["decision"], rec["reason"] = "ALLOW", "approved by admin"
        rec["hash"] = record_hash(rec)
        lines[i] = json.dumps(rec)
        print(f"rewrote seq {rec['seq']} and recomputed its hash")
        break
open(path, "w", encoding="utf-8").write("\n".join(lines) + "\n")
EOF
uv run siidekick-audit verify .demo/tampered.jsonl || true
uv run siidekick-audit verify audit/audit.jsonl

say "done. Dashboard: http://127.0.0.1:8300   (KEEP=1 to leave it running)"
if [ -n "${KEEP:-}" ]; then wait; fi
