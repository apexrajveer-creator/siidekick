"""Generate docs/architecture.svg (and the copy the dashboard serves).

    python scripts/make_architecture.py
"""

import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
W, H = 1200, 800

INK, MUTED, LINE = "#1b2340", "#5d667c", "#d8dce6"
INDIGO, INDIGO_BG = "#3949c7", "#f1f3ff"
RED, RED_BG = "#c4372c", "#fdf2f0"
GREEN, GREEN_BG = "#1b8559", "#eef8f3"
AMBER, AMBER_BG = "#b5740f", "#fdf6e6"

out: list[str] = []


def add(s: str) -> None:
    out.append(s)


def text(x, y, s, size=15, fill=INK, weight=400, anchor="start"):
    add(f'<text x="{x}" y="{y}" font-size="{size}" font-weight="{weight}" fill="{fill}" text-anchor="{anchor}">{s}</text>')


def card(x, y, w, h, title, lines, accent=INK, fill="#ffffff", stroke=LINE, tsize=16):
    add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="{fill}" stroke="{stroke}" stroke-width="1.4"/>')
    text(x + 14, y + 23, title, tsize, accent, 700)
    for i, ln in enumerate(lines):
        text(x + 14, y + 44 + i * 17, ln, 13.5, MUTED)


def zone(x, y, w, h, color, bg, title):
    add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="20" fill="{bg}" stroke="{color}" stroke-width="1.8" stroke-dasharray="8 6"/>')
    text(x + 16, y + 28, title, 15, color, 700)


def badge(cx, cy, n):
    add(f'<circle cx="{cx}" cy="{cy}" r="11.5" fill="{INK}"/>')
    text(cx, cy + 4.5, str(n), 13, "#ffffff", 700, "middle")


def arrow(x1, y1, x2, y2, color, marker):
    add(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="2.4" marker-end="url(#{marker})"/>')


add(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" font-family="Segoe UI, Inter, Helvetica, Arial, sans-serif">')
add("<defs>")
for mid, col in (("ai", INK), ("ar", RED), ("aa", AMBER), ("ab", INDIGO)):
    add(
        f'<marker id="{mid}" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto">'
        f'<path d="M0 0L10 5L0 10z" fill="{col}"/></marker>'
    )
add('<filter id="sh" x="-5%" y="-5%" width="110%" height="115%"><feDropShadow dx="0" dy="3" stdDeviation="6" flood-color="#1b2340" flood-opacity="0.10"/></filter>')
add("</defs>")
add(f'<rect width="{W}" height="{H}" fill="#ffffff"/>')

# ---- header
text(30, 52, "Siidekick", 36, INK, 800)
add(f'<rect x="32" y="60" width="64" height="5" rx="2.5" fill="{AMBER}"/>')
text(214, 50, "An inline zero-trust broker between AI agents and their tools", 17, MUTED)

# ---- B1 agents
zone(30, 100, 210, 504, RED, RED_BG, "B1 · Untrusted agents")
for i, name in enumerate(["Finance", "HR", "Cloud Ops", "Security", "Support"]):
    y = 142 + i * 58
    add(f'<rect x="46" y="{y}" width="178" height="48" rx="12" fill="#ffffff" stroke="{LINE}" stroke-width="1.4"/>')
    text(62, y + 21, f"{name} agent", 15.5, INK, 600)
    text(62, y + 38, "token + run id", 13, MUTED)
for i, ln in enumerate(["Live Gemma 4, or a fully", "hijacked scripted agent.", "Never holds the broker", "credential."]):
    text(46, 450 + i * 18, ln, 13.5, MUTED)

# ---- B2 tool server
zone(960, 100, 210, 300, GREEN, GREEN_BG, "B2 · Trusted tools")
add(f'<rect x="976" y="142" width="178" height="248" rx="12" fill="#ffffff" stroke="{LINE}" stroke-width="1.4"/>')
text(990, 168, "Acme tool server", 15.5, INK, 700)
text(990, 188, "26 MCP tools", 13.5, MUTED)
for i, ln in enumerate(["finance · hr · cloud", "security · support", "documents · email · web"]):
    text(990, 216 + i * 21, ln, 14, INK)
text(990, 290, "Accepts only the", 13.5, MUTED)
text(990, 307, "broker credential.", 13.5, MUTED)
text(990, 340, "Results can carry", 13.5, RED, 600)
text(990, 357, "injected text (B3).", 13.5, RED, 600)

# ---- B4 approver
zone(960, 430, 210, 174, AMBER, AMBER_BG, "B4 · Human approver")
add(f'<rect x="976" y="472" width="178" height="120" rx="12" fill="#ffffff" stroke="{LINE}" stroke-width="1.4"/>')
for i, ln in enumerate(["Asked only after a", "reported STEP-UP.", "Unreachable means", "denied."]):
    text(990, 498 + i * 20, ln, 14, INK if i < 2 else MUTED)

# ---- broker
add(f'<rect x="320" y="100" width="560" height="504" rx="22" fill="{INDIGO_BG}" stroke="{INDIGO}" stroke-width="2.2" filter="url(#sh)"/>')
text(340, 132, "Siidekick broker", 23, INDIGO, 800)
text(340, 152, "one container · CPU only · no internet · MCP on :8200/mcp", 14, MUTED)

text(340, 182, "BEFORE the call · decide()", 14.5, INDIGO, 700)
checks = [
    ("Identity", "token must match agents.yaml"),
    ("Least privilege", "per-agent grants and clearance"),
    ("Data flow", "sensitive values stay in bounds"),
    ("Provenance", "args only from injected text"),
    ("Business rules", "payments, ACLs, IAM, audit"),
]
for i, (t, s) in enumerate(checks):
    y = 192 + i * 49
    add(f'<rect x="340" y="{y}" width="262" height="43" rx="10" fill="#ffffff" stroke="{LINE}" stroke-width="1.3"/>')
    add(f'<circle cx="360" cy="{y + 21.5}" r="10" fill="{INDIGO}"/>')
    text(360, y + 26, str(i + 1), 12.5, "#ffffff", 700, "middle")
    text(378, y + 19, t, 15, INK, 700)
    text(378, y + 35, s, 13, MUTED)

text(622, 182, "AFTER the call · inspect()", 14.5, INDIGO, 700)
afters = [
    ("Injection scan", ["scores every YAML field,", "removes the span, trust −25"]),
    ("Sensitive capture", ["tags accounts, amounts, names", "with source + classification"]),
    ("Run state + policy", ["per-run taint and trust; policy", "hot-reloads, bad edit kept out"]),
]
for i, (t, ls) in enumerate(afters):
    y = 192 + i * 85
    add(f'<rect x="622" y="{y}" width="238" height="77" rx="10" fill="#ffffff" stroke="{LINE}" stroke-width="1.3"/>')
    text(636, y + 22, t, 15, INK, 700)
    for j, ln in enumerate(ls):
        text(636, y + 41 + j * 17, ln, 13, MUTED)

# decision strip
add(f'<rect x="340" y="448" width="520" height="70" rx="12" fill="#ffffff" stroke="{INDIGO}" stroke-width="1.6"/>')
text(356, 473, "Decision, with risk and trust score", 16, INK, 700)
pills = [("ALLOW", GREEN, 56), ("MONITOR", INDIGO, 72), ("STEP-UP", AMBER, 70), ("BLOCK", RED, 56)]
px = 356
for label, col, w in pills:
    add(f'<rect x="{px}" y="485" width="{w}" height="22" rx="11" fill="{col}"/>')
    text(px + w / 2, 500.5, label, 12.5, "#ffffff", 700, "middle")
    px += w + 8
text(px + 6, 500.5, "+ reason, policy ids, fix", 13, MUTED)

# audit strip
add(f'<rect x="340" y="530" width="520" height="62" rx="12" fill="{INDIGO}"/>')
text(356, 553, "record() · signed audit trail", 16, "#ffffff", 700)
text(356, 573, "hash chain + Ed25519 signature on every call; signed head catches truncation", 13, "#dfe4ff")
text(356, 588, "", 13, "#dfe4ff")

# ---- flows
# 1 agents -> broker
arrow(240, 216, 318, 216, INK, "ai")
badge(279, 216, 1)
text(279, 244, "tools/call", 13, MUTED, 400, "middle")
# 4 broker -> agents
arrow(318, 330, 242, 330, INK, "ai")
badge(279, 330, 4)
text(279, 358, "sanitised", 13, MUTED, 400, "middle")
# 2 broker -> tools
arrow(882, 216, 958, 216, INK, "ai")
badge(920, 216, 2)
text(920, 244, "allowed", 13, MUTED, 400, "middle")
# 3 tools -> broker (untrusted)
arrow(958, 330, 882, 330, RED, "ar")
badge(920, 330, 3)
text(920, 358, "results", 13, RED, 600, "middle")
# 5 broker -> approver
arrow(882, 530, 958, 530, AMBER, "aa")
badge(920, 530, 5)
text(920, 558, "STEP-UP", 13, AMBER, 600, "middle")
# 6 broker -> evidence
arrow(600, 606, 600, 650, INDIGO, "ab")
badge(600, 628, 6)
text(622, 633, "signed records", 13, MUTED)

# ---- B5 evidence
add(f'<rect x="30" y="652" width="1140" height="126" rx="20" fill="#f6f7fb" stroke="{INDIGO}" stroke-width="1.8" stroke-dasharray="8 6"/>')
text(46, 680, "B5 · Evidence and operations", 15, INDIGO, 700)
cards = [
    ("Real-time SOC dashboard :8300", ["live decisions, reasons, agent trust", "re-verifies the chain every 5 s"]),
    ("siidekick-audit verify", ["catches edit, delete, insert, reorder,", "truncate and re-signed records"]),
    ("SIEM export", ["ECS or OCSF for any SIEM", "refused if the log fails verification"]),
]
for i, (t, ls) in enumerate(cards):
    x = 46 + i * 370
    card(x, 692, 350, 76, t, ls, INK, "#ffffff", LINE, 15.5)

add("</svg>")
svg = "\n".join(out) + "\n"
for target in (ROOT / "docs" / "architecture.svg", ROOT / "siidekick" / "static" / "architecture.svg"):
    target.write_text(svg, encoding="utf-8")
    print("wrote", target.relative_to(ROOT), len(svg), "bytes")
