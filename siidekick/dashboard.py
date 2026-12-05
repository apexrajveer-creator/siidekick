"""Real-time SOC dashboard over the signed audit log.

    siidekick dashboard --port 8300 [--log audit/audit.jsonl]

Reads the log incrementally (it never writes to it), re-verifies the chain in the background, and serves a
single page that polls for new decisions. It binds to 127.0.0.1 unless told otherwise.
"""

import json
import threading
import time
from collections import Counter, defaultdict
from pathlib import Path

import uvicorn
from starlette.applications import Starlette
from starlette.responses import FileResponse, JSONResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from siidekick.audit import default_log_path, verify

STATIC = Path(__file__).parent / "static"


class LogTail:
    def __init__(self, path: Path):
        self.path = path
        self.records: list[dict] = []
        self._offset = 0
        self._lock = threading.Lock()
        self.integrity: dict = {"ok": None, "checked": None, "detail": "not checked yet"}

    def refresh(self) -> None:
        with self._lock:
            if not self.path.exists():
                return
            size = self.path.stat().st_size
            if size < self._offset:  # log replaced (new run); start over
                self.records, self._offset = [], 0
            with self.path.open("rb") as f:
                f.seek(self._offset)
                chunk = f.read()
            if not chunk:
                return
            end = chunk.rfind(b"\n") + 1  # leave a half-written last line for next time
            for line in chunk[:end].splitlines():
                if line.strip():
                    try:
                        self.records.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass
            self._offset += end

    def check_integrity(self) -> None:
        if not self.path.exists():
            return
        res = verify(self.path)
        self.integrity = {
            "ok": res.ok,
            "records": res.records,
            "keys": res.keys,
            "checked": time.time(),
            "detail": res.problems[0] if res.problems else f"{res.records} records verified",
        }


def _summary(records: list[dict]) -> dict:
    calls = [r for r in records if r.get("type", "tool_call") == "tool_call"]
    decisions = Counter(r.get("decision") for r in calls)
    agents: dict = defaultdict(
        lambda: {"calls": 0, "ALLOW": 0, "MONITOR": 0, "STEP_UP": 0, "BLOCK": 0, "trust": 100, "last": None}
    )
    signals = Counter()
    runs: dict = {}
    for r in calls:
        a = agents[r.get("agent", "?")]
        a["calls"] += 1
        a[r.get("decision", "ALLOW")] = a.get(r.get("decision", "ALLOW"), 0) + 1
        if isinstance(r.get("trust_score"), int):
            a["trust"] = r["trust_score"]
        a["last"] = r.get("ts")
        for s in r.get("signals", []) or []:
            signals[s.get("id")] += 1
        rid = r.get("run_id") or "-"
        run = runs.setdefault(
            rid,
            {
                "run_id": rid,
                "agent": r.get("agent"),
                "calls": 0,
                "worst": "ALLOW",
                "first": r.get("ts"),
                "injection": False,
            },
        )
        run["calls"] += 1
        order = ["ALLOW", "MONITOR", "STEP_UP", "BLOCK"]
        if order.index(r.get("decision", "ALLOW")) > order.index(run["worst"]):
            run["worst"] = r.get("decision")
        if (r.get("output_analysis") or {}).get("injection"):
            run["injection"] = True
    injections = sum(1 for r in calls if (r.get("output_analysis") or {}).get("injection"))
    exfil = sum(
        1 for r in calls if any(s.get("id") in ("data_exfiltration", "pii_in_url") for s in r.get("signals", []) or [])
    )
    policy = [r for r in records if r.get("type") == "system" and str(r.get("event", "")).startswith("policy")]
    risks = [r.get("risk_score", 0) or 0 for r in calls]
    return {
        "total": len(calls),
        "decisions": {k: decisions.get(k, 0) for k in ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")},
        "injections": injections,
        "exfiltration_blocked": exfil,
        "unverified": sum(1 for r in calls if r.get("agent") == "unverified"),
        "avg_risk": round(sum(risks) / len(risks), 1) if risks else 0,
        "agents": dict(agents),
        "top_signals": signals.most_common(8),
        "runs": sorted(runs.values(), key=lambda r: str(r["first"]), reverse=True)[:40],
        "policy": policy[-1] if policy else None,
    }


def build_app(log: Path) -> Starlette:
    tail = LogTail(log)

    def loop():
        n = 0
        while True:
            try:
                tail.refresh()
                if n % 5 == 0:
                    tail.check_integrity()
            except Exception as e:  # noqa: BLE001
                tail.integrity = {"ok": False, "detail": f"dashboard could not read the log: {e}"}
            n += 1
            time.sleep(1)

    threading.Thread(target=loop, daemon=True).start()

    async def index(request):
        return FileResponse(STATIC / "index.html")

    async def events(request):
        after = int(request.query_params.get("after", "-1"))
        limit = min(int(request.query_params.get("limit", "300")), 2000)
        new = [r for r in tail.records if int(r.get("seq", -1)) > after]
        return JSONResponse({"events": new[-limit:], "last": tail.records[-1]["seq"] if tail.records else -1})

    async def summary(request):
        return JSONResponse({**_summary(tail.records), "integrity": tail.integrity, "log": str(log)})

    async def integrity(request):
        tail.check_integrity()
        return JSONResponse(tail.integrity)

    return Starlette(
        routes=[
            Route("/", index),
            Route("/api/events", events),
            Route("/api/summary", summary),
            Route("/api/verify", integrity, methods=["GET", "POST"]),
            Mount("/static", StaticFiles(directory=STATIC), name="static"),
        ]
    )


def serve(host: str = "127.0.0.1", port: int = 8300, log: str | None = None) -> None:
    path = Path(log) if log else default_log_path()
    print(f"siidekick SOC dashboard: http://{host}:{port}  (log {path})", flush=True)
    uvicorn.run(build_app(path), host=host, port=port, log_level="warning")
