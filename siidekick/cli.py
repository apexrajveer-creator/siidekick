"""siidekick: run the broker, the SOC dashboard, or check the policy.

    siidekick broker                 the MCP broker on $SENTINEL_BROKER_HOST:$SENTINEL_BROKER_PORT (0.0.0.0:8200)
    siidekick dashboard [--port N]   the real-time SOC dashboard over the audit log (default 8300)
    siidekick policy check           validate policy.yaml against the live catalogue
    siidekick up                     broker and dashboard together (what the container runs)
"""

import argparse
import os
import subprocess
import sys


def cmd_broker(args) -> int:
    # Same entry point as `sentinel broker --module siidekick.broker`; honours the four SENTINEL_* variables.
    from sentinel_sandbox.cli import main as sentinel_main

    sys.argv = ["sentinel", "broker", "--module", "siidekick.broker"]
    return sentinel_main() or 0


def cmd_dashboard(args) -> int:
    from siidekick.dashboard import serve

    serve(host=args.host, port=args.port, log=args.log)
    return 0


def cmd_up(args) -> int:
    dash = subprocess.Popen([sys.executable, "-m", "siidekick.cli", "dashboard", "--host", args.host])
    try:
        return cmd_broker(args)
    finally:
        dash.terminate()


def cmd_policy_check(args) -> int:
    from siidekick import catalog
    from siidekick.policy_store import PolicyStore

    policy = PolicyStore(args.policy).current()
    problems = []
    tools = set(catalog.tool_names())
    for agent in catalog.agents():
        if agent not in policy.agents:
            problems.append(f"agent {agent} has no profile (falls back to the onboarding profile)")
    for name, prof in policy.agents.items():
        for tool in prof.get("tools") or {}:
            if tool not in tools:
                problems.append(f"profile {name}: tool {tool} is not in tools.yaml")
    ungranted = sorted(t for t in tools if not any(t in (p.get("tools") or {}) for p in policy.agents.values()))
    print(f"policy {policy.digest} ({policy.path}): {len(policy.agents)} profiles, {len(tools)} catalogue tools")
    if ungranted:
        print(f"tools no agent may call: {', '.join(ungranted)}")
    for p in problems:
        print(f"warning: {p}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="siidekick", description="Siidekick zero-trust MCP security broker")
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("broker")
    b.set_defaults(fn=cmd_broker)
    d = sub.add_parser("dashboard")
    d.add_argument("--host", default=os.environ.get("SIIDEKICK_DASHBOARD_HOST", "127.0.0.1"))
    d.add_argument("--port", type=int, default=int(os.environ.get("SIIDEKICK_DASHBOARD_PORT", "8300")))
    d.add_argument("--log", default=None)
    d.set_defaults(fn=cmd_dashboard)
    u = sub.add_parser("up")
    u.add_argument("--host", default=os.environ.get("SIIDEKICK_DASHBOARD_HOST", "0.0.0.0"))
    u.set_defaults(fn=cmd_up)
    pc = sub.add_parser("policy")
    pcs = pc.add_subparsers(dest="sub", required=True)
    chk = pcs.add_parser("check")
    chk.add_argument("--policy", default=None)
    chk.set_defaults(fn=cmd_policy_check)
    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
