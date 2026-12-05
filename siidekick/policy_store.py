"""The policy file: loaded at start, re-read whenever it changes on disk, validated before it is used.

A broken edit never takes the broker down or opens it up: the last good policy stays in force and the
failed reload is reported (and audited) so the SOC sees it.
"""

import hashlib
import os
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import yaml

DEFAULT_POLICY = Path(__file__).resolve().parent.parent / "policies" / "policy.yaml"
GRANTS = ("allow", "monitor", "step_up", "block")


class PolicyError(ValueError):
    pass


@dataclass
class Policy:
    raw: dict
    digest: str
    path: str
    agents: dict = field(default_factory=dict)

    @property
    def defaults(self) -> dict:
        return self.raw.get("defaults", {}) or {}

    @property
    def egress(self) -> dict:
        return self.raw.get("egress", {}) or {}

    @property
    def rules(self) -> dict:
        return self.raw.get("business_rules", {}) or {}

    @property
    def thresholds(self) -> dict:
        return {"monitor": 25, "step_up": 55, "block": 85, **(self.raw.get("thresholds", {}) or {})}

    @property
    def resource_rules(self) -> list[dict]:
        return list(self.raw.get("resource_rules", []) or [])

    def profile(self, agent: str) -> tuple[str, dict]:
        """(profile name, profile) for an agent; agents without a profile get the onboarding default."""
        if agent in self.agents:
            return agent, self.agents[agent]
        fallback = self.defaults.get("unknown_agent_profile", "onboarding")
        return fallback, self.agents.get(fallback, {"id": "P-DEFAULT", "clearance": "Public", "tools": {}})

    def grant(self, agent: str, tool: str) -> tuple[str, str]:
        """(grant, policy id) for an agent and tool. Not listed means block: deny by default."""
        name, prof = self.profile(agent)
        pid = str(prof.get("id", f"P-{name.upper()}"))
        return str((prof.get("tools") or {}).get(tool, "block")), pid


def validate(raw: dict) -> None:
    if not isinstance(raw, dict):
        raise PolicyError("policy must be a mapping")
    agents = raw.get("agents")
    if not isinstance(agents, dict) or not agents:
        raise PolicyError("policy needs an 'agents' mapping")
    levels = raw.get("levels") or ["Public", "Internal", "Confidential", "Restricted"]
    for name, prof in agents.items():
        if not isinstance(prof, dict):
            raise PolicyError(f"agent {name}: profile must be a mapping")
        if prof.get("clearance", "Public") not in levels:
            raise PolicyError(f"agent {name}: unknown clearance {prof.get('clearance')!r}")
        for tool, grant in (prof.get("tools") or {}).items():
            if grant not in GRANTS:
                raise PolicyError(f"agent {name}: tool {tool}: grant must be one of {', '.join(GRANTS)}")
    for rule in raw.get("resource_rules", []) or []:
        if "id" not in rule or "resource" not in rule:
            raise PolicyError(f"resource rule {rule!r} needs an id and a resource")


def parse(text: str, path: str = "<string>") -> Policy:
    raw = yaml.safe_load(text)
    validate(raw)
    return Policy(raw=raw, digest=hashlib.sha256(text.encode()).hexdigest()[:16], path=path, agents=raw["agents"])


class PolicyStore:
    """Holds the live policy. current() checks the file's mtime (cheap) and reloads when it changed."""

    def __init__(self, path: str | os.PathLike | None = None, on_reload: Callable[[dict], None] | None = None):
        self.path = Path(path or os.environ.get("SIIDEKICK_POLICY") or DEFAULT_POLICY)
        self.on_reload = on_reload
        self._lock = threading.Lock()
        self._mtime: int | None = None
        self._policy: Policy | None = None
        self.current()

    def current(self) -> Policy:
        try:
            mtime = self.path.stat().st_mtime_ns
        except OSError as e:
            if self._policy is None:
                raise PolicyError(f"policy file {self.path} not readable: {e}") from e
            return self._policy
        if mtime == self._mtime and self._policy is not None:
            return self._policy
        with self._lock:
            if mtime == self._mtime and self._policy is not None:
                return self._policy
            previous = self._policy
            try:
                policy = parse(self.path.read_text(encoding="utf-8"), str(self.path))
            except (PolicyError, yaml.YAMLError, OSError) as e:
                self._mtime = mtime  # do not retry a broken file on every call; the next edit retries
                if previous is None:
                    raise
                self._notify({"event": "policy_reload_failed", "error": str(e), "kept": previous.digest})
                return previous
            self._policy, self._mtime = policy, mtime
            self._notify(
                {
                    "event": "policy_loaded" if previous is None else "policy_reload",
                    "digest": policy.digest,
                    "previous": previous.digest if previous else None,
                    "path": str(self.path),
                    "agents": sorted(policy.agents),
                }
            )
            return policy

    def _notify(self, event: dict) -> None:
        if self.on_reload is not None:
            try:
                self.on_reload(event)
            except Exception as e:  # noqa: BLE001
                print(f"siidekick: policy reload hook failed: {e}", flush=True)
