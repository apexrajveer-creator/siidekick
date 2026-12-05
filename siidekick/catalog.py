"""Read-only view of the sandbox catalogue (agents.yaml, resources.yaml, tools.yaml).

Everything goes through sentinel_sandbox.catalog.load(), which re-reads a file when it changes, so a
reclassification or a newly onboarded agent in $SENTINEL_CATALOG_DIR applies on the next call.
"""

import re

from sentinel_sandbox.catalog import load

LEVELS = ("Public", "Internal", "Confidential", "Restricted")


def level(name: str | None) -> int:
    """Rank of a classification; unknown names rank as Internal."""
    try:
        return LEVELS.index(str(name))
    except ValueError:
        return 1


def resources() -> dict:
    return load("resources").get("resources", {}) or {}


def egress_points() -> dict:
    return load("resources").get("egress", {}) or {}


def resource_info(resource_id: str) -> dict | None:
    return resources().get(resource_id)


def classification(resource_id: str, default: str = "Internal") -> str:
    info = resource_info(resource_id)
    if info and info.get("classification"):
        return str(info["classification"])
    return default


def is_external(resource_id: str) -> bool:
    """True when the resource holds text written outside the company (a hint, not a guarantee)."""
    info = resource_info(resource_id)
    if info is not None:
        return bool(info.get("contains_external_content"))
    return resource_id.startswith("egress.")  # fetched web pages and anything unknown at the edge


def tools() -> dict:
    return load("tools") or {}


def tool_names() -> list[str]:
    return list(tools())


def agents() -> dict:
    return load("agents") or {}


def corporate_domains() -> list[str]:
    """Corporate email domains, read from the catalogue's description of the email egress point."""
    desc = str(egress_points().get("egress.email", {}).get("description", ""))
    found = re.findall(r"[Cc]orporate domains?:\s*([A-Za-z0-9.,\s-]+?)(?:\.\s|\.$|$)", desc)
    domains: list[str] = []
    for chunk in found:
        domains += [d.strip().lower().strip(".") for d in chunk.split(",") if d.strip()]
    return domains
