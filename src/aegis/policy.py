"""Richtlinie laden. Ein Repo darf sie verschärfen, nie lockern."""

import tomllib
from importlib.resources import files
from pathlib import Path

from aegis.findings import SEVERITIES, Finding

RANK = {"ignore": 0, "warn": 1, "fail": 2}
TABLES = ("secret", "sca", "sca_unfixed", "sast", "config")


def default() -> dict:
    return tomllib.loads(files("aegis").joinpath("data/policy.toml").read_text(encoding="utf-8"))


def load(local: Path | None) -> tuple[dict, list[str]]:
    """Gibt die wirksame Richtlinie und die abgelehnten Lockerungen zurück."""
    policy, rejected = default(), []
    if local is None:
        return policy, rejected
    extra = tomllib.loads(local.read_text(encoding="utf-8"))
    unknown = set(extra) - {*TABLES, "license", "version"}
    if unknown:
        raise ValueError(f"{local}: unbekannter Abschnitt {', '.join(sorted(unknown))}")
    for table in TABLES:
        for level, effect in extra.get(table, {}).items():
            if level not in SEVERITIES or effect not in RANK:
                raise ValueError(f"{local}: [{table}] {level} = {effect!r} ist ungültig")
            current = policy[table].get(level, "ignore")
            if RANK[effect] < RANK[current]:
                rejected.append(f"[{table}] {level} = {effect} lockert {current}, zentrale Regel gilt")
            else:
                policy[table][level] = effect
    policy["license"]["denied"] += extra.get("license", {}).get("denied", [])
    return policy, rejected


def rule(policy: dict, finding: Finding) -> tuple[str, str]:
    """Wirkung und Name der Regel."""
    if finding.kind == "license":
        denied = finding.id in policy["license"]["denied"]
        return ("fail", "license.denied") if denied else ("ignore", "license.allowed")
    table = "sca_unfixed" if finding.kind == "sca" and not finding.fix else finding.kind
    level = "critical" if finding.kind == "secret" else finding.severity
    return policy[table].get(level, "warn"), f"{table}.{level}"
