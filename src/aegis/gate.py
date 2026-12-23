"""Befunde, Richtlinie und Ausnahmen zu einem Ergebnis verrechnen."""

from collections import Counter
from datetime import date

from aegis import policy as rules
from aegis.findings import SEVERITIES, Finding
from aegis.vex import VexEntry, problems


def evaluate(found: list[Finding], policy: dict, exceptions: list[VexEntry], today: date,
             digest: str | None = None) -> dict:
    invalid = {e.exception_id: problems(e) for e in exceptions if problems(e)}
    blocking, warnings, applied, expired = [], [], {}, {}
    for item in found:
        effect, name = rules.rule(policy, item)
        if effect == "ignore":
            continue
        matching = [e for e in exceptions if e.covers(item) and e.exception_id not in invalid
                    and e.status != "under_investigation"]
        valid = next((e for e in matching if e.expires_on >= today), None)
        if valid:
            applied[valid.exception_id] = valid
            continue
        for entry in matching:
            expired[entry.exception_id] = entry
        entry = {"id": item.id, "kind": item.kind, "severity": item.severity, "package": item.package,
                 "fix": item.fix, "place": item.place, "tool": item.tool, "rule": name}
        if matching:
            entry["note"] = "EXCEPTION_EXPIRED"
        (blocking if effect == "fail" else warnings).append(entry)
    counts = Counter(f.severity for f in found if f.kind != "secret")
    return {
        "artifact_digest": digest, "policy_version": policy["version"], "result": "fail" if blocking else "pass",
        "findings": {**{level: counts[level] for level in SEVERITIES},
                     "secrets": sum(f.kind == "secret" for f in found)},
        "blocking": blocking, "warnings": warnings,
        "exceptions_applied": sorted(applied), "exceptions_expired": sorted(expired),
        "exceptions_invalid": [text for texts in invalid.values() for text in texts],
        "expires_soon": sorted(i for i, e in applied.items() if (e.expires_on - today).days <= 14),
    }


def text(result: dict) -> str:
    lines = []
    for label, items in (("BLOCKIERT", result["blocking"]), ("Hinweis", result["warnings"])):
        for item in items:
            subject = item["package"] or item["place"]
            fix = f", Fix: {item['fix']}" if item["fix"] else ""
            note = " (Ausnahme abgelaufen)" if item.get("note") else ""
            lines.append(f"{label:10}{item['severity']:9}{item['id']} in {subject}{fix} [{item['rule']}]{note}")
    lines += [f"Ausnahme ungültig: {text}" for text in result["exceptions_invalid"]]
    if result["exceptions_applied"]:
        lines.append(f"Ausnahmen angewandt: {', '.join(result['exceptions_applied'])}")
    if result["expires_soon"]:
        lines.append(f"Läuft in 14 Tagen ab: {', '.join(result['expires_soon'])}")
    lines.append(f"Gate: {'bestanden' if result['result'] == 'pass' else 'NICHT BESTANDEN'} "
                 f"({len(result['blocking'])} blockierend, {len(result['warnings'])} Hinweise, "
                 f"Richtlinie {result['policy_version']})")
    return "\n".join(lines)
