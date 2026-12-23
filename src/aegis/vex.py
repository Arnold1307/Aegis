"""Ausnahmen als OpenVEX-Dateien. Jede läuft ab, und Geheimnisse lassen sich nicht ausnehmen."""

import json
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from aegis.findings import Finding

STATUSES = {"not_affected", "affected", "under_investigation"}
JUSTIFICATIONS = {"component_not_present", "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path",
                  "vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist"}
LONG_LIVED = {"vulnerable_code_not_in_execute_path", "vulnerable_code_not_present", "component_not_present"}


@dataclass(frozen=True)
class VexEntry:
    exception_id: str
    vulnerability: str
    products: tuple[str, ...]
    status: str
    justification: str
    owner: str
    expires_on: date
    issued_on: date
    path: str

    def covers(self, finding: Finding) -> bool:
        if finding.kind == "secret" or self.vulnerability not in (finding.id, *finding.aliases):
            return False
        subject = finding.package or finding.place
        return any(p == "*" or subject == p or subject.startswith((p + "@", p + "?", p + ":"))
                   for p in self.products)


def _entry(statement: dict, document: dict, path: Path) -> VexEntry:
    aegis = statement.get("x_aegis") or {}
    stamp = statement.get("timestamp") or document["timestamp"]
    return VexEntry(
        exception_id=aegis["exception_id"], vulnerability=statement["vulnerability"]["name"],
        products=tuple(p["@id"] for p in statement["products"]), status=statement["status"],
        justification=statement.get("justification") or statement.get("action_statement") or "",
        owner=aegis["owner"], expires_on=date.fromisoformat(aegis["expires_on"]),
        issued_on=datetime.fromisoformat(stamp).date(), path=path.name)


def problems(entry: VexEntry) -> list[str]:
    found = []
    if entry.status not in STATUSES:
        found.append(f"Status {entry.status} ist hier nicht möglich")
    if entry.status == "not_affected" and entry.justification not in JUSTIFICATIONS:
        found.append("not_affected braucht eine Begründung aus dem OpenVEX-Vokabular")
    if entry.status == "affected" and not entry.justification:
        found.append("affected braucht action_statement")
    if not entry.owner:
        found.append("Besitzer fehlt")
    if not entry.products:
        found.append("Produkt fehlt")
    limit = 365 if entry.status == "not_affected" and entry.justification in LONG_LIVED else 90
    if entry.expires_on > entry.issued_on + timedelta(days=limit):
        found.append(f"läuft länger als {limit} Tage")
    return [f"{entry.path} {entry.exception_id}: {text}" for text in found]


def load(folder: Path) -> list[VexEntry]:
    entries = []
    for path in sorted(folder.glob("*.json")) if folder.is_dir() else []:
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
            entries += [_entry(statement, document, path) for statement in document["statements"]]
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError(f"{path}: keine gültige Ausnahme ({error!r})") from error
    ids = [entry.exception_id for entry in entries]
    if len(set(ids)) != len(ids):
        raise ValueError("exception_id kommt mehrfach vor")
    return entries


def create(folder: Path, exception_id: str, vulnerability: str, product: str, status: str,
           justification: str, owner: str, days: int) -> Path:
    now = datetime.now(timezone.utc).replace(microsecond=0)
    reason = "justification" if status == "not_affected" else "action_statement"
    document = {
        "@context": "https://openvex.dev/ns/v0.2.0", "@id": f"urn:aegis:{exception_id}",
        "author": owner, "timestamp": now.isoformat(), "version": 1,
        "statements": [{
            "vulnerability": {"name": vulnerability}, "products": [{"@id": product}], "status": status,
            reason: justification,
            "x_aegis": {"exception_id": exception_id, "owner": owner,
                        "expires_on": (now.date() + timedelta(days=days)).isoformat()},
        }],
    }
    path = folder / f"{exception_id}.openvex.json"
    found = problems(_entry(document["statements"][0], document, path))
    if found:
        raise ValueError("; ".join(found))
    if path.exists():
        raise ValueError(f"{path} gibt es schon")
    folder.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path
