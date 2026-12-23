"""Ausgaben verschiedener Scanner in eine Form bringen. Geheimniswerte werden nie übernommen."""

import json
import re
from dataclasses import dataclass
from pathlib import Path

SEVERITIES = ("critical", "high", "medium", "low", "unknown")
SECRET_TOOLS = ("gitleaks", "trufflehog", "detect-secrets")
SARIF_LEVELS = {"error": "high", "warning": "medium", "note": "low", "none": "unknown"}
ALIASES = {"moderate": "medium", "negligible": "low", "info": "low", "informational": "low"}


@dataclass(frozen=True)
class Finding:
    kind: str  # secret | sca | sast | config | license
    id: str
    severity: str
    tool: str
    package: str = ""
    fix: str = ""
    place: str = ""
    aliases: tuple[str, ...] = ()


def severity(text) -> str:
    value = str(text or "").lower()
    value = ALIASES.get(value, value)
    return value if value in SEVERITIES else "unknown"


def from_score(score) -> str:
    """CVSS-Punkte nach der Einteilung von FIRST."""
    try:
        value = float(score)
    except (TypeError, ValueError):
        return "unknown"
    return "critical" if value >= 9 else "high" if value >= 7 else "medium" if value >= 4 else "low"


def _trivy(data: dict) -> list[Finding]:
    found = []
    for result in data.get("Results") or []:
        target = result.get("Target", "")
        for v in result.get("Vulnerabilities") or []:
            package = (v.get("PkgIdentifier") or {}).get("PURL") or f"{v['PkgName']}@{v.get('InstalledVersion', '')}"
            found.append(Finding("sca", v["VulnerabilityID"], severity(v.get("Severity")), "trivy", package,
                                 v.get("FixedVersion", ""), target))
        for m in result.get("Misconfigurations") or []:
            if m.get("Status", "FAIL") == "FAIL":
                found.append(Finding("config", m["ID"], severity(m.get("Severity")), "trivy", place=target))
        for s in result.get("Secrets") or []:
            found.append(Finding("secret", s["RuleID"], "critical", "trivy",
                                 place=f"{target}:{s.get('StartLine', '')}"))
        for item in result.get("Licenses") or []:
            found.append(Finding("license", item["Name"], severity(item.get("Severity")), "trivy",
                                 item.get("PkgName", ""), place=target))
    return found


def _osv(data: dict) -> list[Finding]:
    found = []
    for result in data.get("results") or []:
        source = (result.get("source") or {}).get("path", "")
        for package in result.get("packages") or []:
            info = package["package"]
            name = f"{info['name']}@{info.get('version', '')}"
            details = {v["id"]: v for v in package.get("vulnerabilities") or []}
            for group in package.get("groups") or [{"ids": [key]} for key in details]:
                entries = [details[i] for i in group["ids"] if i in details]
                fixes = [event["fixed"] for v in entries for a in v.get("affected") or []
                         for r in a.get("ranges") or [] for event in r.get("events") or [] if "fixed" in event]
                level = from_score(group.get("max_severity"))
                if level == "unknown" and entries:
                    level = severity((entries[0].get("database_specific") or {}).get("severity"))
                names = {*group["ids"], *(group.get("aliases") or []),
                         *(alias for v in entries for alias in v.get("aliases") or [])}
                shown = next((n for n in sorted(names) if n.startswith("CVE-")), group["ids"][0])
                found.append(Finding("sca", shown, level, "osv-scanner", name, fixes[0] if fixes else "", source,
                                     tuple(sorted(names - {shown}))))
    return found


def _sarif(data: dict) -> list[Finding]:
    found = []
    for run in data.get("runs") or []:
        driver = run["tool"]["driver"]
        tool, rules = driver["name"].lower(), {r["id"]: r for r in driver.get("rules") or []}
        for result in run.get("results") or []:
            if result.get("suppressions"):
                continue
            rule_id = result.get("ruleId") or (result.get("rule") or {}).get("id") or "ohne-regel"
            rule = rules.get(rule_id, {})
            level = result.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning"
            score = (rule.get("properties") or {}).get("security-severity")
            place = ""
            for location in (result.get("locations") or [])[:1]:
                physical = location.get("physicalLocation") or {}
                line = (physical.get("region") or {}).get("startLine", "")
                place = f"{(physical.get('artifactLocation') or {}).get('uri', '')}:{line}".rstrip(":")
            secret = any(name in tool for name in SECRET_TOOLS)
            kind = "secret" if secret else "sca" if re.match(r"(CVE|GHSA)-", rule_id) else "sast"
            grade = "critical" if secret else from_score(score) if score else SARIF_LEVELS.get(level, "unknown")
            found.append(Finding(kind, rule_id, grade, tool, place=place))
    return found


def _gitleaks(data: list) -> list[Finding]:
    return [Finding("secret", item["RuleID"], "critical", "gitleaks",
                    place=f"{item.get('File', '')}:{item.get('StartLine', '')}") for item in data]


def _npm(data: dict) -> list[Finding]:
    found = []
    for name, item in data["vulnerabilities"].items():
        fix = item.get("fixAvailable")
        version = fix.get("version", "") if isinstance(fix, dict) else "npm audit fix" if fix else ""
        for via in item.get("via") or []:
            if isinstance(via, dict):  # Text verweist nur auf ein anderes Paket in derselben Liste
                ghsa = str(via.get("url", "")).rsplit("/", 1)[-1]
                found.append(Finding("sca", ghsa or str(via.get("source")), severity(via.get("severity")),
                                     "npm audit", f"{name}@{via.get('range', '')}", version))
    return found


def parse(data, name: str = "Eingabe") -> list[Finding]:
    """Unbekannte Formate sind ein Fehler: ein nicht gelesener Bericht wäre sonst ein grünes Gate."""
    try:
        if isinstance(data, list) and all(isinstance(i, dict) and "RuleID" in i for i in data):
            return _gitleaks(data)
        if isinstance(data, dict):
            if "runs" in data:
                return _sarif(data)
            if "SchemaVersion" in data or "Results" in data:
                return _trivy(data)
            if "auditReportVersion" in data:
                return _npm(data)
            if "results" in data and all("packages" in r for r in data["results"] or []):
                return _osv(data)
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError(f"{name}: unvollständiger Bericht ({error!r})") from error
    raise ValueError(f"{name}: Format nicht erkannt (möglich: SARIF, Trivy, OSV-Scanner, Gitleaks, npm audit)")


def read(paths: list[Path]) -> tuple[list[Finding], list[str]]:
    files = [f for p in paths for f in (sorted([*p.rglob("*.json"), *p.rglob("*.sarif")]) if p.is_dir() else [p])]
    if not files:
        raise ValueError("Keine Scan-Berichte gefunden. Ohne Scan gibt es kein grünes Gate.")
    found: dict[tuple, Finding] = {}
    for file in files:
        try:
            data = json.loads(file.read_text(encoding="utf-8-sig"))
        except json.JSONDecodeError as error:
            raise ValueError(f"{file}: kein gültiges JSON ({error})") from error
        for item in parse(data, file.name):
            found.setdefault((item.kind, item.id, item.package, item.place), item)
    return list(found.values()), [file.name for file in files]
