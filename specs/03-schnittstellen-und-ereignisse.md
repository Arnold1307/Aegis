# Aegis 03: CLI, Richtlinie, Ausnahmen und Ereignisse

> Umsetzungsstand 22.12.2026: Diese Spec beschreibt das Zielbild. Version 0.1.0 setzt einen Teil davon als Kommandozeile um, siehe [README](../README.md#grenzen).

Status: Entwurf · 12.12.2026

## CLI

| Befehl | Zweck | Aufrufer |
|---|---|---|
| `aegis scan [--sbom <datei>] [--image <digest>] [--repo .]` | Scans + Richtlinie, SARIF und `aegis-result.json` | Foundry-Stufe `scan`, lokal |
| `aegis dast --target <url> --service <name>` | ZAP-Baseline | Slipway nach `staging`-Deploy, nächtlich |
| `aegis vex new\|check` | Ausnahme anlegen bzw. Format und Ablauf prüfen | DEV, Security, CI |
| `aegis policy test` | Rego-Tests der Richtlinie | dieses Repo |

## `aegis-result.json` (Auszug)

```json
{ "artifact_digest": "sha256:ab12…", "policy_version": "v1.3.0", "result": "fail",
  "findings": { "critical": 1, "high": 0, "medium": 4, "low": 9, "secrets": 0 },
  "blocking": [ { "id": "CVE-2026-12345", "package": "pkg:maven/com.example/json@2.1.0",
                  "severity": "critical", "fix": "2.1.4", "rule": "sca.fixable_critical" } ],
  "exceptions_applied": [], "exceptions_expired": [] }
```

## REST-API Befund-Dienst

| Methode und Pfad | Zweck | App-Rolle |
|---|---|---|
| `POST /api/v1/results` | Ergebnis hochladen | `security.write` |
| `GET /api/v1/gates/{digest}?environment=` | Gate für Slipway (für `production` inkl. DAST) | `security.read` |
| `POST /api/v1/hooks/dependency-track` | Webhook aus Dependency-Track (HMAC) | intern |
| `GET /api/v1/vulnerabilities?release_id=` | offene Schwachstellen je Release | `security.read` |

## Ereignisse

| Typ | Richtung | Payload (Entwurf) |
|---|---|---|
| `security.gate_evaluated` | produziert | `artifact_digest`, `environment`, `result`, `policy_version`, `findings{…}`, `exception_ids[]`, `scanners[] {name, version}` |
| `security.exception_granted` | produziert (nach Merge einer VEX-Datei) | `exception_id`, `vuln_or_rule`, `vex_status`, `justification`, `expires_on`, `approved_by[]` |
| `vulnerability.detected` | produziert | `vuln_id`, `severity`, `actively_exploited`, `package`, `fix_available`, `affected[] {release_id, environment, deployment_id}`, `cra_deadline` optional |
| `release.deployed` | konsumiert (Feed) | SBOM in Dependency-Track laden (A-6) |
| `build.completed` | konsumiert (Feed) | SBOM-Ort für spätere Bewertung merken |

## Schnittstellen zu Nachbarn

| Nachbar | Was |
|---|---|
| Foundry | ruft `aegis scan`; liefert SBOM-Pfad und Digest |
| Slipway | `GET /gates/{digest}`; ruft `aegis dast` nach `staging` |
| Prüfstand | liest SARIF aus `out/security/` und zeigt Befunde im Review (nicht blockierend) |
| Phoenix | konsumiert `vulnerability.detected` (Feed); bei `actively_exploited` sofortige Übergabe per HTTP mit Receipt (Annahmepflicht, weil Fristen laufen) |
| Portcullis, ACTOR | Besitzer aus `catalog/secrets.yaml` (Portcullis) ermitteln; Rotationsaufgabe als ACTOR-Aufgabe (Übergabe mit Receipt, App-Rolle `handoff.write`) |
| company-mcp | Nachweis übernimmt Gate-Ergebnis je Digest; Lücken `SECURITY_GATE_FAILED`, `EXCEPTION_EXPIRED` |
| Keystone | liest `threats.yaml` für DAST-Pflicht |
| Katalog | Feld `cra_scope` je Projekt (neu, Standard `false`) |
