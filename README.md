# Schild – Anwendungssicherheit und Lieferkette

> Status: **Entwurf** (Specs zur Freigabe, kein Code) · Phase 7 der SDLC-Kette · Angelegt 12.12.2026 · Herkunft: WS-12 A-2/A-5/A-6 (Scans, Dependabot) · Entscheidung: `sdlc-plattform/adr/ADR-005-phasenprojekte.md`

## In einfachen Worten

Schild ist die Sicherheitsschleuse der Kette. Er prüft Code, Abhängigkeiten, Container und Konfiguration mit bewährten Scannern, entscheidet nach einer schriftlich festgelegten Richtlinie, ob ein Artefakt weiter darf, und verwaltet Ausnahmen mit Begründung und Ablaufdatum. Außerdem überwacht Schild die Software **nach** dem Release: Wird morgen eine Schwachstelle in einer Bibliothek bekannt, die in Produktion läuft, meldet Schild sie an Einsatz und Rampe.

**Beispiel:** Der Scan findet in `shop-backend@sha256:ab12…` eine kritische CVE in einer JSON-Bibliothek, für die ein Fix existiert. Die Richtlinie sagt: kritisch mit Fix blockiert. Schild meldet `security.gate_evaluated: fail`, und Rampe deployt nicht. Zwei Wochen später wird für eine Bibliothek in der laufenden Version 3.2.0 eine aktiv ausgenutzte Lücke bekannt. Dependency-Track schlägt an, Schild meldet `vulnerability.detected` (KEV = ja), und Einsatz eröffnet einen Incident.

## Was Schild macht und was nicht

| Macht | Macht nicht |
|---|---|
| Scans: Secrets (Gitleaks), SAST (Semgrep), SCA (OSV-Scanner, Trivy), Container, IaC (Trivy config), DAST-Baseline (OWASP ZAP) gegen `staging` | Bedrohungsmodell schreiben (Bauplan) |
| Richtlinie als Code (OPA/Rego): was blockiert, was warnt | SBOM erzeugen (Werkbank; Schild bewertet sie) |
| Ausnahmen als OpenVEX-Dateien im Repo, Freigabe per PR (Security, Vier-Augen), mit Ablauf | Pen-Tests oder Red-Teaming ersetzen |
| Dauerhafte Überwachung deployter SBOMs (Dependency-Track) | Incidents führen (Einsatz) |
| Abhängigkeits-Updates (Renovate) und Repo-Hygiene (OpenSSF Scorecard) | Geheimnisse verwalten (Pforte) |
| Melde-Fristen nach EU Cyber Resilience Act unterstützen (falls ein Produkt in Verkehr gebracht wird) | Rechtsberatung |

## Stellung in der Kette

```
Werkbank ──schild scan──► Schild ──security.gate_evaluated──► Rampe (Deploy-Richtlinie), company-mcp (Nachweis)
Rampe release.deployed ──► Schild (SBOM in Dependency-Track) ──vulnerability.detected──► Einsatz, Rampe
Prüfstand: zeigt Schild-Befunde im Review an (read-only)
```

## Specs

| Datei | Inhalt |
|---|---|
| [specs/01-vision-und-abgrenzung.md](specs/01-vision-und-abgrenzung.md) | Problem, Ziel, Abgrenzung, Recherche |
| [specs/02-anforderungen.md](specs/02-anforderungen.md) | Anforderungen und Akzeptanzkriterien |
| [specs/03-schnittstellen-und-ereignisse.md](specs/03-schnittstellen-und-ereignisse.md) | CLI, Richtlinie, VEX, Ereignisse |
| [specs/04-architektur-und-plan.md](specs/04-architektur-und-plan.md) | Aufbau, Werkzeuge, Meilensteine, Risiken |

## Geplanter Stack

Python 3.12 (CLI `schild`, Befund-Dienst mit FastAPI und PostgreSQL), OPA/conftest, OWASP Dependency-Track (eingebunden, Compose), Scanner als gepinnte Container, Renovate.

## Stand

Nur Specs. Übernimmt in M1 `sdlc-plattform/.github/workflows/security.yml` und `sdlc-plattform/dependabot/`.
