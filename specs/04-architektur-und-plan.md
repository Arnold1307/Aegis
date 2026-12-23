# Aegis 04: Architektur und Umsetzungsplan

> Umsetzungsstand 22.12.2026: Diese Spec beschreibt das Zielbild. Version 0.1.0 setzt einen Teil davon als Kommandozeile um, siehe [README](../README.md#grenzen).

Status: Entwurf · 12.12.2026

[Übersicht des geplanten Sicherheitsflusses](../docs/overview.svg)

## Bauen oder einbinden

| Baustein | Entscheidung |
|---|---|
| Scanner (Gitleaks, Semgrep CE, OSV-Scanner, Trivy, ZAP) | einbinden, als gepinnte Container |
| SCA-Überwachung nach Release | **Dependency-Track einbinden** (Compose: API-Server + Frontend + PostgreSQL) |
| Befundsammlung über alle Werkzeuge | eigener schlanker Befund-Dienst (Gate je Digest, Webhook-Übersetzung, Ereignisse); DefectDojo als spätere Option |
| Richtlinie | OPA/conftest mit Rego-Tests |
| Ausnahmen | OpenVEX-Dateien + `vexctl`-kompatibles Format, Freigabe per PR |
| Abhängigkeits-Updates | Renovate (selbstgehostet oder App) |
| Repo-Hygiene | OpenSSF Scorecard (Action bzw. CLI) |

## Aufbau

```
aegis/
  src/aegis/
    cli.py              # scan | dast | vex | policy
    scanners/           # gitleaks.py, semgrep.py, osv.py, trivy.py, zap.py (Container-Aufrufe)
    policy.py           # conftest-Aufruf, Sperre gegen Lockerung
    vex.py              # OpenVEX lesen, Ablauf prüfen
    sarif.py
    events.py
  service/              # FastAPI: Gates, Dependency-Track-Webhook, Schwachstellen je Release
  policy/               # Rego + Tests, versioniert per Tag
  templates/            # renovate.json, CODEOWNERS-Auszug, VEX-Vorlage
  deploy/dependency-track/compose.yml
  .github/workflows/    # Übergangsweise security.yml aus sdlc-plattform
```

## Datenmodell Befund-Dienst

```
gate(digest, environment, result, policy_version, findings JSONB, exception_ids[], evaluated_at)
vulnerability(id, vuln_id, severity, actively_exploited, package, fix_available, first_seen)
affected_release(vulnerability_id, release_id, environment, deployment_id, status)
cra_clock(vulnerability_id, product, t_detected, t_early_warning_due, t_notification_due, t_final_due)
```

## Meilensteine

| M | Inhalt | Fertig, wenn |
|---|---|---|
| M0 | Specs frei, Repo, `security.yml` und Dependabot-Vorlagen übernommen, Actions per SHA gepinnt | Übernahme-PR in sdlc-plattform entfernt die Dateien dort |
| M1 | `aegis scan` lokal mit Gitleaks, Semgrep, OSV, Trivy; Richtlinie v1 inkl. Lizenzregeln aus `Pipeline/src/pruefstand/license_policy.py` (Code-Umzug mit Tests); SARIF; Foundry-Stufe | AK-1, AK-6 grün in SpecLab und Prüfstand; Prüfstand ruft für Lizenzen Aegis auf |
| M2 | VEX-Ausnahmen, Befund-Dienst, `security.gate_evaluated`, Gate-API für Slipway, Renovate | AK-2, AK-3, AK-4 grün |
| M3 | Dependency-Track, `vulnerability.detected`, KEV, CRA-Uhr, ZAP-Baseline, Scorecard | AK-5 grün; ein simulierter KEV-Fall im Golden Path |

## Abhängigkeiten

- Foundry M1 (SBOM, Stufe `scan`); Slipway M1 (`release.deployed` echt) für A-6.
- sdlc-contracts: Fixtures/Schemas `security.gate_evaluated`, `security.exception_granted`, `vulnerability.detected`; Lückencodes `SECURITY_GATE_FAILED`, `EXCEPTION_EXPIRED`.
- Phoenix M1 für die Übergabe aktiv ausgenutzter Lücken.
- Entscheidung je Produkt: `cra_scope` (Rechtsabteilung bzw. Produktverantwortung).

## Risiken

| Risiko | Gegenmaßnahme |
|---|---|
| Alarmmüdigkeit durch viele `medium`/`low` | Nur `fail`-Regeln blockieren; Rest im Dashboard, wöchentlicher Bericht |
| Ausnahmen als Dauerlösung | Ablauf max. 90 Tage, Ablauf bricht das Gate, Bericht „bald ablaufend“ |
| Betrieb von Dependency-Track (Speicher, Updates) | Sentinel-SLO und Runbook; Dependency-Track ist nicht im kritischen Deploy-Pfad (Gate läuft ohne ihn) |
| Scanner-Updates ändern Ergebnisse | Scanner per Digest gepinnt, Updates über Renovate mit Vergleichslauf |
