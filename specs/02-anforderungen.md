# Aegis 02: Anforderungen und Akzeptanzkriterien

> Umsetzungsstand 22.12.2026: Diese Spec beschreibt das Zielbild. Version 0.1.0 setzt einen Teil davon als Kommandozeile um, siehe [README](../README.md#grenzen).

Status: Entwurf · 12.12.2026

## Anforderungen

- **A-1 Scan-Satz.** `aegis scan` führt je nach Repo-Inhalt aus: Gitleaks (Secrets, ganze Historie beim ersten Lauf, danach Diff), Semgrep (SAST, Regelsätze `p/java`, `p/typescript`, `p/python`, eigene Regeln), OSV-Scanner und Trivy auf die SBOM der Foundry (SCA), Trivy auf das Image (Betriebssystempakete) und auf IaC/Compose (`trivy config`). Alle Scanner laufen als per Digest gepinnte Container. Ausgabe: SARIF je Scanner + `aegis-result.json`.
- **A-2 Richtlinie als Code.** `policy/` (Rego) in diesem Repo, versioniert und per Tag eingebunden. Standard: Secret jeder Art → `fail`; SCA/Container `CRITICAL` oder `HIGH` mit verfügbarem Fix → `fail`; `CRITICAL` ohne Fix → `warn` mit Pflicht zur Ausnahme binnen 14 Tagen; SAST Schwere `ERROR` → `fail`; Lizenz auf Sperrliste (z. B. AGPL in ausgelieferten Produkten) → `fail` (Vorlage `templates/lieferant-lizenz-pruefung.md` aus sdlc-plattform). Repos dürfen nur verschärfen, nicht lockern.
- **A-3 Ausnahmen als OpenVEX.** `security/vex/*.openvex.json` im Produkt-Repo. Eine Ausnahme nennt CVE oder Regel-ID, Produkt/Komponente, Status (`not_affected`, `affected` mit Begründung, `under_investigation`), Begründung, `exception_id`, Ablaufdatum (max. 90 Tage, bei `not_affected` + `code_not_reachable` max. 12 Monate) und Besitzer. CODEOWNERS: `security/vex/` → Gruppe `security`; der Autor zählt nicht.
- **A-4 Gate-Ergebnis.** Je Artefakt (Digest) ein Ergebnis `pass`/`fail` mit Befunden je Schwere, angewandten Ausnahmen und Richtlinienversion. Abgelaufene Ausnahmen gelten nicht. Das Ergebnis wird als `security.gate_evaluated` gemeldet und im Befund-Dienst abgelegt (`GET /api/v1/gates/{digest}`).
- **A-5 DAST-Baseline.** Nach einem `staging`-Deploy führt Aegis einen OWASP-ZAP-Baseline-Scan (passiv, ohne Angriffe) gegen die öffentlichen Endpunkte aus. Pflicht für Dienste mit offenen oder akzeptierten Spoofing-/Tampering-Einträgen in `threats.yaml` (Keystone), sonst wöchentlich. Ergebnis fließt in das Gate für `production`.
- **A-6 Überwachung nach Release.** Bei `release.deployed` (Feed) lädt Aegis die SBOM des Digests in Dependency-Track (Projekt `<dienst>`, Version `<semver>`, Tag Umgebung). Neue Befunde aus Dependency-Track (Webhook) werden gegen die Richtlinie bewertet; Verstöße erzeugen `vulnerability.detected` mit allen betroffenen `release_id`s und Umgebungen.
- **A-7 Aktiv ausgenutzt.** Ist eine CVE in der CISA-KEV-Liste oder als aktiv ausgenutzt markiert, ist `vulnerability.detected.actively_exploited = true`. Phoenix eröffnet dann automatisch einen Incident mindestens Schwere 2 (siehe Phoenix). Für Produkte mit Merkmal `cra_scope: true` im Katalog startet Aegis die Frist-Uhr (24 h / 72 h / 14 Tage) und zeigt sie im Incident.
- **A-8 Geleakte Geheimnisse.** Ein Gitleaks-Befund auf `main` (nicht nur im PR) erzeugt zusätzlich eine Rotationsaufgabe als ACTOR-Aufgabe (Übergabe mit Receipt) an den Besitzer des Geheimnisses laut Portcullis-Inventar `catalog/secrets.yaml` (Frist 24 h, Portcullis A-10). Ist das Geheimnis dort unbekannt, geht die Aufgabe an die Gruppe `security`. Das Geheimnis selbst wird nie gespeichert oder gesendet, nur Fundort und Typ.
- **A-9 Abhängigkeits-Updates.** Renovate-Konfiguration als Vorlage: wöchentlich gruppiert (patch/minor), Major einzeln, Sicherheitsupdates sofort, Actions per SHA mit Versionskommentar.
- **A-10 Repo-Hygiene.** OpenSSF Scorecard wöchentlich je Repo; Ergebnis im Dashboard, nicht blockierend. Unterschreitet ein Repo 6,0, entsteht ein Hinweis an den Besitzer im Katalog.
- **A-11 Lokale Nutzung.** `aegis scan` läuft lokal mit denselben Containern und derselben Richtlinie wie in CI.

## Akzeptanzkriterien

### AK-1
- **Gegeben** ein PR, der ein Geheimnis im Klartext hinzufügt
- **Wenn** die Foundry-Stufe `scan` läuft
- **Dann** ist das Gate `fail`, der Lauf rot, und die Ausgabe enthält Fundort und Typ, aber nicht den Wert
- **Kritisch** ja

### AK-2
- **Gegeben** ein Image mit einer `CRITICAL`-CVE mit verfügbarem Fix und keine Ausnahme
- **Wenn** Slipway den Deploy nach `staging` prüft
- **Dann** liefert `GET /gates/{digest}` `fail`, und Slipway blockiert mit Verweis auf die CVE
- **Kritisch** ja

### AK-3
- **Gegeben** dieselbe CVE mit gültiger OpenVEX-Ausnahme `not_affected`/`code_not_reachable`, genehmigt von Security
- **Wenn** das Gate neu bewertet wird
- **Dann** ist es `pass`, und `security.gate_evaluated` nennt die `exception_id`

### AK-4
- **Gegeben** eine Ausnahme mit Ablaufdatum gestern
- **Wenn** das Gate bewertet wird
- **Dann** gilt sie nicht, das Gate ist `fail`, und der Nachweis zeigt `EXCEPTION_EXPIRED`

### AK-5
- **Gegeben** `shop-backend@3.2.0` läuft in `production`, und eine neue KEV-gelistete CVE betrifft eine enthaltene Bibliothek
- **Wenn** Dependency-Track den Befund meldet
- **Dann** entsteht binnen 15 Minuten genau ein `vulnerability.detected` mit `release_id shop-backend@3.2.0`, Umgebung `production` und `actively_exploited: true`
- **Kritisch** ja

### AK-6
- **Gegeben** ein Repo setzt in seiner lokalen Richtlinie `CRITICAL` auf `warn`
- **Wenn** `aegis scan` läuft
- **Dann** wird die Lockerung abgelehnt und die zentrale Regel angewandt
