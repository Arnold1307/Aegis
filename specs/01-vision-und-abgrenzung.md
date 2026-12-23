# Aegis 01: Vision und Abgrenzung

> Umsetzungsstand 22.12.2026: Diese Spec beschreibt das Zielbild. Version 0.1.0 setzt einen Teil davon als Kommandozeile um, siehe [README](../README.md#grenzen).

Status: Entwurf · 12.12.2026 · Übernimmt aus WS-12: A-5 (Scans), A-6 (Abhängigkeits-Updates); AK-2 (Secret im PR)

## Problem

1. **Scans ohne Wirkung.** `security.yml` (Gitleaks, Trivy, Semgrep, Bandit, OSV, SBOM) liegt seit dem 13.11. in sdlc-plattform, ist in keinem Repo eingebunden und lief nie in CI. Action-Versionen sind ungeprüft.
2. **Keine Richtlinie.** Was blockiert und was nur warnt, steht verstreut in Workflow-Parametern (`trivy-severity`, `-lll`). Es gibt keine nachvollziehbare, versionierte Regel.
3. **Keine Ausnahmen.** Ein blockierendes Gate ohne geregelte Ausnahme führt zu Umgehungen (Scanner abschalten). Heute gibt es weder Format noch Freigabe noch Ablauf.
4. **Blind nach dem Release.** Scans laufen nur beim Bau. Neue CVEs in bereits deployten Versionen bemerkt niemand.
5. **Doppelte Zuständigkeit.** Der Prüfstand hat einen Secret-Scan und `pruefstand-sbom`; unklar ist, was davon ein Gate ist.
6. **Regulatorik.** Seit 11.09.2026 gelten die Meldepflichten des EU Cyber Resilience Act für aktiv ausgenutzte Schwachstellen in Produkten mit digitalen Elementen (Frühwarnung 24 h, Meldung 72 h). Ab 11.12.2027 gelten die übrigen Pflichten. Für intern genutzte Werkzeuge greift das nicht, für in Verkehr gebrachte Produkte schon.

## Ziel

Jedes Artefakt wird vor dem Deploy nach einer versionierten Richtlinie bewertet. Das Ergebnis ist ein nachvollziehbares `pass`/`fail` mit gültigen Ausnahmen. Jede deployte Version wird laufend gegen neue Schwachstellen überwacht. Für aktiv ausgenutzte Lücken gibt es einen geprobten Meldeweg.

## Nutzer und Rollen

| Rolle | Tut |
|---|---|
| DEV | sieht Befunde im PR und lokal (`aegis scan`), schlägt Ausnahmen per PR vor |
| Security | pflegt Richtlinie, genehmigt Ausnahmen (Vier-Augen über CODEOWNERS), bewertet Meldepflicht |
| Slipway | fragt Gate-Ergebnis für einen Digest ab |
| Phoenix | erhält `vulnerability.detected` |
| Auditor | liest Gate-Ergebnisse, Ausnahmen und Ablauf im Nachweis |

## Abgrenzung

| Nachbar | Grenze |
|---|---|
| Foundry | erzeugt SBOM und Provenance; Aegis bewertet. Foundry ruft `aegis scan` als Stufe. |
| Prüfstand | bleibt read-only Review. Sein Secret-Scan dient dem Schutz der eigenen Ausgaben (keine Geheimnisse loggen) und als früher Hinweis. Das **blockierende** Secret-Gate ist Aegis. Prüfstand zeigt Aegis-SARIF im Review an. **Vorhandener Code zieht um:** `pruefstand-sbom` und `manifest_inventory.py` werden durch die Foundry-SBOM abgelöst; `license_policy.py` (Lizenzklassifikation auf CycloneDX, `CRITICAL` blockiert) und die Lizenzregeln aus `security_cli.py` werden nach Aegis übernommen und dort Teil der Richtlinie (A-2). Im Prüfstand bleibt höchstens ein Aufruf von Aegis. |
| Keystone | liefert `threats.yaml`. Aegis nutzt es zur Auswahl (z. B. DAST Pflicht bei offenen Spoofing/Tampering-Einträgen) und meldet akzeptierte Risiken nicht doppelt. |
| Slipway | verifiziert Provenance und Signatur vor dem Deploy (eigene Stufe); fragt Aegis-Gate ab. Aegis deployt nichts. |
| Portcullis | Geheimnis-Inventar, Konvention und Rotationsregeln gehören Portcullis. Aegis findet geleakte Geheimnisse und legt über ACTOR eine Rotationsaufgabe für den Besitzer laut Portcullis-Inventar an. |
| Phoenix | führt den Incident bei aktiv ausgenutzter Lücke; Aegis liefert betroffene Releases. |

## Recherche: Stand der Praxis

| Praxis / Werkzeug | Erkenntnis | Übernahme |
|---|---|---|
| OWASP Dependency-Track | SBOM-basierte SCA, über 20.000 Organisationen, Richtlinien-Engine, kann Builds bei Verstoß brechen, dauerhafte Überwachung, Apache 2.0 | **Einbinden** für Überwachung nach Release |
| DefectDojo (ASPM) | Sammelt Befunde aus 200+ Werkzeugen, BSD-3 | Nicht in M1–M2: schweres System für ein kleines Portfolio; Option, wenn mehr als ~20 Repos |
| OpenVEX / CycloneDX VEX | Ausnahme als maschinenlesbare Aussage (`not_affected` + Begründung, z. B. `code_not_reachable`) neben der SBOM | **Ja**, Ausnahmen als OpenVEX im Repo |
| OPA / conftest | Richtlinie als Code, Gate als Pass/Fail-Schritt; Ausnahmeprozess als Sicherheitsventil | **Ja** |
| OpenSSF Scorecard (v5.5) | 18 Prüfungen zur Repo-Hygiene; bewertet Praxis, nicht Sicherheit des Codes | Ja, wöchentlich, nicht blockierend |
| Renovate vs. Dependabot | Renovate gruppiert und plant flexibler, läuft auch auf GitLab | Renovate (GitLab-tauglich, Prüfstand nutzt GitLab); Dependabot-Vorlage bleibt Übergang |
| CISA KEV | Liste aktiv ausgenutzter Schwachstellen | Merkmal „aktiv ausgenutzt“ für Schwere und Meldepflicht |

Quellen: [OWASP Dependency-Track](https://owasp.org/dependencytrack), [DefectDojo](https://github.com/defectdojo/django-defectdojo), [OpenSSF Scorecard](https://github.com/ossf/scorecard), [Anchore – SBOM und Policy as Code](https://anchore.com/blog/sbom-and-policy-as-code-a-developers-guide/), [CNCF – Policy as code in the supply chain](https://cncf.io/blog/2024/02/14/policy-as-code-in-the-software-supply-chain), [Production Readiness Attestation Gates](https://attested-delivery.github.io/docs/specifications/production-readiness-attestation-gates/).

## Nicht-Ziele

- Kein eigener Scanner. Aegis integriert, bewertet und verwaltet.
- Kein vollständiges ASPM in M1–M2.
- Keine automatische Behebung über Renovate-PRs hinaus.
