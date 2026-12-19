# Aegis – Anwendungssicherheit und Lieferkette

> **Status: Entwurf.** Die Specs warten auf Freigabe; dieses Repository enthält noch keinen Code. Aegis ist Phase 7 der SDLC-Kette.

> **Lokale Testkonten:** Nicht anwendbar, da es noch keine ausfuehrbare Anwendung
> gibt. Es gibt keine Login-Seite und daher keinen authentifizierten UI-Screenshot;
> der aktuelle Stand besteht aus Entwurfsdokumenten und Specs.
> [Lokaler Testdaten- und Funktionsumfang](docs/local-demo.md).

Aegis soll Artefakte vor dem Deploy anhand einer versionierten Sicherheitsrichtlinie bewerten und deployte Versionen auf neue Schwachstellen überwachen. Foundry erzeugt die SBOM; Aegis bewertet sie. Slipway entscheidet über den Deploy, Phoenix führt Incidents.

![Geplanter Aegis-Ablauf](docs/overview.svg)

## Geplanter Umfang

- Scanner für Secrets, Code, Abhängigkeiten, Container und Konfiguration integrieren; Ergebnisse je Digest als Gate bereitstellen.
- Ausnahmen als OpenVEX mit Freigabe und Ablauf verwalten.
- Deployte SBOMs mit Dependency-Track überwachen und relevante Schwachstellen an Phoenix melden.

Geplant sind Python 3.12, FastAPI und PostgreSQL, OPA/conftest sowie gepinnte Scanner-Container. `aegis scan` ist ein **geplanter**, hier noch nicht verfügbarer Befehl. Die Übernahme vorhandener Security-Workflows ist im [Umsetzungsplan](specs/04-architektur-und-plan.md) beschrieben.

## Einstieg und Dokumentation

- [Einführung und Onboarding](INTRODUCTION.md)
- [Vision und Abgrenzung](specs/01-vision-und-abgrenzung.md)
- [Anforderungen und Akzeptanzkriterien](specs/02-anforderungen.md)
- [Schnittstellen und Ereignisse](specs/03-schnittstellen-und-ereignisse.md)
- [Architektur und Umsetzungsplan](specs/04-architektur-und-plan.md)

## Engineering-Leitfaden und Agenten

- [Engineering- und Spezifikationsleitfaden](docs/engineering-guide.md)
- [Agent-Anweisungen](AGENTS.md)
- [Skills](.agents/skills/) und [Agents](.agents/agents/)
