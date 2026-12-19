# Einführung in Aegis

Aegis ist als Sicherheitsschleuse zwischen Build und Deploy geplant. Es soll Befunde integrierter Scanner gegen eine versionierte Richtlinie auswerten und auch nach einem Release neue Schwachstellen verfolgen.

![Geplanter Aegis-Ablauf](docs/overview.svg)

## Erste Schritte

1. Lies [Vision und Abgrenzung](specs/01-vision-und-abgrenzung.md), insbesondere die Grenzen zu Foundry, Slipway und Phoenix.
2. Prüfe die [Anforderungen und Akzeptanzkriterien](specs/02-anforderungen.md), etwa zu Gate, Ausnahmen und Überwachung.
3. Nutze den [Schnittstellenentwurf](specs/03-schnittstellen-und-ereignisse.md) für geplante CLI, API und Ereignisse; der [Umsetzungsplan](specs/04-architektur-und-plan.md) nennt Meilensteine und Abhängigkeiten.

Das Repository enthält derzeit nur Entwürfe. Es gibt noch keine Installation oder ausführbare Projekt-CLI. `aegis scan` und die beschriebenen Dienste sind Zielbild, keine verfügbaren Befehle.

## Lokale Testdaten

Es gibt weder Testkonten noch ausführbare Testdaten oder eine Login-Oberfläche.
Der derzeitige Umfang und die vorgesehenen Grenzen sind in
[docs/local-demo.md](docs/local-demo.md) dokumentiert.

## Engineering-Leitfaden und Agenten

- [Engineering- und Spezifikationsleitfaden](docs/engineering-guide.md)
- [Agent-Anweisungen](AGENTS.md)
- [Skills](.agents/skills/) und [Agents](.agents/agents/)
