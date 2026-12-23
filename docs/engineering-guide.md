# Aegis: Engineering- und Spezifikationsleitfaden

## Zweck und aktueller Stand

Aegis ist ein Kommandozeilen-Werkzeug in Python (`src/aegis/`) mit Tests und Demo. Die Specs beschreiben ein weiter gefasstes Zielbild. Was davon fehlt oder bewusst anders gelöst ist, steht im [README unter Grenzen](../README.md#grenzen).

## Regeln für den Code

- Python 3.12, so wenig Abhängigkeiten wie möglich. Fertige Werkzeuge aufrufen, nicht nachbauen.
- Neues Verhalten zuerst als Test. `pytest` und `python demo/run_demo.py` müssen grün sein.
- Fehlt ein Beleg, ist das Ergebnis „nicht belegt“, nie „in Ordnung“.
- Fremde Eingaben nie durch eine Shell geben, Geheimnisse und Personendaten nie ausgeben.
- Neue oder geänderte Ereignisse brauchen Schema und Fixture in `sdlc-contracts`.

## Verbindliche Dokumente

Die vier Dateien in [`specs/`](../specs/) bilden gemeinsam den fachlichen Entwurf:

1. [Vision und Abgrenzung](../specs/01-vision-und-abgrenzung.md) bestimmt Verantwortung und Nicht-Ziele.
2. [Anforderungen](../specs/02-anforderungen.md) beschreibt erwartetes Verhalten.
3. [Schnittstellen und Ereignisse](../specs/03-schnittstellen-und-ereignisse.md) definiert Integrationsgrenzen.
4. [Architektur und Plan](../specs/04-architektur-und-plan.md) beschreibt die vorgeschlagene Umsetzung und offene Schritte.

Bei Widersprüchen darf dieser Leitfaden die Spezifikationen nicht stillschweigend überstimmen. Unklare oder widersprüchliche Anforderungen sind als offene Entscheidung festzuhalten.

## Änderungsablauf

1. Vor einer Änderung alle vier Spezifikationen sowie die [Projektübersicht](overview.svg) lesen.
2. Betroffene Anforderungen und Schnittstellen identifizieren; IDs und bestehende Begriffe unverändert weiterverwenden.
3. Anforderungen, Ereignisse und Architektur gemeinsam aktualisieren, wenn die Änderung mehrere Ebenen betrifft.
4. Noch nicht freigegebene oder implementierte Inhalte als Entwurf kennzeichnen. Keine Endpunkte, Konten, Tests oder Betriebsfunktionen erfinden.
5. Links prüfen, `pytest`, `python demo/run_demo.py` und `git diff --check` ausführen.

## Abgrenzung

Der lokale Umfang ist in [local-demo.md](local-demo.md) beschrieben. Darin steht ausdrücklich, dass aktuell weder Testkonto noch Login-Oberfläche existieren. Sicherheitsanforderungen dieses Projekts sind kein Ersatz für die Authentifizierungs- und Geheimnisverwaltung in den dafür zuständigen SDLC-Komponenten.

## Git-Historie und Pull Requests

Für freigegebene Historienbereinigungen gilt die lokale
[Checkliste](../.agents/skills/git-historienbereinigung/SKILL.md): Zugangsdaten zuerst
sperren oder rotieren, Referenzen und Sicherungen prüfen und GitHub-PR-Refs gesondert behandeln.
