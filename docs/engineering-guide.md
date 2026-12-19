# Aegis: Engineering- und Spezifikationsleitfaden

## Zweck und aktueller Stand

Aegis beschreibt den Sicherheits- und Lieferkettenbereich der SDLC-Plattform. Dieses Repository ist laut [README](../README.md) ein Entwurf; es enthält derzeit Spezifikationen, keine ausführbare Anwendung. Die Dokumente legen ein Zielbild fest und belegen keine bereits implementierten Funktionen.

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
5. Querverweise prüfen und `git diff --check` ausführen. Für dieses Dokumenten-Repository keine Laufzeit- oder Anwendungstests behaupten.

## Abgrenzung

Der lokale Umfang ist in [local-demo.md](local-demo.md) beschrieben. Darin steht ausdrücklich, dass aktuell weder Testkonto noch Login-Oberfläche existieren. Sicherheitsanforderungen dieses Projekts sind kein Ersatz für die Authentifizierungs- und Geheimnisverwaltung in den dafür zuständigen SDLC-Komponenten.

