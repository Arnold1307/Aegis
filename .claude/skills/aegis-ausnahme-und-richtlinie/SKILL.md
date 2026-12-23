---
name: aegis-ausnahme-und-richtlinie
description: "Ausnahmen (OpenVEX) und Gate-Richtlinie in Aegis ändern – neue Regel, Frist, Begründung, Schwelle je Umgebung oder Lockerung durch ein Repo."
---

# Ausnahme und Richtlinie

Zwei Regeln tragen das Gate: Ein Repo darf die Richtlinie **nur verschärfen**, und eine Ausnahme ist **befristet und einer Person zugeordnet**.

## Richtlinie (`src/aegis/policy.py`)
- Jede neue Stellschraube braucht eine Ordnung „strenger/lockerer“. Eine lockerere Angabe aus dem Repo wird verworfen und im Ergebnis genannt.
- Tests als Tabelle: Schwere × Korrektur vorhanden × Umgebung.

## Ausnahme (`src/aegis/vex.py`)
- Laufzeiten stehen als Konstanten im Modul; lange Laufzeit nur für die Begründungen in `LONG_LIVED`.
- Geheimnisse sind nicht ausnehmbar. `under_investigation` öffnet nichts.
- Ungültig oder abgelaufen heißt: deckt nicht ab, und der Grund steht im Bericht.
- Eine angewandte Ausnahme bleibt im Ergebnis sichtbar.

Fertig, wenn für jede Änderung ein Test zeigt, dass der lockere, der abgelaufene und der unvollständige Fall das Gate geschlossen lassen.
