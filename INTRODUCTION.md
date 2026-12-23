# Einstieg in Aegis

Eine Richtlinie über alle Scanner. Ausnahmen brauchen Grund und Besitzer und laufen von selbst ab.

1. Die Demo starten: `python demo/run_demo.py`. Sie zeigt den guten und den schlechten Fall.
2. Das Werkzeug auf ein eigenes Repo loslassen: `aegis gate security-reports --environment staging`.
3. Bei Interesse in die CI nehmen, siehe [README](README.md#in-github-actions).

Was Aegis nicht kann, steht im [README unter Grenzen](README.md#grenzen).

## Aufbau

Code in `src/aegis/`, Tests in `tests/`:

- `cli.py`: Sicherheits-Gate über alle Scanner. Exit-Codes: 0 bestanden, 1 nicht bestanden, 2 Fehler.
- `events.py`: Ereignisse im Umschlag sdlc-event/v1. Werkzeuge schreiben JSON-Zeilen; gesendet wird getrennt.
- `findings.py`: Ausgaben verschiedener Scanner in eine Form bringen. Geheimniswerte werden nie übernommen.
- `gate.py`: Befunde, Richtlinie und Ausnahmen zu einem Ergebnis verrechnen.
- `policy.py`: Richtlinie laden. Ein Repo darf sie verschärfen, nie lockern.
- `scan.py`: Vorhandene Scanner als Container starten. Aegis scannt nicht selbst.
- `vex.py`: Ausnahmen als OpenVEX-Dateien. Jede läuft ab, und Geheimnisse lassen sich nicht ausnehmen.

Die [Specs](specs/) beschreiben das Zielbild und sind weiter gefasst als der Code. Regeln für Änderungen stehen im
[Engineering-Leitfaden](docs/engineering-guide.md).
