# Aegis – Sicherheit und Lieferkette

> **Eine Richtlinie über alle Scanner. Ausnahmen brauchen Grund und Besitzer und laufen von selbst ab.**

Jeder Scanner hat eigene Schwellen und eigene Ignorierlisten. Aegis liest Trivy, OSV-Scanner, Gitleaks, npm audit und SARIF und fällt eine Entscheidung. Repos dürfen die Richtlinie verschärfen, nicht aufweichen.

Status: **erste Version (0.1.0)**, Kommandozeile und GitHub Action, noch ohne Einsatz in einem fremden Team · Phase 7 der SDLC-Kette · MIT

## So sieht es aus

![Aegis-Demo: Gate blockiert, Ausnahme wird angelegt, Gate besteht](docs/screenshots/demo.png)

**Was du siehst:** Zwei Scanner-Berichte ergeben ein Urteil. Die kritische Lücke blockiert. Erst eine begründete Ausnahme mit Besitzer öffnet das Gate, und das Ergebnis nennt sie ausdrücklich. Alle Daten sind erfunden.

## In zwei Minuten ausprobieren

Braucht Python 3.12 oder neuer. Kein Server, kein Konto.

```bash
git clone https://github.com/Arnold1307/Aegis.git && cd Aegis
pip install -e ".[test]"
python demo/run_demo.py     # erfundene Daten, Ergebnis in out/demo
```

Im eigenen Repo:

```bash
aegis gate security-reports --environment staging
```

## Befehle

| Befehl | Zweck |
|---|---|
| `aegis gate <berichte…>` | vorhandene Berichte bewerten, wahlweise mit `security.gate_evaluated` |
| `aegis scan [repo]` | Gitleaks und Trivy als gepinnte Container starten und bewerten (braucht Docker) |
| `aegis vex new\|check` | Ausnahmen im OpenVEX-Format anlegen und auf Ablauf prüfen |

Exit-Codes: `0` in Ordnung, `1` Befund, `2` Fehler im Aufruf oder in einer Datei.

Aegis schreibt Ereignisse nach `sdlc-event/v1` in eine Datei (`--events`). Prüfen und zustellen übernimmt `sdlc-events` aus [sdlc-contracts](https://github.com/Arnold1307/sdlc-contracts).

**Nachgewiesen:** Ein echter Lauf über Lodestar mit Gitleaks und Trivy: 29 Commits, kein Fund, Gate offen.

## In GitHub Actions

```yaml
permissions: { contents: read }
steps:
  - uses: actions/checkout@v7
  - uses: Arnold1307/Aegis@main     # für den Betrieb auf einen Commit festlegen
    with:
      args: gate reports --environment staging
```

## Grenzen

- Richtlinien sind TOML statt OPA/Rego. Das reicht für Schwellen und Fristen und spart eine Laufzeit.
- Kein Dienst, der ausgelieferte Versionen laufend überwacht. `security.exception_granted` und `vulnerability.detected` sendet Aegis noch nicht.
- Aegis findet selbst nichts. Es ist so gut wie die Scanner davor.

## Mitwirken und Sicherheit

- **`main` ist geschützt.** Nur der Inhaber `Arnold1307` kann dort pushen oder Pull Requests mergen. Force-Push und Löschen von `main` sind für alle gesperrt.
- **Änderungen von anderen** laufen über einen eigenen Branch oder Fork und einen Pull Request. Zuständig für das Review ist laut [CODEOWNERS](.github/CODEOWNERS) der Inhaber.
- **Keine Geheimnisse ins Repo.** `.env`-Dateien und private Schlüssel sind per `.gitignore` ausgeschlossen; Secret Scanning mit Push Protection ist eingeschaltet.
- **Sicherheitslücken** bitte vertraulich melden: [SECURITY.md](SECURITY.md).

## Mehr

- [Einführung](INTRODUCTION.md) und [Demo im Detail](docs/local-demo.md)
- [Engineering-Leitfaden](docs/engineering-guide.md) und [Agent-Anweisungen](AGENTS.md)
- [Zielbild als Grafik](docs/overview.svg). Es zeigt mehr, als heute umgesetzt ist.
- Specs: [01](specs/01-vision-und-abgrenzung.md), [02](specs/02-anforderungen.md), [03](specs/03-schnittstellen-und-ereignisse.md), [04](specs/04-architektur-und-plan.md). Sie beschreiben das Ziel; bei Abweichungen gilt der Code und der Abschnitt „Grenzen“.
- Alle Werkzeuge zusammen: `python chain-demo/run.py` in [sdlc-plattform](https://github.com/Arnold1307/sdlc-plattform)
