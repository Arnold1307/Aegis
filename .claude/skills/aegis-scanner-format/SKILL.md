---
name: aegis-scanner-format
description: "Scanner-Format in Aegis ergänzen oder ändern – neuer Berichtstyp, neues Feld, falsch erkannte Schwere oder Fundart in findings.py."
---

# Scanner-Format

Leitsatz: **fail-closed**. Ein Bericht, den Aegis nicht sicher versteht, ist ein Fehler und nie „keine Funde“.

1. Einen echten, gekürzten Bericht des Scanners als Testdaten nehmen und Werte durch erfundene ersetzen. Fertig, wenn darin je ein Fund pro Fundart steht.
2. Zuerst den Test in `tests/test_aegis.py` schreiben: Art, Schwere, Paket, Korrekturversion, Fundort und Aliase.
3. In `src/aegis/findings.py` eine Funktion `_<format>(data)` anlegen und in `parse()` an eindeutigen Schlüsseln erkennen. Reihenfolge beachten: Das engere Merkmal steht vor dem weiteren.
4. Schweregrade nur über `severity()` oder `from_score()` abbilden. Unbekanntes bleibt `unknown` und erzeugt eine Warnung.
5. Dieselbe Lücke aus mehreren Quellen über Aliase zusammenführen, die CVE ist die Haupt-ID.
6. Bei Geheimnissen nur Regel und Fundort übernehmen. Der gefundene Wert darf in keinem Feld, keiner Ausgabe und keiner Fehlermeldung stehen; dafür gibt es einen eigenen Test.

Fertig, wenn auch ein leerer, ein abgeschnittener und ein fremder Bericht getestet sind und `pytest` sowie `python demo/run_demo.py` grün sind. Neues Format in README und `CHANGELOG.md` nennen.
