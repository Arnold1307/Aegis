"""Vorführung mit erfundenen Befunden: Gate rot, Ausnahme, Gate grün."""

import json
import os
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from aegis.cli import main  # noqa: E402

DIGEST = "sha256:" + "ab" * 32
TRIVY = {"SchemaVersion": 2, "Results": [{"Target": "backend/pom.xml", "Vulnerabilities": [
    {"VulnerabilityID": "CVE-2099-0001", "PkgName": "com.example:json", "InstalledVersion": "2.1.0",
     "FixedVersion": "2.1.4", "Severity": "CRITICAL"},
    {"VulnerabilityID": "CVE-2099-0002", "PkgName": "libfoo", "InstalledVersion": "1.0", "Severity": "HIGH"}]}]}
SEMGREP = {"runs": [{"tool": {"driver": {"name": "Semgrep", "rules": [{"id": "weak-hash"}]}}, "results": [
    {"ruleId": "weak-hash", "level": "warning", "message": {"text": "MD5"}, "locations": [{"physicalLocation": {
        "artifactLocation": {"uri": "src/Hash.java"}, "region": {"startLine": 12}}}]}]}]}


def run(expected: int, *args) -> None:
    print("\n$ aegis", *args, flush=True)
    code = main([str(arg) for arg in args])
    if code != expected:
        sys.exit(f"Erwartet war Exit-Code {expected}, erhalten {code}")


demo = ROOT / "out/demo"
shutil.rmtree(demo, ignore_errors=True)
(demo / "security-reports").mkdir(parents=True)
os.chdir(demo)
Path("security-reports/trivy.json").write_text(json.dumps(TRIVY), encoding="utf-8")
Path("security-reports/semgrep.sarif").write_text(json.dumps(SEMGREP), encoding="utf-8")

run(1, "gate", "security-reports", "--digest", DIGEST)
run(0, "vex", "new", "EXC-shop-1", "CVE-2099-0001", "--product", "com.example:json", "--status", "not_affected",
    "--reason", "vulnerable_code_not_in_execute_path", "--owner", "security@example.org")
run(0, "gate", "security-reports", "--digest", DIGEST, "--json", "aegis-result.json", "--events", "events.jsonl")
print("\nDemo in Ordnung")
