import json
from dataclasses import replace
from datetime import date, timedelta

import pytest

from aegis import findings, gate, policy, scan, vex
from aegis.cli import main

TODAY = date.today()
DIGEST = "sha256:" + "a" * 64


def trivy(level="CRITICAL", fix="2.1.4", package="json"):
    return {"SchemaVersion": 2, "Results": [{"Target": "pom.xml", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2026-1", "PkgName": package, "InstalledVersion": "2.1.0",
         "FixedVersion": fix, "Severity": level}]}]}


def sarif(tool, rule="r1", level="error", **rule_data):
    return {"runs": [{"tool": {"driver": {"name": tool, "rules": [{"id": rule, **rule_data}]}},
                      "results": [{"ruleId": rule, "level": level, "message": {"text": "geheim-123"}, "locations": [
                          {"physicalLocation": {"artifactLocation": {"uri": "a.py"}, "region": {"startLine": 7}}}]}]}]}


@pytest.fixture
def folder(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "scan").mkdir()

    def write(data, name="scan/x.json"):
        (tmp_path / name).write_text(json.dumps(data), encoding="utf-8")
        return tmp_path

    return write


def evaluate(data, exceptions=()):
    return gate.evaluate(findings.parse(data), policy.default(), list(exceptions), TODAY, DIGEST)


@pytest.mark.parametrize("level, fix, result, warnings", [
    ("CRITICAL", "2", "fail", 0), ("HIGH", "2", "fail", 0), ("CRITICAL", "", "pass", 1),
    ("MEDIUM", "2", "pass", 1), ("LOW", "2", "pass", 0), ("SELTSAM", "2", "pass", 1)])
def test_sca_policy_looks_at_severity_and_fix(level, fix, result, warnings):
    outcome = evaluate(trivy(level, fix))
    assert (outcome["result"], len(outcome["warnings"])) == (result, warnings)


def test_ak1_secret_blocks_without_showing_its_value(folder, capsys):
    folder([{"RuleID": "aws-key", "File": "a.env", "StartLine": 3, "Secret": "AKIA-geheim", "Match": "AKIA-geheim"}])
    assert main(["gate", "scan", "--json", "out/r.json"]) == 1
    output = capsys.readouterr().out + open("out/r.json", encoding="utf-8").read()
    assert "a.env:3" in output and "aws-key" in output
    assert "AKIA-geheim" not in output


def test_osv_groups_aliases_under_the_cve():
    data = {"results": [{"source": {"path": "lock"}, "packages": [{
        "package": {"name": "json", "version": "1"}, "groups": [{"ids": ["GHSA-x"], "max_severity": "9.8"}],
        "vulnerabilities": [{"id": "GHSA-x", "aliases": ["CVE-2026-1"], "affected": [
            {"ranges": [{"events": [{"introduced": "0"}, {"fixed": "2"}]}]}]}]}]}]}
    [item] = findings.parse(data)
    assert (item.id, item.severity, item.fix, item.aliases) == ("CVE-2026-1", "critical", "2", ("GHSA-x",))


def test_npm_audit_counts_the_source_once():
    data = {"auditReportVersion": 2, "vulnerabilities": {
        "a": {"via": [{"source": 1, "url": "https://github.com/advisories/GHSA-y", "severity": "high"}],
              "fixAvailable": True},
        "b": {"via": ["a"], "fixAvailable": True}}}
    [item] = findings.parse(data)
    assert (item.id, item.severity) == ("GHSA-y", "high")


@pytest.mark.parametrize("data, kind, severity", [
    (sarif("Semgrep OSS"), "sast", "high"),
    (sarif("semgrep", level="note"), "sast", "low"),
    (sarif("gitleaks", level="note"), "secret", "critical"),
    (sarif("codeql", properties={"security-severity": "9.1"}), "sast", "critical")])
def test_sarif_tools(data, kind, severity):
    [item] = findings.parse(data)
    assert (item.kind, item.severity, item.place) == (kind, severity, "a.py:7")


@pytest.mark.parametrize("data", [{"x": 1}, [], [{"a": 1}], {"runs": [{}]}])
def test_unreadable_reports_never_pass(folder, data):
    folder(data)
    # Eine leere Gitleaks-Liste ist gültig: nichts gefunden.
    assert main(["gate", "scan"]) == (0 if data == [] else 2)


def test_no_report_is_an_error(folder):
    folder({}, "x.txt")
    assert main(["gate", "scan"]) == 2


def exception(**changes):
    base = vex.VexEntry("EXC-shop-4", "CVE-2026-1", ("json",), "not_affected",
                        "vulnerable_code_not_in_execute_path", "sam", TODAY + timedelta(days=30), TODAY, "x.json")
    return replace(base, **changes)


def test_ak3_valid_exception_opens_the_gate_and_is_named():
    outcome = evaluate(trivy(), [exception()])
    assert (outcome["result"], outcome["exceptions_applied"]) == ("pass", ["EXC-shop-4"])


def test_ak4_expired_exception_does_not_count():
    entry = exception(expires_on=TODAY - timedelta(days=1), issued_on=TODAY - timedelta(days=40))
    outcome = evaluate(trivy(), [entry])
    assert outcome["result"] == "fail"
    assert outcome["blocking"][0]["note"] == "EXCEPTION_EXPIRED"
    assert outcome["exceptions_expired"] == ["EXC-shop-4"]


@pytest.mark.parametrize("changes", [
    {"products": ("jso",)}, {"vulnerability": "CVE-2026-2"}, {"status": "under_investigation"},
    {"justification": "keine Lust"}, {"expires_on": TODAY + timedelta(days=400)},
    {"status": "affected", "expires_on": TODAY + timedelta(days=91)}, {"owner": ""}])
def test_exceptions_that_do_not_apply(changes):
    assert evaluate(trivy(), [exception(**changes)])["result"] == "fail"


def test_secrets_cannot_be_excepted():
    data = [{"RuleID": "aws-key", "File": "a.env", "StartLine": 3}]
    outcome = evaluate(data, [exception(vulnerability="aws-key", products=("*",))])
    assert outcome["result"] == "fail"


def test_ak6_repos_may_only_tighten(folder, capsys):
    root = folder(trivy())
    (root / "p.toml").write_text('[sca]\ncritical = "warn"\nmedium = "fail"\n', encoding="utf-8")
    assert main(["gate", "scan", "--policy", "p.toml"]) == 1
    assert "Lockerung abgelehnt: [sca] critical" in capsys.readouterr().out
    folder(trivy("MEDIUM"))
    assert main(["gate", "scan"]) == 0
    assert main(["gate", "scan", "--policy", "p.toml"]) == 1


def test_vex_file_round_trip(folder):
    folder(trivy())
    new = ["vex", "new", "EXC-shop-4", "CVE-2026-1", "--product", "json", "--status", "not_affected",
           "--reason", "vulnerable_code_not_in_execute_path", "--owner", "sam"]
    assert main(["gate", "scan"]) == 1
    assert main(new) == 0
    assert main(new) == 2
    assert main(["vex", "check"]) == 0
    assert main(["gate", "scan"]) == 0
    assert main([*new[:2], "EXC-shop-5", *new[3:], "--days", "400"]) == 2


def test_event_needs_a_digest(folder):
    folder(trivy("LOW"))
    assert main(["gate", "scan", "--events", "e.jsonl"]) == 2
    assert main(["gate", "scan", "--events", "e.jsonl", "--digest", DIGEST]) == 0
    event = json.loads(open("e.jsonl", encoding="utf-8").read())
    assert event["event_type"] == "security.gate_evaluated"
    assert event["payload"]["artifact_digest"] == DIGEST


def test_scanners_mount_the_repo_read_only(tmp_path):
    for name in scan.SCANNERS:
        assert any(part.endswith(":/repo:ro") for part in scan.command(name, tmp_path, tmp_path))
    assert "--redact" in scan.command("gitleaks", tmp_path, tmp_path)
