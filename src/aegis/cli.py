"""Sicherheits-Gate über alle Scanner. Exit-Codes: 0 bestanden, 1 nicht bestanden, 2 Fehler."""

import argparse
import json
import re
import sys
from datetime import date
from pathlib import Path

from aegis import events, findings, gate, policy, scan, vex

VEX = Path("security/vex")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aegis", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument("--policy", type=Path, help="eigene Verschärfungen (TOML)")
    shared.add_argument("--vex", type=Path, help="Ordner mit Ausnahmen, Standard security/vex")
    shared.add_argument("--digest", help="Prüfsumme des Artefakts (sha256:…)")
    shared.add_argument("--environment", default="staging", choices=["dev", "staging", "production"])
    shared.add_argument("--json", type=Path, dest="output")
    shared.add_argument("--events", type=Path)

    check = commands.add_parser("gate", parents=[shared], help="vorhandene Scan-Berichte bewerten")
    check.add_argument("reports", nargs="+", type=Path)

    scanning = commands.add_parser("scan", parents=[shared], help="Scanner starten und bewerten (braucht Docker)")
    scanning.add_argument("repo", nargs="?", default=".", type=Path)
    scanning.add_argument("--only", action="append", choices=sorted(scan.SCANNERS))
    scanning.add_argument("--out", type=Path, help="Ordner für Berichte, Standard <repo>/out/security")
    scanning.add_argument("--image", action="append", default=[], metavar="SCANNER=IMAGE")

    exceptions = commands.add_parser("vex", help="Ausnahmen anlegen und prüfen")
    actions = exceptions.add_subparsers(dest="action", required=True)
    new = actions.add_parser("new")
    new.add_argument("exception_id", help="z. B. EXC-shop-4")
    new.add_argument("vulnerability")
    new.add_argument("--product", required=True, help="Paket wie im Bericht, mit oder ohne @Version")
    new.add_argument("--status", required=True, choices=sorted(vex.STATUSES))
    new.add_argument("--reason", required=True)
    new.add_argument("--owner", required=True)
    new.add_argument("--days", type=int, default=30)
    new.add_argument("--vex", type=Path, default=VEX)
    review = actions.add_parser("check")
    review.add_argument("--vex", type=Path, default=VEX)
    return parser


def _event(result: dict, environment: str, tools: list[str]) -> dict:
    digest = result["artifact_digest"]
    return events.build("security.gate_evaluated", {
        "artifact_digest": digest, "environment": environment, "result": result["result"],
        "policy_version": result["policy_version"], "findings": result["findings"],
        "exception_ids": result["exceptions_applied"], "scanners": [{"name": name} for name in tools],
    }, key="|".join([digest, environment, result["policy_version"], result["result"], str(date.today())]))


def _gate(args, reports: list[Path], root: Path) -> int:
    if args.digest and not DIGEST.fullmatch(args.digest):
        raise ValueError("--digest muss sha256: und 64 Hex-Zeichen haben")
    if args.events and not args.digest:
        raise ValueError("--events braucht --digest, sonst gehört das Ergebnis zu keinem Artefakt")
    found, sources = findings.read(reports)
    rules, rejected = policy.load(args.policy)
    for line in rejected:
        print(f"Lockerung abgelehnt: {line}")
    result = gate.evaluate(found, rules, vex.load(args.vex or root / VEX), date.today(), args.digest)
    print(gate.text(result))
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps({**result, "reports": sources}, indent=2, ensure_ascii=False),
                               encoding="utf-8")
    if args.events:
        events.append(args.events, _event(result, args.environment, sorted({f.tool for f in found}) or sources))
    return 0 if result["result"] == "pass" else 1


def _vex(args) -> int:
    if args.action == "new":
        print(vex.create(args.vex, args.exception_id, args.vulnerability, args.product, args.status, args.reason,
                         args.owner, args.days))
        return 0
    entries, errors = vex.load(args.vex), 0
    for entry in entries:
        texts = vex.problems(entry)
        if entry.expires_on < date.today():
            texts.append(f"{entry.path} {entry.exception_id}: abgelaufen am {entry.expires_on}")
        errors += len(texts)
        for line in texts:
            print(line)
    print(f"{len(entries)} Ausnahmen, {errors} Fehler")
    return 1 if errors else 0


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "vex":
            return _vex(args)
        if args.command == "gate":
            return _gate(args, args.reports, Path("."))
        out = args.out or args.repo / "out/security"
        images = dict(item.split("=", 1) for item in args.image)
        scan.run(args.only or sorted(scan.SCANNERS), args.repo, out, images)
        return _gate(args, [out / f"{n}.json" for n in args.only or sorted(scan.SCANNERS)], args.repo)
    except (OSError, ValueError) as error:
        print(f"Fehler: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
