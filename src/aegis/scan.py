"""Vorhandene Scanner als Container starten. Aegis scannt nicht selbst."""

import shutil
import subprocess
from pathlib import Path

# Per Digest gepinnt: ein Scanner-Update ist eine bewusste Änderung, kein Zufall.
SCANNERS = {
    "gitleaks": ("ghcr.io/gitleaks/gitleaks:v8.28.0@sha256:"
                 "cdbb7c955abce02001a9f6c9f602fb195b7fadc1e812065883f695d1eeaba854",
                 ["git", "/repo", "--report-format", "json", "--report-path", "/out/gitleaks.json",
                  "--redact", "--exit-code", "0", "--no-banner"]),
    "trivy": ("ghcr.io/aquasecurity/trivy:0.67.2@sha256:"
              "e2b22eac59c02003d8749f5b8d9bd073b62e30fefaef5b7c8371204e0a4b0c08",
              ["fs", "/repo", "--scanners", "vuln,misconfig", "--format", "json", "--output", "/out/trivy.json",
               "--skip-dirs", "**/node_modules", "--skip-dirs", "**/target", "--quiet"]),
}


def command(name: str, repo: Path, out: Path, image: str | None = None) -> list[str]:
    default, arguments = SCANNERS[name]
    return ["docker", "run", "--rm", "-v", f"{repo.resolve()}:/repo:ro", "-v", f"{out.resolve()}:/out",
            image or default, *arguments]


def run(names: list[str], repo: Path, out: Path, images: dict[str, str]) -> None:
    if not shutil.which("docker"):
        raise ValueError("Docker fehlt. Vorhandene Berichte wertet `aegis gate <ordner>` ohne Docker aus.")
    out.mkdir(parents=True, exist_ok=True)
    for name in names:
        report = out / f"{name}.json"
        report.unlink(missing_ok=True)
        print(f"== {name}", flush=True)
        code = subprocess.run(command(name, repo, out, images.get(name))).returncode
        if code != 0 or not report.is_file():
            raise ValueError(f"{name} ist fehlgeschlagen (Exit-Code {code}), kein Gate ohne vollständigen Scan")
