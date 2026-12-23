# Agent instructions

Read [the engineering guide](docs/engineering-guide.md) and the four linked specifications before changing Aegis documentation.

- Code lives in `src/aegis/`, tests in `tests/`. The specs describe a wider target; the README section "Grenzen" lists what is missing. Keep it truthful.
- Preserve requirement identifiers and traceability across vision, requirements, interfaces, and architecture.
- Mark proposals and unresolved decisions clearly; do not invent code, tests, credentials, or operational behavior.
- Run `pytest`, `python demo/run_demo.py` and `git diff --check`; validate Markdown links.

The reusable authoring checklist is [Aegis spec change](.agents/skills/aegis-spec-change/SKILL.md). For a read-only consistency review, use [Aegis spec reviewer](.agents/agents/aegis-spec-reviewer.md).

## Agents and skills for this code

Read the matching file before you start; Claude Code loads them by itself.

| File | Use for |
|---|---|
| [`aegis-scanner-format`](.claude/skills/aegis-scanner-format/SKILL.md) | Skill: Scanner-Format in Aegis ergänzen oder ändern |
| [`aegis-ausnahme-und-richtlinie`](.claude/skills/aegis-ausnahme-und-richtlinie/SKILL.md) | Skill: Ausnahmen (OpenVEX) und Gate-Richtlinie in Aegis ändern |
| [`aegis-gate-reviewer`](.claude/agents/aegis-gate-reviewer.md) | Agent: Prüft Aegis-Änderungen darauf, ob das Gate irgendwo fälschlich grün wird oder ein Geheimnis ausgibt |
