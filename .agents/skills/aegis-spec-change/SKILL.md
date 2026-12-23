---
name: aegis-spec-change
description: Use when editing Aegis security and software-supply-chain scope, requirements, interfaces, events, or architecture.
---

# Aegis spec change

Keep planned and implemented behavior apart. Before editing, read [the engineering guide](../../../docs/engineering-guide.md), [vision](../../../specs/01-vision-und-abgrenzung.md), [requirements](../../../specs/02-anforderungen.md), [interfaces](../../../specs/03-schnittstellen-und-ereignisse.md), and [architecture plan](../../../specs/04-architektur-und-plan.md).

## Checklist

1. State the problem and affected security or supply-chain boundary; check that it belongs to Aegis rather than another SDLC component.
2. Preserve requirement IDs and existing vocabulary. Add or update traceability in every affected spec.
3. Update interface/event contracts and architecture whenever the behavior crosses a component boundary.
4. Separate approved requirements, proposals, and unresolved decisions. Never describe a proposal as shipped behavior.
5. Compare each claim with `src/` and the README section "Grenzen": the specs describe more than the code does. Run `pytest`, `python demo/run_demo.py` and `git diff --check`, and check Markdown links.

