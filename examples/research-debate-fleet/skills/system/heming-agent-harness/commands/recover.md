# What became of my earlier request?

- Input — original operation, target, identity and any receipt.
- Effects — current status and evidence reads only.

1. Refresh [context](../references/contract.md) and check which recovery reads remain permitted.
2. Follow the [facility](../references/facilities.md) recovery path using the original revision, request name, job ID, message reference or UUID.
3. Match the observed result to the original action. Separate pending work from terminal failure and lost evidence.

- Result — known outcome, remaining ambiguity and next permitted lookup.
- Recovery — if identity or evidence is missing, report uncertainty. Never invent a replacement ID, replay an uncertain effect, switch providers or bypass controls.
