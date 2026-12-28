# Research Debate Fleet (Pure-CPU Example)

This example defines a pure-CPU, zero-GPU, two-team multi-persona Heming fleet designed for open-ended technical research and structured peer debate. Five distinct personas collaborate across two complementary teams using free communication and self-organization—with explicit team charters, rich peer discovery cards, and zero mandatory static handoffs.

## Fleet Composition

```text
  Fleet: research-debate (topology: open-fleet, zero GPU requirements)
  ├── Team: investigation
  │   ├── proponent   (Aria Chen       — Hypothesis Architect)
  │   ├── empiricist  (Mateo Alvarez   — Empirical Analyst)
  │   └── historian   (Nadia Okafor    — Prior-Art Specialist)
  └── Team: critique
      ├── skeptic     (Viktor Lindholm — Adversarial Reviewer)
      └── synthesizer (Mei-Ling Zhou   — Research Integrator)
```

## Quick Verification

From the `heming` repository root:

```bash
# Validate the editable specialization
pixi run heming-fleet-mgr validate --stage specialization examples/research-debate-fleet

# Freeze into an immutable run inputs snapshot
pixi run heming-fleet-mgr freeze --source examples/research-debate-fleet --output .tmp/debate-run/inputs

# Validate the frozen snapshot
pixi run heming-fleet-mgr validate --stage inputs .tmp/debate-run/inputs

# Bind to an example pure-CPU host configuration (offline, no secrets)
pixi run heming-fleet-mgr instantiate bind \
  --source .tmp/debate-run/inputs \
  --output .tmp/debate-run/instantiation \
  --config-dir examples/research-debate-fleet \
  --config-name bindings \
  --override space=/srv/heming-example \
  --override run_id=debate-001
```
