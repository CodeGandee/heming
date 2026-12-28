# heming-fleet-mgr

Author `heming` fleet materials on the host and prepare native Houmao profiles in the run container. The CLI stops before launch. Install the same package version on both the authoring host and the run container.

| Operator step | Command |
| --- | --- |
| Start from a reusable definition or an editable specialization | `scaffold template` or `scaffold specialization` |
| Browse, inspect, copy and compare packaged system skills | `system-skills list`, `show`, `export`, `verify` |
| Generate and customize an editable fleet | `specialize` |
| Compose, check and review task guidance | `guidance compose`, `validate`, `render`, `explain`, `diff` |
| Prepare an independent specialization for review after a major upgrade | `migrate --source OLD --output NEW` |
| Record the selected definition once per run | `freeze` |
| Resolve resources and produce the host handoff | `instantiate bind` |
| Prepare profiles on the target | `instantiate prepare` |
| Read, validate and compare | `parse`, `schema`, `validate`, `inspect`, `diff` |
| Compose standalone configuration or render one text template | `utils compose`, `utils render` |

Installed CLI plugins registered under the `heming.cli.fleet` entry-point group are automatically mounted onto `heming-fleet-mgr`.

## Preview without a deployment

Run in a private directory with your selected `guidance.yaml`. The default is the shared task. An unlisted worker inherits it. Only binding verifies names against the final roster. The last section previews any reminders separately. On a live worker those appear only through `agent reminders`.

```bash
heming-fleet-mgr schema --stage specialization --kind guidance
heming-fleet-mgr guidance render guidance.yaml
heming-fleet-mgr guidance render guidance.yaml --agent t02 --output t02.md
heming-fleet-mgr --json guidance render guidance.yaml --agent t02
```

Choose a new file for each output. JSON carries ordered blocks with separate descriptions. Keep both formats private. For version 2, repeat `--overlay FILE` in merge order or select a Hydra recipe. For a bound fleet, `heming-fleet-mgr guidance render --bound runs/example/instantiation` groups identical initial instructions and lists all recipients.
