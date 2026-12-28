---
name: heming-agent-harness
description: Use when starting or resuming fleet work, checking available facilities, requesting a procedure, using a worker resource or recovering an interrupted action.
metadata:
  version: "0.1.0"
  dependencies: [heming-run-mgr]
  skill_invocation_notation: "Invoke the module by its bare name. Invoke a subcommand as `heming-agent-harness->check()`. Parentheses belong only to subcommands. These calls route skill instructions and are never shell commands."
---

# Worker harness

## Workflow

1. Route a bare invocation to `heming-agent-harness->start()`. For another request, choose one procedure below.
2. Load just its procedure and the selected [facility](references/facilities.md). For freeform requests use the native planning tool to order dependencies.
3. Apply the [worker contract](references/contract.md). Leave domain planning and collaboration decisions to the caller.
4. Return a short list or table of evidence, uncertainty and next action. Keep secrets, private paths of others and raw provider settings out.

## Subcommands

| Subcommand | Question it answers | Inputs and result | Procedure |
| --- | --- | --- | --- |
| `start()` | What can I work on now? | Fresh context or Python observation → assignment and controls | [Start](commands/start.md) |
| `discover()` | Which facilities exist for me? | Optional facility → scoped capabilities | [Discover](commands/discover.md) |
| `check()` | Can I use this operation now? | Operation → read-only evidence | [Check](commands/check.md) |
| `how()` | How should I do this? | Intended action → current recipe | [How](commands/how.md) |
| `use()` | Can you carry out my requested action? | Authorized intent and inputs → outcome | [Use](commands/use.md) |
| `recover()` | What became of my earlier request? | Original identity → reconciled status | [Recover](commands/recover.md) |
| `help()` | Which procedure fits this question? | Question → local instructions | [Help](commands/help.md) |
