# How should I do this?

- Input — intended operation, caller-owned choices and [current context](../references/contract.md).
- Effects — read the selected procedure and current facts only. Never run examples during discovery.

1. Match the intent to one [facility](../references/facilities.md) or active plugin topic. For a listed topic, reuse the current response or request `heming-run-mgr agent how TOPIC --json` once. Match `harness_topic` to the index and open its local page if present. A reference back here ends discovery.
2. Compare `guidance_revision` with your current task. On mismatch, refresh the task, then obtain matching topic facts before acting.
3. Check availability, warnings, controls and any missing inputs. Use the exact supplied `commands[].argv` where present, including request identities and receipt paths. Keep every element one literal argument. Never evaluate values as code.
4. Otherwise fill only the relevant example from the verified fields in the topic's `content`. Use quoted shell variables or an argument vector. Require caller choices such as recipients and message bodies. Never substitute another worker's binding.
5. Return a concise recipe, expected effect, success evidence and recovery identity. Use a fenced block for multiline commands.

- Recovery — withhold stale or incomplete commands. State the missing value or permission and the next independent check.
