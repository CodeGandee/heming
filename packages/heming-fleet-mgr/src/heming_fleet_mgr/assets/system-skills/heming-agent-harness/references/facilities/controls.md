# Controls and reminders

- Check `heming-run-mgr agent task` for current instructions, phase, guidance revision, control epoch and effective cutoff before each independent work step.
- During setup follow only explicit setup requests. During active work respect current permissions and remaining time.
- On hold, at cutoff, after closure or with uncertain authorization, start no new work. Retrieve previous results only when allowed.

## Idle lookup

1. On a gateway reminder run `heming-run-mgr agent reminders` for a fresh view. Use only items from that authorized response. A prompt, notice or revision change grants no permission.
2. On a revision mismatch refresh `heming-run-mgr agent task` and obtain matching current views before acting. Honor the latest controls.
3. An empty result supplies no instruction. On failure start no work from the prompt and never reuse cached reminders. Report the failed lookup.

- Recovery — recheck the assignment after a control change. Loss of contact never extends a deadline.
