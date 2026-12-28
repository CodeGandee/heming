# Can I use this operation now?

- Input — one operation, its target and current [context](../references/contract.md).
- Effects — bounded read-only lookups only. Never provision, change packages, request leases, launch workloads, push, send, acknowledge, mark read or spend provider quota.

1. Check the [facility](../references/facilities.md) for current binding, permission, service health and capacity separately. Record each observation with its scope.
2. Use the most specific supported outcome below. Keep independent limitations visible.
3. Return known evidence, remaining uncertainty and the next safe action. Never infer upstream health from configured access.

| Outcome | Evidence | Recovery |
| --- | --- | --- |
| disabled | Explicitly switched off | Use independently enabled facilities |
| missing | Required installation or binding absent | Identify the missing dependency |
| unknown | Missing telemetry or inconclusive response | Refresh the scoped observation |
| unhealthy | Observed failure of the required service | Report the failure and stop dependent work |
| degraded | Verified partial functionality | Limit use to verified operations |
| busy | Eligible service lacks capacity | Wait within the window or choose independent work |
| restricted | Hold, cutoff, insufficient grant or exhausted allowance | Respect controls and recover permitted results only |
| ready | Required observations currently positive | Recheck at execution, capacity can change |
