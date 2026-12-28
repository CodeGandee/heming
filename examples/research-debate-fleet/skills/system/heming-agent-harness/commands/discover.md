# Which facilities exist for me?

- Input — caller's question or one facility.
- Effects — worker metadata reads only.

1. Establish [current context](../references/contract.md).
2. Read `heming-run-mgr agent how` once. Match the request to the [facility index](../references/facilities.md) or to any plugin-provided topic reported by the run manager.
3. Distinguish advertised support, configured access and unknown state. A command in help only establishes local syntax.

- Result — relevant topics, restrictions and any missing evidence.
- Recovery — if the service cannot be reached, report unknown availability. Refresh the binding before using cached guidance.
