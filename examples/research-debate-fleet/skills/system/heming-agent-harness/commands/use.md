# Can you carry out my requested action?

- Input — an explicit request to act, target, required choices and [current context](../references/contract.md).
- Effects — only the requested [facility](../references/facilities.md) action within the current grant.

1. Obtain its [recipe](how.md) and [check](check.md) prerequisites. A recipe request alone authorizes no action.
2. Refresh controls and operation-specific limits before execution. Leave the final admission decision to the service.
3. Preserve the operation identity before issuing the request where supported. Execute once using the advertised tool and parameters.
4. Inspect the scoped receipt and verify its result. Treat acceptance, completion and correctness as separate observations.

- Result — actual effect, identity, evidence and unresolved work.
- Recovery — reconcile an ambiguous response with [recover](recover.md). Stop if permission or required arguments cannot be confirmed.
