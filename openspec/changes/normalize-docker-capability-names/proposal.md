# Proposal

## Why

Docker can return `CAP_CHOWN` in the inspection of a container created with `--cap-add CHOWN`. Heming rejected an otherwise matching agent at creation and could not reconcile its receipt.

## What Changes

- Accept the bare or Linux-prefixed spelling of each approved capability during host inspection.
- Continue requiring the exact role-specific capability set and the drop-all policy. Reject malformed inspection data.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `task-service-lifecycle` covers the representation and verification of role capabilities.

## Impact

Only the host manager's container verification and its tests change. Existing image pins, creation flags, runtime grants and role receipts remain intact.
