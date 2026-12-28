# Tasks

## 1. Restore the reserved job path

- [x] 1.1 Add a scoped job regression with simulated hardware. Confirm that the original scheduler rejects the first valid open.
- [x] 1.2 Explicitly claim one GPU and one reserved slot. Verify the grant, retry, contention and release in the provider suite, then run lint, typing and GPU tests.
