# Functional Verification Tests

Feature verification suites, harnesses, and test fixtures for `heming` live under this directory:

- `unit/`: Fast, deterministic tests of focused component behavior.
- `integration/`: Tests across component boundaries and public interfaces.
- `acceptance/`: Explicitly selected end-to-end and system checks.
- `manual/`: Operator-run verification tools and checks requiring manual setup.
- `instructional/`: Agent-driven verification cases and harnesses.
- `fixtures/`: Small versioned verification inputs shared across suites.

Keep fast default tests separate from explicitly selected slow, system, or manual checks. Production code must not import from `tests/`.
