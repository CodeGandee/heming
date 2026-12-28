# Documentation

End-user usage guides, architecture references, plugin Service Provider Interface (SPI) specifications, extension blueprints, and worked examples for `heming` belong in this directory. The primary documentation language is English.

## Architecture & Plugin SPIs

- [Host resource service](architecture/host-resources.md) covers shared execution slots, role permissions, recovery and provider upgrades.
- [Architecture Overview](architecture/overview.md): Three-layer design (`heming` core + managers, optional capability plugins, and external domain task extensions), `Persona x Role/Class x ExecutionProfile -> Team -> Fleet` composition, trust boundaries, and core module dependency map.
- [Plugin SPI Reference](architecture/plugin-spi.md): Typed specifications and `importlib.metadata.entry_points` contracts for all six SPIs (`TaskPlugin`, `ServiceProviderPlugin`, `FacilityPlugin`, `ResourceBackendPlugin`, `CliPlugin` / `MgrRoutePlugin`, and `LifecycleAuditHook`).
- [Task containers and recovery](architecture/task-containers.md) covers v2 role plans, startup, replacement, retirement and rollback.

## Extension Blueprints

- [Kernel Optimization Extension (`heming-task-kernel-opt`)](extensions/kernel-optimization.md): Concrete Layer 3 blueprint showing how an external domain repository extends `heming` across all six SPIs alongside Layer 2 (`heming-resource-gpu`) and a layered `FROM heming-agent-base` container image.

## Worked Examples

- [Research Debate Fleet (Pure-CPU Example)](../examples/research-debate-fleet/README.md): Pure-CPU, zero-GPU, two-team (`investigation` and `critique`), five-persona (`open-fleet`) example demonstrating free cross-team collaboration and self-organization with zero mandatory static handoffs.

- [Report debate](../examples/report-debate/README.md) uses the same agent image with a separate CPU publication service.
