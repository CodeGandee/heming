# heming-host-mgr

Host orchestration, diagnostics, staging, Python environment preparation, and run lifecycle CLI for `heming` fleets.

Hardware-specific commands (such as GPU pool, lease, and watchdog management from `heming-resource-gpu`) and domain task commands are mounted dynamically via the `heming.cli.host` entry-point group.
