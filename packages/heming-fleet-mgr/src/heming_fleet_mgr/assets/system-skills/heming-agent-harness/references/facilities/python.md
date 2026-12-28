# Python and Pixi

- Check — `heming-run-mgr agent python-env` identifies the project, manifest, environment, interpreter and availability.
- Alternatives — `heming-run-mgr agent python-env list` shows bound projects and selections.
- Use — copy the returned explicit `pixi run` invocation for project Python commands even for `default`. Avoid bare system Python.
- Selection — `heming-run-mgr agent python-env set --project ID NAME` saves a preference across sessions. Supply a listed pair.
- Edit — check `scope` first and coordinate dependency edits with teammates. A `per-run` project starts from a locked template for each fresh run. Reconnecting to the same run keeps edits. A `per-fleet` or `cross-fleet` project retains changes across runs that share it.
- Use Pixi against the returned manifest for package changes. Editing a hard-linked package file in place can change cached bytes used by other projects.
- Recovery — repair the unavailable selection, select a usable pair or clear only your saved preference with `heming-run-mgr agent python-env reset`. This leaves installed packages unchanged. Recheck before use.
- Evidence — record the actual interpreter and packages. The saved preference is advisory. Independent installed manager commands remain available.
