# GPU

- Check — `heming-run-mgr agent how gpu` identifies eligibility, limits and current commands. Use `heming-run-mgr gpu status` and `heming-run-mgr gpu queue` if permitted.
- Use — supervise every local GPU workload, including scratch scripts, with the current `heming-run-mgr gpu run` recipe. Put the explicit [Pixi invocation](python.md) after `--` for Python workloads.
- Evidence — inspect the attempt receipt, exit status, contention and measurement quality. A worker lease covers local execution only and grants no privileged role admission.
- Recovery — check the original receipt and lease state. If busy, respect the wait bound or do independent work. Never run unmanaged on shared GPUs.
- For a custom experiment, take a fresh lease vector and replace only the example workload after the supplied wrapper, or the final `--version` after the selected Python. Preserve the manifest, environment, receipt path, and lease-selected GPU UUIDs.
- A request may queue until the worker window closes. Execution time starts with the child and cannot extend that window. Release the lease when finished so peers can reuse the device.
