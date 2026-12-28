# Local profiling

- Check — `heming-run-mgr agent how profile` gives the current strict profiling recipe and [GPU](gpu.md) eligibility.
- Capacity — ordinary worker capacity can be available while strict profiling is busy.
- Use — retain `heming-run-mgr gpu run --profile` with manager options before `--`. Keep the advertised child command and selected Python environment.
- Evidence — check the profile artifacts, contention and receipt before drawing timing conclusions.
- Recovery — report missing tools or permission separately from contention. Never bypass strict handoff.
- Use only an advertised profiler. Inspect the `ncu` metrics export or `nsys` CUDA trace from the supplied output path. Bound collection to the needed workload and measure overhead separately. Keep raw traces private until checked for sensitive data.
