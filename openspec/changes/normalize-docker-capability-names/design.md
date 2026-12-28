# Design

## Context

The host manager uses one container validator for creation, reconciliation and later inspection. Docker preserved the drop-all sentinel and returned the Linux names for individual additions.

## Goals / Non-Goals

Handle this representation difference at the inspection boundary. Preserve creation flags, privileges, plans and registration data.

## Decisions

Strip one exact `CAP_` prefix from each reported addition and compare sets for the expected role. Rewriting the creation flags alone would still leave previously created containers dependent on daemon formatting. Keep the drop-all sentinel literal. Treat Docker's null capability list as empty and reject malformed lists.

## Risks / Trade-offs

Broad normalization could hide drift. Exercise unauthorized names, repeated prefixes, missing entries and unexpected task grants along with both observed spellings.

## Migration Plan

Deploy the host manager wheel and retry the existing operation against the same receipt. Reverting the wheel restores the earlier inspection behavior without changing any role.
