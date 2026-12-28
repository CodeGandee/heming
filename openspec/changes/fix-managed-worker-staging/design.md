# Design

## Context

The host writes both a standalone campaign and a managed container campaign through one manifest builder. Staging validates the resulting credentials before provisioning services. The managed runtime reserves a separate directory for the worker socket so that the private service directory remains inaccessible.

## Goals / Non-Goals

Make stage publication and replay usable with the same worker endpoint that the running manager serves. Preserve independent host paths, administrator access controls, role identity and the original credentials on retry. Existing deployments keep their release.

## Decisions

Select the container client location explicitly during managed publication. Use the runtime's single worker socket constant for the campaign, the live listener and its bind destination. Retain the existing local client behavior by default. Changing the standalone default would break local workers, while relaxing the deployment verifier would leave a disconnected or unsafe worker.

Exercise full staging and replay with locally generated records. Check the resulting runtime projection, including the registered consumer mounts and permissions, without starting providers or relying on an external checkout.

## Risks / Trade-offs

A successful preview skips publication checks. Validate actual staging and independently load its result. A filesystem test cannot certify live external services. Verify those services from their real consumers during operator deployment.
