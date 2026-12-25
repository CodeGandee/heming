# heming (和鸣)

English | [简体中文](README.zh-CN.md)

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

> **Distinct voices, resonating in harmony.**
>
> *A federated, GPU-free collaboration infrastructure for self-organizing fleets of diverse autonomous agents.*

---

## Overview

**`heming` (和鸣)** is a multi-agent fleet infrastructure built for complex, open-ended tasks. Autonomous agents with distinct **Personas** (personality, cognitive style, domain expertise, and communication habits) form **Teams**, and multiple Teams form a **Fleet**. Instead of forcing every step through a rigid central workflow, `heming` gives agents isolated workspaces and real federated collaboration tools so they can discover peers, communicate freely, challenge each other, and self-organize toward hard goals.

The name **heming (和鸣)** comes from the classical Chinese imagery of *distinct voices echoing in harmony* (*"鹤鸣九皋，声闻于野"* — *"The crane cries in the nine marshes; its voice is heard across the wilds"*). True collective intelligence is not mechanical unison from identical clones; it is resonance emerging when diverse individuals converse and collaborate freely.

---

## How `heming` Differs from Traditional Multi-Agent Frameworks

Most multi-agent frameworks build a monolithic runtime that hard-codes agent loops, chat logs, files, and rigid DAG workflows inside a single process. `heming` takes a deliberately decoupled systems approach:

- **Self-organization over rigid orchestration**: Rather than micromanaging agents with brittle state machines, `heming` defines declarative social topology, role boundaries, and open communication channels so diverse personas can debate, divide work, cross-review, and converge organically.
- **Federated real collaboration infrastructure over toy sandboxes**: Rather than rewriting chat, Git, email, and forums inside one framework, `heming` provisions and reconciles dedicated collaboration services—**Git / Forgejo**, real-time group chat (**CCCC**), asynchronous email (**Stalwart JMAP**), and controlled **WebSearch**, with clean extension paths for **Discourse BBS**, **Artifact / SFTP**, and a **Skill Marketplace**. Agents collaborate using the same durable tools real engineering teams rely on.
- **Bring your own Coding CLI via `houmao`**: Rather than inventing another closed agent loop, `heming` runs mature external Coding CLIs (**DeepSeek Harness**, **Codex**, **Claude Code**, **Kimi**, **Pi**, etc.) connected to the control plane through the external **`houmao`** gateway. `heming` stays focused on what belongs in the infrastructure layer: declarative fleet modeling, collaboration resource reconciliation, isolated workspaces, dual-socket privilege separation, soft budget and deadline controls, and passive observation.

---

## Core Concepts & Governance

- **Declarative Fleet Modeling (`Persona × Role/Class × ExecutionProfile -> Team -> Fleet`)**: Orthogonally separate *who an agent is* (Persona: temperament, reasoning style, background, communication style), *what responsibility it carries* (Role/Class), and *how it runs* (ExecutionProfile), then compose them into cross-functional Teams and multi-team Fleets.
- **Isolation & Security Boundaries**: Each run operates in isolated workspaces and dedicated containers. **Dual-socket privilege separation** cleanly separates trusted runtime services from worker accounts so agents can iterate freely without reaching host internals, protected evaluation assets, or sibling fleets.
- **Long-Horizon Control & Passive Observation**: Built for open-ended campaigns that run for hours or days, with **soft budget and deadline controls**, continuous reconciliation of federated collaboration state, recoverable run lifecycles, and **passive observation** that audits progress without distorting autonomous behavior.

---

## Three-Layer Decoupled Architecture

`heming` strictly separates the GPU-free core control plane, optional reusable capability plugins, and domain-specific task extensions:

```text
================================================================================
Layer 3 · Task Extensions
  ├─ Flagship Extension: CUDA Kernel Optimization
  │    (SOL evaluation / Online Judge / KernelBot / anti-cheat auditing)
  └─ Open-Ended Domains: Software Engineering / Scientific Debate / Security Audit
--------------------------------------------------------------------------------
Layer 2 · Optional Capability Plugins
  ├─ GPU Compute Pool + Self-Healing Watchdog (for ML / HPC / scientific workloads)
  └─ Collaboration Extensions (Discourse BBS / Artifact & SFTP / Skill Marketplace)
--------------------------------------------------------------------------------
Layer 1 · heming Core (GPU-Free Infrastructure)
  ├─ Declarative Modeling: Persona × Role/Class × ExecutionProfile -> Team -> Fleet
  ├─ Federated Collaboration: Git (Forgejo) / Live Chat (CCCC) / Email (Stalwart JMAP) / Controlled WebSearch
  ├─ Isolation & Governance: Isolated Workspaces / Dual-Socket Privilege Separation / Soft Budgets & Deadlines / Passive Observation
  ├─ External Agent Runtime: External Coding CLIs (DeepSeek / Codex / Claude Code / Kimi / Pi) via houmao gateway
  └─ Four Role-Scoped CLIs: Fleet Authoring / Host Management / Run Container Management / Support Container Management
================================================================================
```

1. **Layer 1 — Core (`heming`, GPU-free)**: The foundational orchestration and governance plane with zero GPU dependency. It provides declarative modeling, free communication topology and peer discovery, federated service reconciliation, isolation/budget governance, and four independent role-scoped CLIs (Fleet authoring, Host management, Run container runtime management, and Support container management) enforcing least privilege.
2. **Layer 2 — Optional Capability Plugins**: Reusable infrastructure modules attached on demand, such as a **GPU compute pool with Watchdog self-healing** for ML/HPC workloads, alongside future collaboration modules like **Discourse BBS**, **Artifact / SFTP**, and **Skill Marketplace**.
3. **Layer 3 — Task Extensions**: Domain evaluation and workflow packs mounted cleanly onto the core. **CUDA Kernel Optimization** (SOL evaluation, Online Judge, KernelBot, and anti-cheat auditing) serves as the flagship reference extension, while the underlying architecture supports software engineering, scientific debate, security auditing, and any other collaborative multi-agent domain.

---

## Use Cases

- **High-Performance Computing & Systems Optimization**: Pair aggressive explorers, disciplined verifiers, and performance profilers to push CUDA kernels, compilers, and numerical workloads toward hardware limits.
- **Complex Software Engineering & Security Auditing**: Coordinate architects, implementers, red-team reviewers, and testers across real Git repositories, live chat, and asynchronous mail threads.
- **Open-Ended Scientific Research & Multi-Perspective Debate**: Assemble teams holding diverse methodological perspectives to investigate literature, critique hypotheses, run experiments, and cross-validate findings.

---

## Project Status

`heming` is currently in active bootstrap as the Agent Fleet infrastructure originally incubated inside `rsi-kernel-study` is extracted and generalized into a standalone open-source project.

---

## License

Licensed under the [Apache License 2.0](LICENSE).
