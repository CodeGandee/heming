# heming（和鸣）

[English](README.md) | 简体中文

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

> **各具声部，彼此和鸣；鹤鸣九皋，声闻于野。**
>
> *面向异构自主 Agent 编队的联邦式协作基础设施（零 GPU 依赖核心）。*

---

## 一、项目简介与命名由来

**`heming`（和鸣）** 是一套面向复杂开放任务的**多智能体编队（Agent Fleet）基础设施**。它让拥有不同 **Persona**（人设、性格、认知风格、专业背景、沟通习惯）的自主 Agent 组成 **Team（团队）**，再由多个 Team 构成 **Fleet（编队）**；在彼此隔离的工作区与联邦式真实协作工具之上，各成员无需受困于僵化的中心工作流，而是通过自由沟通、同伴发现与自组织协作，共同攻克长周期、高难度的开放任务。

项目取名 **“和鸣”**，源自“各具声部、彼此和鸣”与《诗经》“鹤鸣九皋，声闻于野”的意象。真正的群体智能不是把相同模板复制十份去跑机械整齐的“齐唱”，而是让性格迥异、专长互补的个体保留各自声部，在自由对话、质疑、切磋与互助中产生共振。

---

## 二、与传统多 Agent 框架的区别

多数传统多 Agent 框架倾向于构造一个大而全的单体运行时，把对话、文件、任务流与 Agent 执行循环全部硬编码在单一进程和僵化 DAG 编排器里。`heming` 采用截然不同的系统工程思路：

- **自组织共振，而非僵化编排**：不通过死板状态机逐拍微操 Agent 的每一步动作，而是以声明式拓扑、清晰的角色职责与开放的沟通机制，让不同 Persona 的 Agent 自主发现同伴、发起讨论、分工试错、交叉评审并迭代收敛。
- **联邦式专用协作基建，而非自造玩具沙箱**：不把聊天、代码托管、邮件与论坛重写成一个单体框架，而是直接编排并持续对账成熟的专用协作基础设施——包括 **Git / Forgejo**、实时群聊 **CCCC**、异步邮件 **Stalwart JMAP**、受控 **WebSearch**，并可持续扩展 **Discourse BBS**、**Artifact / SFTP** 与 **Skill Marketplace**。Agent 像真实工程团队一样在真实工具链中协作并留痕。
- **复用外部成熟 Coding CLI，经 `houmao` 接入控制面**：不另造封闭 Agent 运行时，而是直接托管现成的外部 Coding CLI（如 **DeepSeek Harness**、**Codex**、**Claude Code**、**Kimi**、**Pi** 等），并通过外部 **`houmao`** 网关接入控制面。`heming` 保持克制，专注做好底层编排与治理：声明式编队建模、联邦协作资源对账、隔离工作区、双 Socket 权限隔离、软预算与截止时间控制，以及对全过程的被动观测。

---

## 三、核心抽象与治理机制

- **声明式多维建模（`Persona × Role/Class × ExecutionProfile -> Team -> Fleet`）**：将“你是谁（Persona：性格、认知风格、专业背景、沟通习惯）”、“你承担什么职责（Role/Class）”以及“你以何种执行配置运行（ExecutionProfile）”正交解耦，再自由组合为跨职能 Team 与多团队协同 Fleet。
- **隔离运行与权限边界**：每次运行拥有独立的隔离工作区与容器边界；通过**双 Socket 权限隔离**严格切分受信任服务与 Worker 权限，确保 Agent 在自由探索与修改自身环境的同时，无法越界触碰宿主机敏感资源、受保护评测数据或其它编队。
- **可控的长周期执行与被动观测**：面向持续数小时乃至数天的复杂开放任务，提供**软预算（Soft Budget）与截止时间控制**、联邦协作资源持续对账、可恢复的运行生命周期管理，以及不干扰 Agent 自主协作的**被动观测（Passive Observation）**机制。

---

## 四、三层解耦架构

`heming` 将零 GPU 依赖的核心底座、可选通用能力插件与领域任务扩展彻底解耦：

```text
================================================================================
Layer 3 · Task Extensions（领域任务扩展）
  ├─ 首个标杆扩展：CUDA Kernel Optimization
  │    （SOL 评测 / Online Judge / KernelBot / 反作弊审计）
  └─ 通用开放任务：软件工程 / 科研辩论 / 安全审计 / 任意多智能体开放协作任务
--------------------------------------------------------------------------------
Layer 2 · Optional Capability Plugins（可选通用能力插件）
  ├─ GPU 算力池 + Watchdog 自愈插件（面向 ML / HPC / 科研任务复用）
  └─ 扩展协作插件（Discourse BBS / Artifact & SFTP / Skill Marketplace）
--------------------------------------------------------------------------------
Layer 1 · heming Core（项目本体，零 GPU 依赖）
  ├─ 声明式建模：Persona × Role/Class × ExecutionProfile -> Team -> Fleet
  ├─ 联邦协作对账：Git (Forgejo) / 实时群聊 (CCCC) / 异步邮件 (Stalwart JMAP) / 受控 WebSearch
  ├─ 隔离与治理：隔离工作区 / 双 Socket 权限隔离 / 软预算与截止控制 / 被动观测
  ├─ 外部执行体接入：复用外部 Coding CLI（DeepSeek / Codex / Claude Code / Kimi / Pi），经 houmao 接入控制面
  └─ 四角色独立 CLI：编排（Fleet）/ 宿主管理（Host）/ Run 容器管理 / Support 容器管理
================================================================================
```

1. **Layer 1 · Core（`heming` 本体，零 GPU 依赖）**：纯粹的多智能体编排与联邦治理核心，不绑定任何硬件加速器或具体业务评测逻辑；按职责拆分为四个独立角色 CLI（编排、宿主管理、Run 容器运行管理、Support 容器管理），严守最小权限与环境边界。
2. **Layer 2 · 可选通用能力插件（Optional Capability Plugins）**：按需装配的可插拔基础设施，例如面向 ML / HPC / 科研任务的 **GPU 算力池 + Watchdog 自愈插件**，以及未来可扩展的 **Discourse BBS**、**Artifact / SFTP** 与 **Skill Marketplace** 插件。
3. **Layer 3 · 领域任务扩展（Task Extensions）**：将原本在 `rsi-kernel-study` 中沉淀的 **CUDA Kernel Optimization**（SOL 评测、Online Judge、KernelBot、反作弊审计）作为首个标杆扩展任务挂入，并可平滑扩展至大型软件工程、科研辩论、安全审计等任意多智能体协作领域。

---

## 五、典型应用场景

- **高性能计算与底层系统攻关**：组织激进探索型、严谨验证型与性能剖析型等不同 Persona 协同打磨 CUDA Kernel、编译器与数值计算性能，逼近硬件理论极限。
- **复杂软件工程与安全审计**：让架构设计、代码实现、红蓝对抗审计与测试验证角色在真实 Git 仓库、实时群聊与异步邮件中自然协作。
- **开放式科研探索与多视角辩论**：组建持不同方法论与学术观点的 Agent 团队查阅文献、互相质询、联合实验与交叉复核。

---

## 六、项目状态

`heming` 正处于独立项目筹备与抽离阶段，核心基础设施脱胎自 `rsi-kernel-study` 中的 Agent Fleet 架构，正在逐步演进为通用的开源独立项目。

---

## 七、开源协议

本项目基于 [Apache License 2.0](LICENSE) 协议开源。
