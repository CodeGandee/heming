# Repository Guidelines

## Primary Language

The primary language of `heming` is **English (`en`)**. Write source code, comments, docstrings, documentation, configuration guides, commit messages, and agent instructions in English. Localized translations (such as [README.zh-CN.md](README.zh-CN.md)) are secondary mirrors and must link back to the English default.

## Project Structure & Ownership

This repository is a standalone functional (`realwork`) Python project managed with Pixi through a unified `pyproject.toml`.

- `src/heming/`: Product Python package (`import heming`). Production modules must remain independent of `tests/` and any ignored external reference checkouts.
- `tests/`: Functional verification suites and versioned fixtures (`unit/`, `integration/`, `acceptance/`, `manual/`, `instructional/`, and `fixtures/`). Keep fast default tests separate from explicitly selected slow, system, or manual checks.
- `scripts/`: Functional operational scripts; usable experiments and instructions live under `scripts/explore/`.
- `docs/`: End-user usage guides, public API references, format specifications, and operating requirements.
- `configs/`: Versioned functional configuration files and templates.
- `extern/tracked/`: Pinned dependency submodules or deliberately vendored third-party sources with documented provenance in `extern/tracked/README.md`.
- `web/`: Product browser applications, if added.
- `openspec/`: OpenSpec specifications (`openspec/specs/`), active/archived changes (`openspec/changes/`), and workflow config (`openspec/config.yaml`, configured for English artifacts).

Optional functional homes (`models/`, `datasets/`, and `dockers/`) are created only when needed for model/dataset acquisition controls or product container deployment. This standalone functional checkout does not promise a full shared development workspace; if attached later to a `metaproj` development workspace, shared planning records, agent skills, and cross-branch tooling belong in that enclosing meta workspace (and existing `openspec/` records can be migrated to meta ownership if desired).

## Python & Pixi Environment

- Python runtime: **Python 3.12** (`requires-python = ">=3.12,<3.13"`).
- Supported Pixi platforms: `linux-64` and `linux-aarch64`.
- Manifest: unified `pyproject.toml` with `[tool.pixi.*]` and locked `pixi.lock`.
- Manage dependencies through `pyproject.toml` and `pixi.lock`; avoid ad-hoc `pip install` mutations inside the Pixi environment.

Common commands from the repository root:

```bash
pixi install                    # Install the locked Pixi environment and editable heming package
pixi run python -m heming       # Run the minimal package verification entrypoint
pixi run version                # Alias task for the package verification entrypoint
```

In linked Git worktrees of this standalone repository, keep each worktree's `.pixi/` environment independent and never symlink `.pixi/` across worktrees.

## Environment Variables & Local State

Document repository-scoped runtime and verification variables in tracked `env.example` using the `HEMING_DEV_<PURPOSE>` naming contract. Store machine-local overrides in `.env` (Git-ignored). Explicit process environment variables override `.env`, which overrides built-in defaults. Resolve relative paths against the repository root regardless of working directory, and do not rely on shell evaluation in `.env`.

## Working Rules

### Placement

Classify files by purpose before creating them. Place product code in `src/heming/`, functional verification in `tests/`, functional operational scripts and experiments in `scripts/`, documentation in `docs/`, functional configs in `configs/`, and declared external dependencies in `extern/tracked/`. Do not add uncategorized source files at the repository root. Direct disposable outputs to `HEMING_DEV_TMP_ROOT` rather than tracked paths.

### Writing & Engineering

- Keep Markdown paragraphs on single logical lines without hard-wrapping.
- Use clear, precise Python type annotations and docstrings on public APIs.
- Keep `pyproject.toml` and `pixi.lock` synchronized whenever dependencies change.
- Update affected callers and verification when a public interface changes.

### Verification & Publication Boundaries

- Report verification results accurately; an empty test directory is not a passing test suite.
- Do not commit, push, publish releases, or remove external data without explicit authorization.
