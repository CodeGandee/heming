"""Prepare an independent specialization without merging or overwriting edits."""

from __future__ import annotations

import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from heming.worker_guidance import parse_guidance

from .common import inventory, parse_yaml, publish, read_yaml, yaml_bytes
from .material_models import TaskAssignment
from .selection import DEFAULT_GUIDE
from .system_skills import (
    HARNESS,
    Bundle,
    baseline_digest,
    check_version,
    tree_digest,
    validate_bundle,
)

_FOLDER = "provenance/migration"
_REPORT = f"{_FOLDER}/report.yaml"
_SPEC = "fleet-spec.yaml"
_SYSTEM = "skills/system/"
_GUIDE = """# Review this specialization

1. Read `report.yaml`. Compare each flagged source under `previous/` with the new editable files. The packaged originals are in `originals/`.
2. Reapply intended edits manually. Retain unique collaboration norms, team charters, and workspace rules. Remove duplicated infrastructure procedures.
3. In the workspace guide, direct workers to `heming-run-mgr agent python-env` first on startup and resume, then `heming-agent-harness->start()` for task and topic discovery.
4. Check the selected guidance file. Keep task-specific instructions in `task.objectives`, `task.constraints` and named custom blocks. Reconcile conditional reminders from `previous/` into `task.reminders` and `by_instance` before recording review.
5. Check the fleet declaration and each selected skill's quoted `metadata.version`. An unavailable skill needs a reviewed replacement or removal from every selection.
6. For each reconciled path set its `review` value in `report.yaml` to the quoted target release. Keep the report and run `heming-fleet-mgr validate --stage specialization NEW`.
7. Freeze a new run after validation succeeds. For rollback select the original specialization with its matching release and leave earlier runs intact.
"""


def check_migration(root: Path) -> None:
    """Reject incomplete migrations until the operator reviews each item.

    Parameters
    ----------
    root : Path
        Editable specialization directory.
    """
    report = root / _REPORT
    manifest = root / "provenance/manifest.yaml"
    if (
        report.parent.parent.is_symlink()
        or report.parent.is_symlink()
        or report.is_symlink()
        or manifest.is_symlink()
    ):
        raise ValueError("redirected migration report")
    marker = None
    if manifest.is_file():
        stage = read_yaml(manifest).get("specialize")
        arguments = stage.get("arguments") if isinstance(stage, dict) else None
        if isinstance(arguments, dict):
            marker = arguments.get("migration")
    if marker is not None or report.parent.exists():
        if not report.is_file():
            raise ValueError(f"unresolved migration, missing {_REPORT}")
        data = read_yaml(report)
        review = data.get("review")
        target = data.get("target_release")
        if (
            not isinstance(target, str)
            or not isinstance(review, dict)
            or sorted(review) != data.get("required_review")
            or marker != {"target_release": target, "required_review": sorted(review)}
            or any(v != target for v in review.values())
        ):
            raise ValueError(f"unresolved migration, review {_REPORT}")


def _selection(document: dict[str, Any]) -> list[str]:
    values = document.get("system_skills", [])
    if not isinstance(values, list) or any(
        not isinstance(name, str) for name in values
    ):
        raise ValueError("system_skills must be a list of names")
    return list(values)


def _compatibility(declared: object, target: str) -> str:
    try:
        if check_version("source", declared, target):
            return "compatible"
    except ValueError:
        return "migration-required"
    return "matching"


def _instructions(
    fleet: dict[str, Any],
    files: dict[str, bytes],
    previous: dict[str, bytes],
    review: set[str],
) -> None:
    task = fleet.get("task")
    if not isinstance(task, dict):
        raise TypeError("expected a task mapping in fleet-spec.yaml")
    instructions = fleet["instructions"]
    reminder = instructions.pop("idle_reminder", None)
    if "guidance" in task:
        if reminder is not None:
            raise ValueError(
                "reconcile idle_reminder with existing guidance before migration"
            )
        reference = task["guidance"]
        if not isinstance(reference, str) or reference not in files:
            raise ValueError("missing task guidance")
        parse_guidance(files[reference])
    else:
        reference = "guidance.yaml"
        if reference in files:
            raise ValueError(
                "move the existing guidance.yaml before converting inline instructions"
            )
        objective = task.get(
            "objective", "Complete the assigned collaborative task and verify results."
        )
        body: dict[str, Any] = {"objectives": [objective]}
        if reminder is not None:
            if (
                not isinstance(reminder, str)
                or not reminder.startswith("shared/")
                or reminder not in files
            ):
                raise ValueError("missing literal or templated reminder")
            previous[reminder] = files.pop(reminder)
            text = previous[reminder].decode("utf-8")
            if any(marker in text for marker in ("{{", "{%", "{#")):
                review.add(reminder)
            elif text.strip():
                body["reminders"] = [text]
        files[reference] = yaml_bytes({"schema_version": 1, "task": body})
        parse_guidance(files[reference])
        review.add(_SPEC)

    task_payload: dict[str, Any] = {
        "kind": task.get("kind", "general"),
        "task_id": task["task_id"],
        "guidance": reference,
    }
    if "spec" in task and isinstance(task["spec"], dict):
        task_payload["spec"] = task["spec"]
    fleet["task"] = TaskAssignment.model_validate(task_payload).model_dump(
        exclude_unset=True
    )

    old_guide = instructions["workspace_guide"]
    if (
        not isinstance(old_guide, str)
        or not old_guide.startswith("shared/")
        or old_guide not in files
    ):
        raise ValueError("missing workspace guide")
    if files[old_guide] != DEFAULT_GUIDE.encode() or old_guide.endswith(".j2"):
        new_guide = "shared/AGENTS.md"
        if old_guide != new_guide and new_guide in files:
            raise ValueError("move the existing shared/AGENTS.md before migration")
        review.add(old_guide)
        previous[old_guide] = files.pop(old_guide)
        instructions["workspace_guide"] = new_guide
        files[new_guide] = DEFAULT_GUIDE.encode()


def _plan(
    source: Path, catalog: Mapping[str, Bundle], target: str
) -> tuple[
    dict[str, bytes], dict[str, bytes], dict[str, dict[str, str]], dict[str, Any]
]:
    check_migration(source)
    manifest = source / "provenance/manifest.yaml"
    if manifest.is_symlink() or (
        manifest.is_file() and "freeze" in read_yaml(manifest)
    ):
        raise ValueError("migrate an editable specialization, never frozen inputs")
    if any(
        (source / item).exists()
        for item in ("inputs", "runs", "tools", "houmao", "houmao-registry")
    ):
        raise ValueError(
            "migrate only an editable specialization, without runtime state"
        )
    digests = inventory(source)
    if any(
        Path(key).name == ".env" or Path(key).suffix.lower() in {".key", ".p12", ".pem"}
        for key in digests
    ):
        raise ValueError("remove private files before migrating a specialization")
    files = {key: (source / key).read_bytes() for key in digests}
    if _SPEC not in files:
        raise ValueError(f"missing {_SPEC}")
    fleet = parse_yaml(files[_SPEC].decode())
    if fleet.get("kind") != "FleetSpec" or fleet.get("version") != 1:
        raise ValueError("expected a Heming FleetSpec v1 specialization")
    old = fleet.get("infrastructure_version")
    review: set[str] = set()
    previous: dict[str, bytes] = {}
    originals: dict[str, bytes] = {}
    records: dict[str, dict[str, str]] = {}
    summaries: list[dict[str, Any]] = []
    selected = {HARNESS, *_selection(fleet)}
    before = yaml_bytes(fleet)
    _instructions(fleet, files, previous, review)
    if (
        old != target
        or before != yaml_bytes(fleet)
        or fleet.get("system_skills") != sorted(selected)
        or _SPEC in review
    ):
        previous[_SPEC] = files[_SPEC]
        fleet.update(infrastructure_version=target, system_skills=sorted(selected))
        files[_SPEC] = yaml_bytes(fleet)
        if _compatibility(old, target) == "migration-required":
            review.add(_SPEC)

    trees: dict[str, dict[str, bytes]] = {}
    for key, body in list(files.items()):
        if key.startswith(_SYSTEM):
            parts = key.split("/", 3)
            if len(parts) != 4:
                raise ValueError(f"invalid skill tree {key}")
            trees.setdefault("/".join(parts[:3]), {})[parts[3]] = files.pop(key)
            continue
        if key.startswith("agents/") and key.endswith(".yaml"):
            agent = parse_yaml(body.decode())
            selected.update(_selection(agent))
        if key == fleet["task"]["guidance"]:
            continue
        if (
            key == fleet["instructions"]["workspace_guide"]
            and f"{HARNESS}->start()".encode() not in body
        ):
            review.add(key)
            previous[key] = body

    for name in selected:
        if not name or name.startswith(".") or "/" in name or "\\" in name:
            raise ValueError(f"invalid system skill name {name!r}")
        trees.setdefault(_SYSTEM + name, {})

    for path, contents in sorted(trees.items()):
        name = Path(path).name
        digest = tree_digest(contents) if contents else None
        baseline = baseline_digest(source, name)
        source_version = None
        if not contents:
            state = "missing"
        else:
            try:
                source_version = validate_bundle(name, contents).version
            except ValueError:
                state = "unverifiable"
            else:
                state = (
                    "unknown"
                    if baseline is None
                    else "unchanged"
                    if digest == baseline
                    else "customized"
                )
        bundle = catalog.get(name) if name in selected else None
        if state != "unchanged" or bundle is None:
            review.add(path)
            previous.update({f"{path}/{k}": v for k, v in contents.items()})
        if bundle is not None:
            check_version(name, bundle.version, target)
            records[name] = {"version": bundle.version, "digest": bundle.digest}
            for relative, data in bundle.files.items():
                originals[f"{path}/{relative}"] = data
        summaries.append(
            {
                "path": path,
                "status": state,
                "source_version": source_version,
                "compatibility": _compatibility(source_version, target),
                "source_digest": digest,
                "baseline_digest": baseline,
                "replacement": name if bundle else None,
                "target_version": bundle.version if bundle else None,
                "target_digest": bundle.digest if bundle else None,
            }
        )
    files.update(originals)
    report = {
        "source_release": old,
        "target_release": target,
        "compatibility": _compatibility(old, target),
        "files": digests,
        "skills": summaries,
        "required_review": sorted(review),
        "review": {path: None for path in sorted(review)},
    }
    evidence = {"report.yaml": yaml_bytes(report), "README.md": _GUIDE.encode()}
    evidence.update({f"previous/{k}": v for k, v in previous.items()})
    evidence.update({f"originals/{k}": v for k, v in originals.items()})
    return files, evidence, records, report


def migrate_specialization(
    source: Path,
    output: Path,
    catalog: Mapping[str, Bundle],
    target: str,
    *,
    dry_run: bool,
) -> dict[str, Any]:
    """Stage target originals and review evidence as a single publication.

    Parameters
    ----------
    source, output
        Editable specialization and a disjoint, empty destination.
    catalog, target
        Installed system skills and target infrastructure release.
    dry_run : bool
        Return the plan without writing files or creating directories.

    Returns
    -------
    dict of str to Any
        Migration inventory and paths requiring operator intervention.
    """
    if source.resolve() != source.absolute() or not source.is_dir():
        raise ValueError("expected a specialization without redirection")
    publish(output, {}, source=source, dry_run=True, stage="migrate")
    files, evidence, records, report = _plan(source, catalog, target)
    plan = publish(output, files, source=source, dry_run=True, stage="migrate")
    if not dry_run:
        output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(
            dir=output.parent, prefix=".migration-"
        ) as staging:
            draft = Path(staging) / "candidate"
            publish(
                draft,
                files,
                source=source,
                stage="specialize",
                system_skills=records,
                arguments={
                    "migration": {
                        "target_release": target,
                        "required_review": report["required_review"],
                    }
                },
            )
            for key, body in evidence.items():
                path = draft / _FOLDER / key
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(body)
            draft.rename(output)
    return {**plan, "report": report, "guide": f"{_FOLDER}/README.md"}
