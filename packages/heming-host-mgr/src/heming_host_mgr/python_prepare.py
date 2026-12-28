"""Provision one bound fleet's worker Python dependencies before host staging."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from heming.fleet.deployment import resolve_deployment
from heming.python_env import (
    PythonBindings,
    PythonProject,
    observe,
    resolve_instantiation,
    run_project_root,
)

from .deployment import save
from .python_projects import (
    check_layout,
    identity,
    project_mounts,
    project_summary,
    read_receipt,
    receipt_path,
    selected_environments,
    snapshot,
)
from .python_templates import project_permissions, read_template, worker_install_env
from .staging import _locked
from .support_inputs import Blocked, Object, checked_path, digest, require
from .support_release import reject_checkout


def _verify_inputs(root: Path, template: Object) -> None:
    require(
        digest(root / "pixi.toml") == template["manifest_sha256"]
        and digest(root / "pixi.lock") == template["lock_sha256"]
        and {f.name: digest(f) for f in checked_path(root / "wheels").iterdir()}
        == template["wheels"],
        "changed Pixi template inputs",
    )


def _install(
    space: Path,
    bindings: PythonBindings,
    key: str,
    project: PythonProject,
    source: Path,
    template: Object,
    environments: list[str],
) -> None:
    root = project.root
    require(
        not root.exists(),
        "incomplete Pixi project, inspect unpublished files or use a fresh run",
    )
    root.mkdir(mode=0o700)
    (root / "wheels").mkdir(mode=0o700)
    for name in (
        "pixi.toml",
        "pixi.lock",
        *("wheels/" + w for w in template["wheels"]),
    ):
        shutil.copyfile(checked_path(source / name), root / name)
    _verify_inputs(root, template)
    env = worker_install_env(space)
    for name in environments:
        try:
            subprocess.run(
                [
                    "pixi",
                    "install",
                    "--locked",
                    "--manifest-path",
                    str(project.manifest),
                    "--environment",
                    name,
                ],
                cwd=root,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=True,
            )
        except (OSError, subprocess.CalledProcessError):
            raise Blocked(f"locked Pixi installation failed for {name}") from None
    _verify_inputs(root, template)
    check_layout(root, "dedicated")
    for pair in {bindings.default, *bindings.overrides.values()}:
        if pair.project != key:
            continue
        entry = observe(bindings, pair)
        binary = root / ".pixi" / "envs" / pair.environment / "bin"
        require(
            entry["available"] and not any(binary.glob("heming-*-mgr")),
            f"missing interpreter or unexpected manager for {pair.environment}",
        )
    project_permissions(root, "dedicated")
    record = {
        "version": 1,
        "project": project.model_dump(mode="json"),
        "layout": "dedicated",
        "identity": identity(root),
        "template_sha256": template["template_sha256"],
        "environments": environments,
        "manifest_sha256": template["manifest_sha256"],
        "lock_sha256": template["lock_sha256"],
        "wheels": template["wheels"],
    }
    with tempfile.TemporaryDirectory(dir=root.parent) as tmp:
        pending = Path(tmp) / "receipt.json"
        save(pending, record)
        require(
            digest(source / "template.json") == record["template_sha256"],
            "changed Pixi template inventory during installation",
        )
        pending.rename(receipt_path(root))


def _prepare_owned(
    space: Path, bindings: PythonBindings, key: str, project: PythonProject
) -> None:
    assert project.run_id and project.template
    root = checked_path(project.root)
    require(
        root == run_project_root(space, bindings.fleet_id, project.run_id)
        and reject_checkout(root)
        and not any((folder / ".git").exists() for folder in root.parents),
        "invalid run-owned Pixi destination",
    )
    source = checked_path(space / "python-templates" / project.template)
    require((source / "template.json").is_file(), "missing Pixi template inventory")
    environments = selected_environments(bindings, key)
    for folder in (root.parents[2], root.parents[1], root.parent):
        folder.mkdir(mode=0o700, exist_ok=True)
        info = checked_path(folder).stat()
        require(
            info.st_uid == os.geteuid() and not info.st_mode & 0o022,
            "unsafe worker project parent",
        )
    with _locked(root.parent):
        pin = digest(source / "template.json")
        template = read_template(source)
        require(
            digest(source / "template.json") == pin,
            "changed Pixi template inventory during verification",
        )
        require(
            environments and set(environments) <= set(template["environments"]),
            "missing selected environment in Pixi template",
        )
        receipt = checked_path(receipt_path(root))
        if receipt.exists():
            original = read_receipt(project)
            require(
                original["template_sha256"] == pin
                and original["environments"] == environments,
                "conflicting prepared Pixi inputs",
            )
        else:
            template["template_sha256"] = pin
            _install(space, bindings, key, project, source, template, environments)


def prepare_projects(space: Path, bindings: PythonBindings) -> Object:
    """Verify shared projects and prepare the selected run-owned project once.

    Parameters
    ----------
    space : Path
        Absolute operator workspace root.
    bindings : PythonBindings
        Resolved projects and initial selections from the verified binding.

    Returns
    -------
    dict of str to Any
        Stable public project identities, without cache paths or credentials.
    """
    checked_path(space)
    for key, project in bindings.projects.items():
        if project.scope != "per-run":
            read_receipt(project)
            for pair in {bindings.default, *bindings.overrides.values()}:
                if pair.project == key:
                    require(
                        observe(bindings, pair)["available"],
                        f"unavailable worker Python for {key}",
                    )
    for key, project in bindings.projects.items():
        if project.scope == "per-run":
            _prepare_owned(space, bindings, key, project)
    evidence = snapshot(bindings, initial=True)
    project_mounts(bindings, evidence)
    return project_summary(evidence)


def prepare_python(run: Path) -> Object:
    """Prepare worker Python at the bound target without provider or hardware access.

    Parameters
    ----------
    run : Path
        Absolute Heming run directory with frozen inputs and instantiation.

    Returns
    -------
    dict of str to Any
        Run identity and verified project summaries.
    """
    root = checked_path(checked_path(run) / "instantiation")
    deployment = resolve_deployment(root)
    cfg = deployment.docs["config"]
    require(
        deployment.docs["launch"]["project"] == str(root / "houmao")
        and len(run.parents) >= 4
        and run == run.parents[3] / "fleets" / cfg["fleet_id"] / "runs" / cfg["run_id"],
        "run path differs from instantiation",
    )
    bindings = resolve_instantiation(root)
    projects = prepare_projects(run.parents[3], bindings) if bindings else {}
    return {
        "status": "prepared",
        "fleet_id": cfg["fleet_id"],
        "run_id": cfg["run_id"],
        "projects": projects,
    }
