"""Dispatch provider operations within verified registration partitions."""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from uuid import uuid4

from heming.support import (
    BUILTIN_SUPPORT_SERVICES,
    ExportFile,
    ExportIndex,
    ExportRef,
    Receipt,
    resolve_service_plugin,
)

from .deployment import Deployment, save
from .support_inputs import checked_path, digest, require

type _Result = subprocess.CompletedProcess[bytes]
type _Compose = Callable[..., _Result]

_CORE_EXPORT_OWNERS: dict[str, str] = {
    "git.json": "git",
    "git-credential.json": "git",
    "chat.json": "cccc",
    "mail.json": "stalwart",
    "mail-credential.json": "stalwart",
    "model.json": "observer",
    "model-token": "observer",
}


def _remote() -> None:
    from heming.providers.engine import deliver, execute
    from heming.providers.session import Paths

    request = json.load(sys.stdin)
    root = Path(request["root"])
    paths = Paths(
        root,
        root / "config/support-request.json",
        request["registration"],
        Path(request["run"]),
        request["generation"],
        request["revision"],
        frozenset(request["services"]),
    ).verified_remote()
    if request["payload"] is not None:
        result = deliver(request["action"], request["payload"], paths)
    else:
        result = execute(request["action"], request["scope"], paths).model_dump(
            mode="json"
        )
    print(json.dumps(result))
    if result.get("outcome") != "ok":
        raise SystemExit(1)


def _perform(
    part: Deployment,
    deadline: float,
    action: str,
    scope: str,
    compose: _Compose,
    payload: bytes | None = None,
) -> _Result:
    from .support_services import _invoke

    if part.env:
        kind, _, name = scope.partition(":")
        args = [action] if action in ("status", "doctor") else [kind, action]
        if name:
            args.append(name)
        kw = {"payload": payload} if payload is not None else {}
        return compose(
            part,
            deadline,
            "exec",
            "-T",
            "support",
            "heming-support-mgr",
            "--registration",
            part.request.registration_id,
            *args,
            "--json",
            **kw,
        )
    part.verify_registration()
    body = {
        "root": str(part.registration),
        "registration": part.request.registration_id,
        "run": str(part.run),
        "generation": part.record["generation"],
        "revision": part.request.revision,
        "services": sorted(part.service_names),
        "action": action,
        "scope": scope,
        "payload": payload.decode() if payload is not None else None,
    }
    return _invoke(
        [sys.executable, "-I", "-m", __name__],
        deadline,
        payload=json.dumps(body).encode(),
    )


def provider_notice(
    dep: Deployment,
    deadline: float,
    action: str,
    channel: str,
    payload: bytes,
    compose: _Compose,
) -> _Result:
    """Send or observe a notice through exactly one channel owner.

    Parameters
    ----------
    dep : Deployment
        Active deployment.
    deadline : float
        Monotonic deadline in seconds.
    action : str
        Provider notice verb (for example ``"send"`` or ``"inbox"``).
    channel : str
        Channel service name (``"cccc"`` or ``"stalwart"``).
    payload : bytes
        JSON-encoded notice request body.
    compose : callable
        Bounded Docker Compose executor.

    Returns
    -------
    subprocess.CompletedProcess
        Captured JSON output from the channel owner.
    """
    selected = [p for p in dep.partitions() if channel in p.service_names]
    require(len(selected) == 1, "operator route ownership")
    return _perform(selected[0], deadline, action, "operator", compose, payload)


def _export_allowed(filename: str, part: Deployment) -> bool:
    if filename == "peers.json":
        return True
    service = _CORE_EXPORT_OWNERS.get(filename)
    if service is not None:
        if service == "git" and "forgejo" in part.service_names:
            service = "forgejo"
        return service in part.service_names
    return any(
        name not in BUILTIN_SUPPORT_SERVICES
        and resolve_service_plugin(
            name, part.request.services[name].kind, registry=part.providers
        )
        is not None
        for name in part.service_names
    )


def _exports(dep: Deployment, parts: list[tuple[Deployment, Receipt]]) -> ExportRef:
    seen: dict[str, ExportFile] = {}
    sources: dict[str, str] = {}
    for part, reply in parts:
        ref = reply.export
        if not ref or ref.path != dep.request.revision + "/index.json":
            raise ValueError("missing provider export")
        index = part.registration / "exports" / ref.path
        require(digest(index) == ref.sha256, "provider export drift")
        doc = ExportIndex.model_validate_json(index.read_bytes())
        require(
            doc.registration_id == reply.registration_id == dep.request.registration_id
            and (doc.fleet_id, doc.run_id, doc.revision, doc.scope, sorted(doc.agents))
            == (
                reply.fleet_id,
                reply.run_id,
                reply.revision,
                reply.scope,
                sorted(reply.agents),
            ),
            "provider export scope",
        )
        for entry in doc.files:
            filename = Path(entry.path).name
            require(_export_allowed(filename, part), "foreign export")
            require(
                seen.setdefault(entry.path, entry) == entry,
                "conflicting provider export",
            )
            sources[entry.path] = str(index.parent / entry.path)
    merged = ExportIndex(
        registration_id=dep.request.registration_id,
        fleet_id=dep.request.fleet_id,
        run_id=dep.request.run_id,
        revision=dep.request.revision,
        scope="run",
        agents=[a.agent_id for a in dep.request.agents],
        files=list(seen.values()),
    )
    data = {"index": merged.model_dump(mode="json"), "sources": sources}
    path = checked_path(
        dep.root / "receipts" / ("export-" + dep.request.revision + ".json")
    )
    if not path.exists():
        save(path, data)
    require(json.loads(path.read_bytes()) == data, "conflicting aggregate export")
    return ExportRef(path=dep.request.revision + "/index.json", sha256=digest(path))


def operation(
    dep: Deployment, deadline: float, action: str, scope: str, compose: _Compose
) -> _Result:
    """Execute a verified selection and check every partition before publication.

    Parameters
    ----------
    dep : Deployment
        Resolved host deployment.
    deadline : float
        Monotonic deadline in seconds.
    action : str
        Provider action verb (``doctor``, ``prepare``, ``apply``, ``verify``,
        ``export``, ``activate``, or ``retire``).
    scope : str
        Target scope (``"run"``, ``"operator"``, or ``"agent:<id>"``).
    compose : callable
        Bounded Docker Compose executor.

    Returns
    -------
    subprocess.CompletedProcess
        Aggregated JSON receipt across all matching partitions.
    """
    if not dep.record.get("executors"):
        return _perform(dep, deadline, action, scope, compose)
    parts = dep.partitions()
    if scope == "operator":
        parts = [p for p in parts if p.service_names & {"cccc", "stalwart"}]
    if action in ("prepare", "apply"):
        from .support_gateway import stage_chat_authority

        for part in parts:
            if (
                "cccc" in part.service_names
                and part.request.agents
                and part.request.services["cccc"].provisioning == "managed"
            ):
                stage_chat_authority(part)
    if action == "prepare":
        parts.sort(key=lambda p: not p.service_names & {"forgejo", "git"})
    require(parts, "missing provider scope")
    completed: list[tuple[Deployment, Receipt]] = []
    for part in parts:
        result = _perform(part, deadline, action, scope, compose)
        reply = Receipt.model_validate_json(result.stdout)
        require(
            reply.registration_id == dep.request.registration_id
            and (reply.scope, reply.fleet_id, reply.run_id, reply.revision)
            == (scope, dep.request.fleet_id, dep.request.run_id, dep.request.revision),
            "foreign provider reply",
        )
        require(
            all(r.service in part.service_names for r in reply.resources),
            "foreign provider resource",
        )
        save(
            dep.root / "receipts" / f"partition-{action}-{uuid4().hex}.json",
            reply.model_dump(mode="json"),
        )
        if (
            result.returncode
            or reply.outcome != "ok"
            or (reply.pending and action != "plan")
            or reply.errors
        ):
            return result
        if completed:
            require(
                sorted(completed[0][1].agents) == sorted(reply.agents),
                "conflicting provider roster",
            )
        completed.append((part, reply))
    merged = completed[0][1].model_copy(deep=True)
    merged.resources = [r for _, reply in completed for r in reply.resources]
    merged.pending = [entry for _, reply in completed for entry in reply.pending]
    if action in {"export", "activate"} and len(completed) > 1:
        merged.export = _exports(dep, completed)
    return subprocess.CompletedProcess(
        ["provider", action], 0, merged.model_dump_json().encode(), b""
    )


if __name__ == "__main__":
    _remote()
