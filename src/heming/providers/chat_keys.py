"""Private signer custody and public CCCC enrollment descriptors."""

from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from heming.support import OPERATOR, Request

from .session import Blocked, Json, private_write, require, sha

_COMMON = {
    "binding",
    "capabilities",
    "members",
    "chat.history",
    "chat.send",
    "chat.reconcile",
    "chat.deliveries",
    "chat.inbox.list",
    "chat.inbox.details",
    "progress.status",
}
WORKER_ACTIONS = sorted(
    _COMMON
    | {
        "chat.inbox.ack",
        "chat.inbox.status",
        "chat.reply",
        "chat.retry",
        "chat.notice.start",
        "chat.notice.settle",
        "lease.acquire",
        "lease.renew",
        "lease.release",
        "lease.notice.next",
        "lease.stream",
        "lease.outcome",
        "progress.observations",
    }
)
OPERATOR_ACTIONS = sorted(_COMMON | {"chat.handle"})
_BINDING = {
    "binding_id",
    "group_id",
    "group_generation",
    "actor_id",
    "actor_generation",
    "agent_id",
}
_PUBLIC = {
    "service_id",
    "service_public_key",
    "binding",
    "enrollment_id",
    "principal_id",
    "client_type",
    "actions",
    "key_id",
}


def invoke(*args: str, directory: Path | None = None, body: str | None = None) -> Json:
    """Run a bounded installed CCCC command with redacted errors.

    Parameters
    ----------
    args
        Explicit CLI arguments.
    directory
        Optional profile directory passed via ``HOUMAO_CCCC_PROFILE_DIR``.
    body
        Optional message body passed on standard input.

    Returns
    -------
    dict of str to Any
        Public command result or private message evidence for the operator.
    """
    env = dict(os.environ)
    env.pop("HOUMAO_CCCC_PROFILE_DIR", None)
    if directory is not None:
        env["HOUMAO_CCCC_PROFILE_DIR"] = str(directory)
    try:
        result = subprocess.run(
            list(args),
            check=False,
            env=env,
            input=(body or "").encode(),
            timeout=35,
            capture_output=True,
        )
        data = json.loads(result.stdout or result.stderr)
        require(isinstance(data, dict), "cccc_cli_response")
        if result.returncode:
            if data.get("status") == 409:
                raise Blocked("cccc_revision_conflict", retryable=True)
            if data.get("error_code") in (
                "message_handle_stale",
                "reference_scope_error",
            ):
                raise Blocked("cccc_stale_handle", retryable=True)
            raise Blocked("cccc_cli_rejected", retryable=data.get("status") == 503)
        return data
    except (ValueError, OSError, subprocess.TimeoutExpired):
        raise Blocked("cccc_cli_unavailable", retryable=True) from None


def _private(path: Path) -> None:
    require(
        path.resolve() == path
        and path.is_file()
        and path.stat().st_nlink == 1
        and path.stat().st_mode & 0o077 == 0,
        "cccc_file_permissions",
    )


def _folder(path: Path) -> None:
    require(path.resolve() == path, "cccc_directory_permissions")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(path.stat().st_mode & 0o077 == 0, "cccc_directory_permissions")


@contextmanager
def executor_signer(source: Path) -> Iterator[Path]:
    """Open a protected registration input for the CLI's current-UID check.

    Parameters
    ----------
    source
        Staged operator or administrator signer, never a worker key. A bundled
        executor can run under a different UID from the staging host.

    Yields
    ------
    pathlib.Path
        Local file owned by the current effective UID.
    """
    _private(source)
    if source.stat().st_uid == os.getuid():
        yield source
        return
    with tempfile.TemporaryDirectory() as scratch:
        signer = Path(scratch) / "signer.json"
        private_write(signer, source.read_bytes())
        yield signer


def fingerprint(key: str) -> str:
    """Return the gateway fingerprint for a public OpenSSH Ed25519 key.

    Parameters
    ----------
    key
        Public line from the installed export command.

    Returns
    -------
    str
        Lowercase SHA-256 hex digest of the raw 32-byte Ed25519 key.
    """
    try:
        algorithm, data = key.split()
        blob = base64.b64decode(data, validate=True)
    except (AttributeError, TypeError, ValueError):
        raise Blocked("cccc_public_key") from None
    require(
        algorithm == "ssh-ed25519"
        and blob[:-32] == b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20",
        "cccc_public_key",
    )
    return sha(blob[-32:])


def public_key(path: Path, *, create: bool = False) -> str:
    """Generate once or re-export a public key without revealing its signer.

    Parameters
    ----------
    path
        Private signer path.
    create
        Explicit creation permission when absent.

    Returns
    -------
    str
        Verified OpenSSH Ed25519 public key line.
    """
    if create and not path.exists():
        _folder(path.parent)
        invoke("houmao-cccc", "key", "generate", "--output", str(path))
    _private(path)
    key = invoke("houmao-cccc", "key", "export", "--signer", str(path)).get(
        "public_key"
    )
    require(isinstance(key, str), "cccc_public_key")
    fingerprint(str(key))
    return str(key)


def validate_descriptor(
    data: Json, actor: str, group: str, pin: Json, key: str
) -> None:
    """Check a public client descriptor against independent registration assertions.

    Parameters
    ----------
    data
        Public enrollment descriptor.
    actor
        Intended logical actor ID.
    group
        Verified native group ID.
    pin
        Trusted gateway ``service_id`` and ``service_public_key``.
    key
        Exported client public key.
    """
    binding = data.get("binding")
    operator = actor == OPERATOR
    actions = data.get("actions")
    require(
        set(data) == _PUBLIC
        and isinstance(binding, dict)
        and set(binding) == _BINDING
        and all(isinstance(v, str) and v.strip() for v in binding.values())
        and binding["agent_id"] == binding["actor_id"] == actor
        and binding["group_id"] == group
        and data["service_id"] == pin["service_id"]
        and data["service_public_key"] == pin["service_public_key"]
        and data["client_type"] == ("standalone" if operator else "managed")
        and data["key_id"] == fingerprint(key)
        and all(
            isinstance(data[k], str) and data[k]
            for k in ("enrollment_id", "principal_id")
        )
        and isinstance(actions, list)
        and all(isinstance(v, str) for v in actions)
        and sorted(actions) == (OPERATOR_ACTIONS if operator else WORKER_ACTIONS),
        "cccc_descriptor_conflict",
    )


def install(
    signer: Path,
    descriptor: Json,
    endpoint: str,
    target: Path,
    *,
    profile: Path | None = None,
    trust: Path | None = None,
) -> None:
    """Import a checked descriptor with its matching local signer once.

    Parameters
    ----------
    signer
        Private signer key file.
    descriptor
        Public enrollment descriptor.
    endpoint
        Effective gateway consumer route.
    target
        Destination credential file path.
    profile
        Optional standalone operator profile path.
    trust
        Optional private CA certificate bundle path.
    """
    _private(signer)
    require(target.resolve() == target, "cccc_file_permissions")
    with tempfile.TemporaryDirectory(dir=target.parent) as temp:
        directory = Path(temp)
        source = directory / "descriptor.json"
        private_write(source, json.dumps(descriptor).encode())
        out = directory / "credential.json"
        args = ["--profile-output", str(directory / "profile.json")] if profile else []
        result = invoke(
            "houmao-cccc",
            "credential",
            "import",
            "--signer",
            str(signer),
            "--descriptor",
            str(source),
            "--endpoint",
            endpoint,
            "--service-id",
            descriptor["service_id"],
            "--service-public-key",
            descriptor["service_public_key"],
            "--binding-id",
            descriptor["binding"]["binding_id"],
            "--output",
            str(out),
            *args,
        )
        require(
            result.get("binding_id") == descriptor["binding"]["binding_id"]
            and result.get("service_id") == descriptor["service_id"]
            and result.get("enrollment_id") == descriptor["enrollment_id"],
            "cccc_import",
        )
        if target.exists():
            _private(target)
            require(target.read_bytes() == out.read_bytes(), "cccc_credential_conflict")
        else:
            private_write(target, out.read_bytes())
        if profile:
            data = json.loads((directory / "profile.json").read_bytes())
            data["credential_ref"] = str(target)
            if trust:
                data["ca_bundle_path"] = str(trust)
            if profile.exists():
                _private(profile)
                require(
                    json.loads(profile.read_bytes()) == data, "cccc_profile_conflict"
                )
            else:
                private_write(profile, json.dumps(data).encode())


def discover(profile: Path, descriptor: Json) -> None:
    """Verify access with read-only signed discovery through the installed CLI.

    Parameters
    ----------
    profile
        Scoped profile file.
    descriptor
        Expected enrollment descriptor and operation grants.
    """
    observed = invoke(
        "houmao-cccc",
        "--profile",
        profile.stem,
        "--json",
        "discovery",
        directory=profile.parent,
    )
    binding = descriptor["binding"]
    require(
        observed.get("protocol_version") == 2
        and all(
            observed.get(k) == binding[k]
            for k in ("group_id", "actor_id", "actor_generation")
        )
        and sorted(observed.get("operations", [])) == sorted(descriptor["actions"]),
        "cccc_discovery",
    )


def verify_profile(
    profile: Path, descriptor: Json, endpoint: str, trust: Path | None
) -> None:
    """Match the stored standalone credential and profile to the selected client.

    Parameters
    ----------
    profile
        Stored standalone operator profile path.
    descriptor
        Public enrollment descriptor.
    endpoint
        Effective gateway consumer endpoint.
    trust
        Optional private CA certificate bundle path.
    """
    path = profile.parent / "credential.json"
    _private(profile)
    _private(path)
    common = {
        **descriptor["binding"],
        "service_id": descriptor["service_id"],
        "endpoint": endpoint,
    }
    config = {**common, "schema_version": 2, "credential_ref": str(path)}
    if trust:
        config["ca_bundle_path"] = str(trust)
    credential = json.loads(path.read_bytes())
    require(
        descriptor.get("client_type") == "standalone"
        and sorted(descriptor["actions"]) == OPERATOR_ACTIONS
        and json.loads(profile.read_bytes()) == config
        and all(credential.get(k) == v for k, v in common.items())
        and credential.get("server_public_key") == descriptor["service_public_key"]
        and credential.get("enrollment_id") == descriptor["enrollment_id"],
        "cccc_operator_conflict",
    )


def _verify_existing(
    signer: Path, descriptor: Json, endpoint: str, trust: Path | None
) -> None:
    # Discovery signs the selected managed credential without acquiring a lease or
    # performing a chat operation. No reusable worker profile is issued.
    with tempfile.TemporaryDirectory() as scratch:
        path = Path(scratch) / "credential.json"
        profile = path.with_name("probe.json")
        install(signer, descriptor, endpoint, path)
        data = {
            **descriptor["binding"],
            "schema_version": 2,
            "endpoint": endpoint,
            "service_id": descriptor["service_id"],
            "credential_ref": str(path),
        }
        if trust:
            data["ca_bundle_path"] = str(trust)
        private_write(profile, json.dumps(data).encode())
        discover(profile, descriptor)


def _signer(run: Path, actor: str) -> Path:
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}", actor), "cccc_actor")
    return run / "support/cccc-signers" / (actor + ".json")


def prepare_workers(request: Request, run: Path, registration_root: Path) -> None:
    """Prepare signer custody on the run host before provider enrollment.

    Parameters
    ----------
    request
        Verified support request.
    run
        Protected run root on the host.
    registration_root
        Selected executor registration directory.
    """
    if "cccc" not in request.services:
        return
    spec = request.services["cccc"]
    state = registration_root / "env-mgr"
    path = state / "cccc-public.json"
    scope = {"registration_id": request.registration_id, "revision": request.revision}
    previous: Json = {}
    if path.exists():
        _private(path)
        previous = json.loads(path.read_bytes())
        require(
            all(previous.get(k) == v for k, v in scope.items()),
            "cccc_registration_conflict",
        )
    records: Json = {}
    if spec.provisioning == "existing":
        source = registration_root / "secrets" / Path(str(spec.credential_ref)).name
        _private(source)
        records = json.loads(source.read_bytes())
        require(
            isinstance(records, dict) and set(records) == {"agents", "operators"},
            "cccc_existing_format",
        )
    keys: Json = {}
    for route in request.operator_routes:
        if route.channel != "cccc":
            continue
        actor = route.agent_id
        target = _signer(run, actor)
        if records:
            record = records["agents"][actor]
            require(set(record) == {"descriptor", "signer_ref"}, "cccc_existing_format")
            signer = Path(record["signer_ref"])
            key = public_key(signer)
            validate_descriptor(
                record["descriptor"],
                actor,
                spec.groups[route.namespace],
                {
                    "service_id": spec.service_id,
                    "service_public_key": spec.service_public_key,
                },
                key,
            )
            trust = (
                registration_root / "secrets" / spec.trust_ref
                if spec.trust_ref
                else None
            )
            if not spec.installation_id:
                _verify_existing(
                    signer,
                    record["descriptor"],
                    spec.relay_upstream or spec.endpoint,
                    trust,
                )
            if not target.exists():
                _folder(target.parent)
                private_write(target, signer.read_bytes())
            operator = records["operators"][route.namespace]
            require(
                set(operator) == {"descriptor", "signer_ref"}, "cccc_existing_format"
            )
            op = Path(operator["signer_ref"])
            _private(op)
            local = state / "cccc-operators" / (route.namespace + ".json")
            _folder(local.parent)
            if not local.exists():
                private_write(local, op.read_bytes())
            _private(local)
            require(local.read_bytes() == op.read_bytes(), "cccc_operator_conflict")
        key = public_key(target, create=not records and not previous)
        if records:
            require(
                fingerprint(key) == records["agents"][actor]["descriptor"]["key_id"],
                "cccc_signer_conflict",
            )
        keys[actor] = key
    if previous:
        require(previous["keys"] == keys, "cccc_signer_conflict")
    else:
        private_write(path, json.dumps({**scope, "keys": keys}).encode())


def import_worker(request: Request, run: Path, grant: Json, target: Path) -> None:
    """Join an enrolled public selection with exactly one host-held worker signer.

    Parameters
    ----------
    request
        Verified registration request.
    run
        Protected run root on the host.
    grant
        Provider-exported ``chat.json`` payload.
    target
        Private worker credential handoff file path.
    """
    spec = request.services["cccc"]
    actor = grant["agent_id"]
    route = next(
        (
            r
            for r in request.operator_routes
            if r.channel == "cccc" and r.agent_id == actor
        ),
        None,
    )
    descriptor = grant["descriptor"]
    signer = _signer(run, actor)
    pin = {
        "service_id": spec.service_id or grant["service_id"],
        "service_public_key": spec.service_public_key or grant["service_public_key"],
    }
    validate_descriptor(descriptor, actor, grant["group_id"], pin, public_key(signer))
    require(
        route
        and grant.get("endpoint") == spec.endpoint
        and grant.get("registration_id") == request.registration_id
        and grant.get("revision") == request.revision
        and all(grant.get(k) == v for k, v in descriptor["binding"].items())
        and all(
            grant.get(k) == descriptor[k]
            for k in (
                "enrollment_id",
                "client_type",
                "service_id",
                "service_public_key",
            )
        ),
        "cccc_registration_conflict",
    )
    install(signer, descriptor, spec.endpoint, target)


def withdraw_worker(run: Path, agent_id: str) -> None:
    """Withdraw the local copy while preserving externally owned credentials.

    Parameters
    ----------
    run
        Authorized run root.
    agent_id
        Selected worker identifier.
    """
    signer = _signer(run, agent_id)
    for path in (signer, signer.with_suffix(".new")):
        require(path.resolve() == path, "cccc_file_permissions")
        path.unlink(missing_ok=True)


def stage_rotation(
    request: Request, run: Path, registration_root: Path, agent_id: str
) -> None:
    """Authorize one replacement key for a drained managed worker.

    Parameters
    ----------
    request
        Verified run request.
    run
        Protected run root.
    registration_root
        Selected executor registration directory.
    agent_id
        Single affected worker identifier.
    """
    require(
        request.services["cccc"].provisioning == "managed"
        and any(
            a.agent_id == agent_id and request.chat_enabled(a) for a in request.agents
        ),
        "cccc_rotation_scope",
    )
    path = registration_root / "env-mgr/cccc-public.json"
    _private(path)
    data = json.loads(path.read_bytes())
    require(
        data.get("registration_id") == request.registration_id
        and data.get("revision") == request.revision,
        "cccc_registration_conflict",
    )
    signer = _signer(run, agent_id)
    previous = data["keys"][agent_id]
    candidate = signer.with_suffix(".new")
    if candidate.is_file() and public_key(candidate) == previous:
        candidate.replace(signer)
        return
    require(public_key(signer) == previous, "cccc_signer_conflict")
    # A retry before the executor has published a replacement preparation
    # must not mint a second signer for the same pending rotation.
    rotation = data.get("rotations", {}).get(agent_id)
    if rotation:
        require(rotation["to"] == fingerprint(previous), "cccc_rotation_conflict")
        prepared = registration_root / "env-mgr/prepared.json"
        if not prepared.exists():
            return
        _private(prepared)
        record = json.loads(prepared.read_bytes())
        require(
            record["scope"]["registration"] == request.registration_id
            and record["scope"]["revision"] == request.revision,
            "cccc_registration_conflict",
        )
        current = record["files"][agent_id]["chat.json"]["descriptor"]["key_id"]
        if current == rotation["from"]:
            return
        require(current == rotation["to"], "cccc_rotation_conflict")
    new = public_key(candidate, create=True)
    data["keys"][agent_id] = new
    data.setdefault("rotations", {})[agent_id] = {
        "from": fingerprint(previous),
        "to": fingerprint(new),
    }
    private_write(path, json.dumps(data).encode())
    candidate.replace(signer)
