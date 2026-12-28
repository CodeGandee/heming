"""Allocate host binds and verify their identity inside the support container."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import socket
import stat
import tomllib
from collections.abc import Iterable
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any

from heming.plugins import PluginRegistry, get_registry

ENV_PREFIX = "HEMING_"
EXTENSIONS = ("observer",)
SERVICES = ("forgejo", "cccc", "stalwart", *EXTENSIONS)
STORES = ("postgres", *SERVICES)
CONFIG = Path("/etc/heming/config")
DATA = Path("/var/lib/heming")
OPT = Path("/opt/heming")
ADMIN = DATA / "env-mgr"
LOGS = Path("/var/log/heming")
REGISTRATIONS = DATA / "registrations"
PG_ROUTE = DATA / "postgres-route"
WORKER_ROUTES = DATA / "worker-routes"
KEYS = (
    "PROJECT_NAME",
    "INSTALLATION_ID",
    "IMAGE",
    "SETUP_SECONDS",
    "INSTALLATION_DIR",
    "CONFIG_DIR",
    "SOURCE_DIR",
    "WHEELS_DIR",
    "LOGS_DIR",
    *("ENABLE_" + name.upper() for name in SERVICES),
)
Env = dict[str, str]
Allocation = dict[str, Any]


class Invalid(RuntimeError):
    """A non-secret diagnostic identifying an invalid allocation field."""


def require(condition: object, field: object) -> None:
    """Fail closed on a contract violation.

    Parameters
    ----------
    condition, field
        Success predicate and name of the checked field.
    """
    if not condition:
        raise Invalid(str(field))


def digest(path: Path) -> str:
    """Return a file's SHA-256 identity.

    Parameters
    ----------
    path
        Regular file to hash.
    """
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def installation_alias(installation_id: str) -> str:
    """Derive the stable DNS alias and Compose name of a bundled installation.

    Parameters
    ----------
    installation_id
        Operator-selected, case-sensitive installation identity.
    """
    require(
        re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", installation_id), "installation_id"
    )
    return "heming-" + hashlib.sha256(installation_id.encode()).hexdigest()[:24]


def worker_routes(
    services: Iterable[str], *, registry: PluginRegistry | None = None
) -> set[str]:
    """Select the proxy routes of one explicitly selected local installation.

    Parameters
    ----------
    services
        Services assigned to this installation. Existing Git repositories use
        the generic Git adapter against the installation's Forgejo listener.
        PostgreSQL traffic uses private paths outside the worker proxy.
    registry
        Provider selection for a managed deployment.
    """
    selected = set(services)
    if "git" in selected:
        selected.add("forgejo")
    allowed = set(SERVICES) | set((registry or get_registry()).worker_route_services())
    return selected.intersection(allowed)


def claim_installation(base: Path, env: Env, *, registry: Path | None = None) -> None:
    """Reserve an installation identity and canonical root before staging.

    Parameters
    ----------
    base
        Absolute installation root, outside the run tree.
    env
        Selected Compose settings with the ``HEMING_`` prefix.
    registry
        Optional isolated registry for a separate host authority.
    """
    identity = env[f"{ENV_PREFIX}INSTALLATION_ID"]
    project = env[f"{ENV_PREFIX}PROJECT_NAME"]
    require(
        base.is_absolute()
        and base.resolve() == base
        and len(base.parts) > 2
        and str(base) == env[f"{ENV_PREFIX}INSTALLATION_DIR"]
        and (base / "support").resolve() == base / "support",
        "installation root",
    )
    require(project == installation_alias(identity), "installation project")
    if registry is None:
        state = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
        registry = state / "heming-host-mgr" / "installations"
    require(
        registry.is_absolute()
        and registry.resolve() == registry
        and not registry.is_relative_to(base)
        and not base.is_relative_to(registry),
        "installation registry",
    )
    registry.mkdir(parents=True, mode=0o700, exist_ok=True)
    fd = os.open(registry, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        require(
            info.st_uid == os.geteuid() and not info.st_mode & 0o077,
            "installation registry owner",
        )
        fcntl.flock(fd, fcntl.LOCK_EX)
        wanted = {"installation_id": identity, "root": str(base), "project": project}
        prior = False
        for path in registry.glob("*.json"):
            require(path.is_file() and not path.is_symlink(), "installation claim")
            item = json.loads(path.read_bytes())
            require(
                path.stem
                == item["project"]
                == installation_alias(item["installation_id"]),
                "corrupt installation claim",
            )
            if item == wanted:
                prior = True
                continue
            other = Path(item["root"])
            require(
                item["installation_id"] != identity
                and item["project"] != project
                and not base.is_relative_to(other)
                and not other.is_relative_to(base),
                "conflicting installation claim",
            )
        if not prior:
            with NamedTemporaryFile(dir=registry, mode="w", delete=False) as pending:
                json.dump(wanted, pending)
                pending.flush()
                os.fsync(pending.fileno())
            os.replace(pending.name, registry / (project + ".json"))
            os.fsync(fd)
    finally:
        os.close(fd)


def _inputs(root: Path) -> Env:
    files = {}
    for entry in sorted(root.rglob("*")):
        require(not entry.is_symlink() and (entry.is_dir() or entry.is_file()), entry)
        if (
            entry.is_file()
            and entry != CONFIG / "allocation.json"
            and entry != root / "allocation.json"
        ):
            require(not entry.stat().st_mode & 0o022, entry)
            files[str(entry.relative_to(root))] = digest(entry)
    return files


def _read_env(path: Path) -> Env:
    values = {}
    for line in path.read_text().splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        key, sep, val = line.partition("=")
        name = key.removeprefix(ENV_PREFIX)
        require(
            sep and name != key and name not in values and name in KEYS and val, key
        )
        values[name] = val
    for name in KEYS:
        require(name in values, name)
    return values


def _validate_request(env: Env, request: Allocation) -> None:
    require(request.get("schema_version") == 1, "schema_version")
    require(
        request.get("installation_id") == env["INSTALLATION_ID"]
        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", env["INSTALLATION_ID"]),
        "installation_id",
    )
    require(re.fullmatch("[a-z0-9][a-z0-9_-]*", env["PROJECT_NAME"]), "PROJECT_NAME")
    require(
        re.fullmatch(r"(?:[A-Za-z0-9./:_-]+@)?sha256:[a-f0-9]{64}", env["IMAGE"]),
        "IMAGE",
    )
    require(
        env["SETUP_SECONDS"].isdigit() and int(env["SETUP_SECONDS"]) > 0,
        "SETUP_SECONDS",
    )
    selected = request["services"]
    require(
        isinstance(selected, dict)
        and all(
            selected[name].get("mode") == "attach"
            for name in set(selected).difference(SERVICES)
        ),
        "services",
    )
    for name in SERVICES:
        value = env["ENABLE_" + name.upper()]
        mode = selected.get(name, {}).get("mode")
        require(
            mode in {None, "provision", "attach"}
            and value == str(int(mode == "provision")),
            "ENABLE_" + name.upper(),
        )


def _paths(env: Env) -> dict[Path, tuple[Path, bool]]:
    base = Path(env["INSTALLATION_DIR"]) / "support"
    paths = {
        CONFIG: (Path(env["CONFIG_DIR"]), True),
        OPT / "wheels": (Path(env["WHEELS_DIR"]), True),
        OPT / "extensions": (Path(env["SOURCE_DIR"]), True),
        ADMIN: (base / "env-mgr", False),
        REGISTRATIONS: (base / "registrations", False),
        OPT / "admin-env": (base / "admin-env", False),
        LOGS: (Path(env["LOGS_DIR"]), False),
        PG_ROUTE: (base / "postgres-route", False),
        WORKER_ROUTES: (base / "worker-routes", True),
        **{DATA / name: (base / "data" / name, False) for name in STORES},
    }
    require(
        paths[CONFIG][0] == base / "config"
        and paths[OPT / "wheels"][0] == base / "wheels"
        and paths[OPT / "extensions"][0] == base / "source"
        and paths[LOGS][0] == base / "logs",
        "support inputs",
    )
    for target, (source, _) in paths.items():
        require(
            source.is_absolute()
            and source.resolve() == source
            and source != Path("/")
            and not any(
                other != target and p.is_relative_to(source)
                for other, (p, _) in paths.items()
            ),
            target,
        )
    return paths


def _validate_inputs(config: Path, wheels: Path, source: Path, env: Env) -> None:
    manifest = tomllib.loads((config / "pixi.toml").read_text())
    spec = manifest["pypi-dependencies"].get("heming-support-mgr") or manifest[
        "pypi-dependencies"
    ].get("heming_support_mgr")
    require(isinstance(spec, dict) and not spec.get("editable"), "heming-support-mgr")
    path = Path(spec["path"])
    require(
        path.parent == Path("../wheels")
        and path.name.startswith("heming_support_mgr-")
        and path.suffix == ".whl",
        "wheel path",
    )
    require((wheels / path.name).is_file(), path.name)
    require(str(path) in (config / "pixi.lock").read_text(), "pixi.lock")
    for name in EXTENSIONS:
        if env["ENABLE_" + name.upper()] == "1":
            require((source / name / "serve.py").is_file(), name + "/serve.py")
            require(
                not any(
                    (source / name / module).exists()
                    for module in (
                        "heming_support_mgr",
                        "heming",
                        "heming_support_mgr.py",
                        "heming.py",
                    )
                ),
                name + "/shadow",
            )


def _info(path: Path) -> dict[str, int]:
    metadata = path.stat()
    return {
        "inode": metadata.st_ino,
        "device": metadata.st_dev,
        "uid": metadata.st_uid,
        "gid": metadata.st_gid,
        "mode": stat.S_IMODE(metadata.st_mode),
    }


def allocate(env_file: Path, *, verify_only: bool = False) -> Allocation:
    """Record a fresh bind allocation or verify an unchanged prior allocation.

    Parameters
    ----------
    env_file
        Support environment written by the host resolver.
    verify_only
        Require an existing allocation without creating directories or claims.

    Returns
    -------
    dict
        Non-secret mount receipt and input digests.
    """
    env = _read_env(env_file)
    base = Path(env["INSTALLATION_DIR"]) / "support"
    require(env_file.resolve() == base / "support.env", "INSTALLATION_DIR")
    config = base / "config"
    request = json.loads((config / "installation.json").read_text())
    _validate_request(env, request)
    paths = _paths(env)
    _validate_inputs(config, base / "wheels", base / "source", env)
    record = config / "allocation.json"
    require(
        not record.is_symlink() and (not verify_only or record.is_file()),
        "allocation receipt",
    )
    if not verify_only:
        claim_installation(
            base.parent, {ENV_PREFIX + key: value for key, value in env.items()}
        )
    prior = None
    if record.exists():
        prior = json.loads(record.read_text())
        require(isinstance(prior, dict) and prior, "invalid prior allocation")
    receipt: Allocation = {
        "schema_version": 1,
        "host": socket.gethostname(),
        "environment": env,
        "mounts": {},
    }
    for target, (path, ro) in paths.items():
        if not prior and (not ro or target == WORKER_ROUTES) and not path.exists():
            path.mkdir(parents=True, mode=0o700)
            path.chmod(
                0o711
                if target.name in STORES
                or target in (PG_ROUTE, OPT / "admin-env", WORKER_ROUTES)
                else 0o700
            )
        require(path.is_dir(), path)
        if (
            not prior
            and (not ro or target == WORKER_ROUTES)
            and target not in (LOGS, REGISTRATIONS)
        ):
            require(not any(path.iterdir()), path)
        metadata = _info(path)
        expected_mode = (
            0o755
            if target == OPT / "extensions"
            else 0o711
            if target.name in STORES
            or target in (PG_ROUTE, OPT / "admin-env", WORKER_ROUTES)
            else 0o700
        )
        require(
            metadata["uid"] == os.getuid() and metadata["mode"] == expected_mode, path
        )
        receipt["mounts"][str(target)] = dict(
            source=str(path), read_only=ro, **metadata
        )
        if ro and target != WORKER_ROUTES:
            receipt["mounts"][str(target)]["inputs"] = _inputs(path)
    if prior:
        for key in ("host", "environment", "schema_version"):
            require(prior[key] == receipt[key], key + "/drift")
        for target, meta in receipt["mounts"].items():
            require(prior["mounts"].get(target) == meta, target + "/allocation drift")
    else:
        with record.open("x") as file:
            json.dump(receipt, file, sort_keys=True)
    return receipt


def verify_mounts(receipt: Allocation, env: Env, mountinfo: str) -> None:
    """Reject changed, missing, redirected and incorrectly mounted stores.

    Parameters
    ----------
    receipt, env, mountinfo
        Host allocation, process deployment variables and kernel mount table.
    """
    mounts = {}
    for line in mountinfo.splitlines():
        columns = line.split()
        mounts[columns[4].replace("\\040", " ")] = columns[5].split(",")
    require(receipt["schema_version"] == 1, "allocation schema")
    for name in KEYS:
        require(receipt["environment"][name] == env[name], name)
    required = _paths(env)
    for target, (host, ro) in required.items():
        item = receipt["mounts"][str(target)]
        require(
            str(target) in mounts and ("ro" if ro else "rw") in mounts[str(target)],
            target,
        )
        require(item["source"] == str(host) and item["read_only"] == ro, target)
        require(all(item[k] == v for k, v in _info(target).items()), target)
        if ro and target != WORKER_ROUTES:
            require(item["inputs"] == _inputs(target), target)
    _validate_request(env, json.loads((CONFIG / "installation.json").read_text()))
    _validate_inputs(CONFIG, OPT / "wheels", OPT / "extensions", env)
