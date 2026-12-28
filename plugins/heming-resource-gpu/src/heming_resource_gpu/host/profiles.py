"""Immutable operator authorization for one class of host workloads."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import stat
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

_IDENTIFIER = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,119}")
_IMAGE = re.compile(r"(?:[a-zA-Z0-9][a-zA-Z0-9:._/-]*@)?sha256:[a-f0-9]{64}")
_DIGEST = re.compile(r"[a-f0-9]{64}")
_WORKER_DIRS = {"workspaces", "worker-runtime", "workers", "agents", "runs"}
_DEFAULTS: dict[str, Any] = {
    "args": [],
    "uid": 65534,
    "network": "none",
    "read_only": True,
    "devices": 1,
    "capabilities": [],
    "environment": {},
    "private_inputs": [],
    "private_bindings": {},
    "private_outputs": {},
    "memory_mib": 8192,
    "cpus": 4,
    "pids_limit": 512,
    "clocks": {"mode": "driver_managed"},
}
_REQUIRED = {
    "version",
    "image",
    "entrypoint",
    "purposes",
    "phases",
    "inputs",
    "outputs",
    "timeout_s",
}


def identifier(value: object) -> str:
    """Check one path component or resource identifier."""
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise ValueError("Invalid resource name")
    return value


class ObservationUnavailable(ValueError):
    """A required local probe could not complete."""


class ObservationConflict(ValueError):
    """A local observation contradicts a pinned runtime."""


def reserved_hardware(uuids: list[str]) -> dict[str, list[str]]:
    """Observe the exact model and driver of each authorized reserved GPU.

    Parameters
    ----------
    uuids
        The eligible devices selected for this registration.
    """
    try:
        raw = subprocess.check_output(
            [
                "nvidia-smi",
                "--query-gpu=uuid,name,driver_version",
                "--format=csv,noheader",
            ],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
        observations = {}
        for row in raw.splitlines():
            device, model, driver = (field.strip() for field in row.split(","))
            if device in observations or not (model and driver):
                raise ValueError("Ambiguous GPU observations")
            observations[device] = [model, driver]
        if not uuids or not set(uuids) <= observations.keys():
            raise ValueError("Missing authorized GPU")
        return {key: observations[key] for key in uuids}
    except (OSError, subprocess.SubprocessError):
        raise ObservationUnavailable("Cannot verify hardware") from None
    except ValueError:
        raise ValueError("Cannot verify hardware") from None


def _selected_hardware(uuid: str, timeout_s: float) -> list[str]:
    try:
        raw = subprocess.check_output(
            [
                "nvidia-smi",
                "--id",
                uuid,
                "--query-gpu=uuid,name,driver_version",
                "--format=csv,noheader",
            ],
            timeout=timeout_s,
            text=True,
            stderr=subprocess.DEVNULL,
        )
    except (subprocess.SubprocessError, OSError):
        raise ObservationUnavailable("Cannot verify selected device") from None
    if len(raw.splitlines()) != 1:
        raise ValueError("Invalid hardware observation")
    device, model, driver = (s.strip() for s in raw.split(","))
    if not model or not driver or device != uuid:
        raise ValueError("Invalid hardware identity")
    return [model, driver]


def matches_hardware(model: str, driver: str, expected: tuple[str, str | None]) -> bool:
    """Check the same hardware pin at grant and on each guard observation.

    Parameters
    ----------
    model, driver
        Fresh observations for the authorized UUID.
    expected
        Native image qualification pins the exact pair. Source workloads
        specify the same normalized target model used at initial qualification.
    """
    if expected[1] is None:
        return model.removeprefix("NVIDIA ") == expected[0]
    return (model, driver) == expected


def check_selected_hardware(
    uuid: str, expected_hardware: tuple[str, str | None], *, timeout_s: float
) -> bool:
    """Verify a candidate against the registered hardware before grant.

    Parameters
    ----------
    uuid, expected_hardware
        Selected physical device and the qualified model and driver.
    timeout_s
        Host policy limit for this observation.
    """
    try:
        model, driver = _selected_hardware(uuid, timeout_s)
        return matches_hardware(model, driver, expected_hardware)
    except ValueError:
        return False


def _live_hardware(
    uuids: list[str], unavailable: dict[str, str], timeout_s: float
) -> dict[str, list[str] | dict[str, str]]:
    """Preserve all sealed identities and isolate a stalled driver query."""
    devices: dict[str, list[str] | dict[str, str]] = {}
    with ThreadPoolExecutor() as probes:
        pending = {
            u: probes.submit(_selected_hardware, u, timeout_s)
            for u in uuids
            if u not in unavailable
        }
        succeeded = False
        for uuid in uuids:
            if uuid in unavailable:
                devices[uuid] = {"unavailable": unavailable[uuid]}
                continue
            try:
                devices[uuid] = pending[uuid].result()
                succeeded = True
            except ObservationUnavailable:
                devices[uuid] = {"unavailable": "probe_unavailable"}
        if pending and not succeeded:
            # A broken common probe channel never establishes device loss.
            raise ObservationUnavailable("Cannot verify hardware")
    return devices


def observe_native_runtime(
    profile: ExecutionProfile, uuids: list[str]
) -> dict[str, Any]:
    """Check the operator profile's local image and target devices without a grant.

    Parameters
    ----------
    profile, uuids
        A native profile and the eligible GPUs from the sealed registration.
    """
    return observe_native_runtimes({"single": profile}, uuids)["single"]


def observe_native_runtimes(
    profiles: dict[str, ExecutionProfile],
    uuids: list[str],
    *,
    unavailable: dict[str, str] | None = None,
    timeout_s: float | None = None,
) -> dict[str, dict[str, Any]]:
    """Verify each distinct image and the eligible device set once.

    Parameters
    ----------
    profiles, uuids
        Selected native profiles and devices from one registration snapshot.
    unavailable, timeout_s
        Scoped health exclusions and probe limit for an established allocation.
        Omitted during qualification, which checks every selected UUID.
    """
    specs = {name: profile.public() for name, profile in profiles.items()}
    if not specs or not uuids or any(spec["version"] != 1 for spec in specs.values()):
        raise ValueError("Expected native profiles and eligible devices")
    for expected in sorted({spec["image"] for spec in specs.values()}):
        try:
            image = subprocess.check_output(
                ["docker", "image", "inspect", "--format", "{{.Id}}", expected],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=10,
            ).strip()
        except (OSError, subprocess.SubprocessError):
            raise ObservationUnavailable(
                "Cannot verify authorized native image"
            ) from None
        if not _IMAGE.fullmatch(image):
            raise ValueError("Invalid native image observation")
        if image != expected:
            raise ObservationConflict("Native image changed")
    if unavailable is not None:
        if timeout_s is None or set(unavailable) - set(uuids):
            raise ValueError("Invalid scoped hardware observation")
        devices: dict[str, Any] = _live_hardware(uuids, unavailable, timeout_s)
    else:
        devices = reserved_hardware(uuids)
    return {
        name: {"image": spec["image"], "devices": devices}
        for name, spec in specs.items()
    }


def canonical(value: object) -> str:
    """Serialize the exact authorization or request used for replay checks."""
    return json.dumps(value, allow_nan=False, sort_keys=True, separators=(",", ":"))


def fingerprint(value: object) -> str:
    """Return the SHA-256 of a canonical JSON document."""
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def bounded(value: object, ceiling: float, *, minimum: float = 0.001) -> None:
    """Reject malformed or out-of-range resource limits."""
    if (
        isinstance(value, bool)
        or not isinstance(value, (float, int))
        or not minimum <= value <= ceiling
        or not math.isfinite(value)
    ):
        raise ValueError("Invalid resource limit")


def _valid_path(value: object) -> bool:
    if not isinstance(value, str) or "\0" in value:
        return False
    p = PurePosixPath(value)
    return (
        p.is_absolute() and ".." not in p.parts and len(p.parts) > 1 and str(p) == value
    )


def _file_digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _prefix_file_digest(path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        raise ValueError("Missing or redirected Pixi evidence")
    return _file_digest(path)


def prefix_digest(prefix: Path) -> str:
    """Hash the installed Pixi prefix, links, permissions, manifest, and lockfile.

    Parameters
    ----------
    prefix
        Absolute path to a dedicated Pixi project's installed environment.

    Returns
    -------
    str
        Hex-encoded SHA-256 digest of the manifest, lockfile, and prefix tree.
    """
    if (
        prefix.parts[-3:-1] != (".pixi", "envs")
        or not prefix.is_absolute()
        or prefix.resolve() != prefix
        or not prefix.is_dir()
    ):
        raise ValueError("Missing or redirected Pixi prefix")
    project = prefix.parents[2]
    if _WORKER_DIRS.intersection(project.parts):
        raise ValueError("Worker paths cannot supply a host runtime environment")
    project_stat = project.stat()
    if project_stat.st_uid != os.geteuid() or project_stat.st_mode & 0o022:
        raise ValueError("Pixi project requires a dedicated owner-writable directory")
    state = hashlib.sha256(
        canonical(
            [_prefix_file_digest(project / name) for name in ("pixi.toml", "pixi.lock")]
        ).encode()
    )
    for path in sorted(prefix.rglob("*")):
        info = path.lstat()
        value = ""
        if stat.S_ISLNK(info.st_mode):
            if not path.resolve().is_relative_to(prefix):
                raise ValueError("Pixi prefix contains an external symlink")
            value = os.readlink(path)
        elif stat.S_ISREG(info.st_mode):
            value = _prefix_file_digest(path)
        elif not stat.S_ISDIR(info.st_mode):
            raise ValueError("Invalid object in Pixi prefix")
        state.update(
            canonical(
                [path.relative_to(prefix).as_posix(), info.st_mode, value]
            ).encode()
        )
    return state.hexdigest()


def source_digest(root: Path) -> str:
    """Fingerprint every file in a dedicated link-free source directory.

    Parameters
    ----------
    root
        Absolute path to the sealed source tree, outside the public exchange.
    """
    if not root.is_dir() or root.resolve(strict=True) != root:
        raise ValueError("Invalid source root")
    entries = {}
    for path in root.rglob("*"):
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise ValueError("Unexpected source entry")
        if path.is_file():
            if path.stat().st_nlink != 1:
                raise ValueError("Shared source file")
            entries[str(path.relative_to(root))] = _file_digest(path)
    if not entries:
        raise ValueError("Missing source")
    return fingerprint(entries)


def _check_runtime(d: dict[str, Any]) -> None:
    runtime = d.get("runtime")
    paths = {"prefix", "source_root"}
    pins = {"digest", "source_digest", "executable_digest"}
    if not isinstance(runtime, dict) or not runtime:
        raise ValueError("Expected Pixi runtime")
    if "scorer_prefix" in runtime:
        paths.add("scorer_prefix")
        pins.add("scorer_digest")
    if (
        set(runtime) != paths | pins
        or any(
            not isinstance(runtime[k], str) or not _DIGEST.fullmatch(runtime[k])
            for k in pins
        )
        or any(
            not _valid_path(runtime[k]) or any(c in runtime[k] for c in ',\n":')
            for k in paths
        )
        or d.get("method") not in ("process", "nvidia-strict")
        or "profile" in d["purposes"]
    ):
        raise ValueError("Invalid custom launch policy")
    roots = [PurePosixPath(runtime[k]) for k in paths]
    for i, root in enumerate(roots):
        if (
            root.anchor != "/"
            or len(root.parts) < 3
            or root.parts[1] in ("dev", "proc", "sys", "inputs", "outputs", "source")
            or any(
                root.is_relative_to(other) or other.is_relative_to(root)
                for other in roots[:i]
            )
        ):
            raise ValueError("Invalid runtime mount")
    if (
        len(PurePosixPath(runtime["source_root"]).parts) < 4
        or PurePosixPath(d["entrypoint"]).parent
        != PurePosixPath(runtime["prefix"]) / "bin"
        or not d["args"]
        or not d["args"][0].startswith("/source/")
        or not _valid_path(d["args"][0])
    ):
        raise ValueError("Custom executable or source is outside its binding")


def _target_access(path: Path, uid: int, required: int) -> None:
    """Check ordinary permissions from the bind root down, under UID:GID."""
    info = path.stat()
    shift = 6 if info.st_uid == uid else 3 if info.st_gid == uid else 0
    # A POSIX ACL can grant additional access. The real container probe
    # verifies effective access, including any daemon UID mapping.
    if (
        info.st_mode >> shift
    ) & required != required and "system.posix_acl_access" not in os.listxattr(path):
        raise ValueError("Strict workload UID cannot read its runtime")


def verify_runtime(d: dict[str, Any]) -> None:
    """Check the pinned code and installed environment immediately before use.

    Parameters
    ----------
    d
        Validated private profile. Inspection and removal stay possible after
        a mismatch so that an existing target can still be cleaned up.
    """
    if d["version"] == 1:
        return

    runtime = d["runtime"]
    strict = d["method"] == "nvidia-strict"
    for key in ("", "scorer_"):
        if key + "prefix" in runtime:
            prefix = Path(runtime[key + "prefix"])
            if (
                prefix.resolve(strict=True) != prefix
                or prefix_digest(prefix) != runtime[key + "digest"]
            ):
                raise ValueError("Pixi environment changed")
            if strict:
                _target_access(prefix, d["uid"], 5)
                _target_access(prefix / "bin", d["uid"], 5)
    root = Path(runtime["source_root"])
    executable = Path(d["entrypoint"])
    if (
        source_digest(root) != runtime["source_digest"]
        or not (root / d["args"][0].removeprefix("/source/")).is_file()
        or not executable.resolve(strict=True).is_relative_to(runtime["prefix"])
        or not executable.is_file()
        or not os.access(executable, os.X_OK)
        or _file_digest(executable) != runtime["executable_digest"]
    ):
        raise ValueError("Custom launch binding changed")
    if strict:
        _target_access(executable, d["uid"], 5)
        _target_access(root, d["uid"], 5)
        for path in root.rglob("*"):
            _target_access(path, d["uid"], 5 if path.is_dir() else 4)


def runtime_hold(profile: ExecutionProfile) -> Path:
    """Locate a strict runtime failure shared by all runs using this binding.

    Parameters
    ----------
    profile
        Strict profile whose source lives under CATALOG/objects/DIGEST/source.
        A different image, installed prefix or source is a separate combination.
    """
    p = profile.to_dict()
    if p.get("method") != "nvidia-strict":
        raise ValueError("Only strict sources have compatibility holds")
    binding = fingerprint([p["runtime"], p["image"], p["entrypoint"], p["args"]])
    return Path(p["runtime"]["source_root"]).parents[2] / "runtime-holds" / binding


def check_hold(profile: ExecutionProfile, registration: str, purpose: str) -> None:
    """Refuse a previously incompatible strict target outside a host probe.

    Parameters
    ----------
    profile, registration, purpose
        Exact operator binding and authenticated grant scope.
    """
    if (
        profile.to_dict().get("method") == "nvidia-strict"
        and not (purpose == "admin-test" and registration.startswith("probe-"))
        and runtime_hold(profile).exists()
    ):
        raise ValueError("Strict Pixi runtime requires requalification")


def _check_clocks(policy: dict[str, Any]) -> None:
    if policy == {"mode": "driver_managed"}:
        return
    if policy.get("mode") != "locked" or set(policy) - {
        "mode",
        "sm_mhz",
        "dram_mhz",
        "lock_dram",
        "tolerance_mhz",
        "stabilize_s",
        "helper_image",
    }:
        raise ValueError("Invalid clock policy")
    if "helper_image" in policy and (
        not isinstance(policy["helper_image"], str)
        or not _IMAGE.fullmatch(policy["helper_image"])
    ):
        raise ValueError("Clock helper requires a pinned image digest")
    policy.setdefault("lock_dram", True)
    policy.setdefault("stabilize_s", 3)
    policy.setdefault("tolerance_mhz", 50)
    if type(policy["lock_dram"]) is not bool or (
        not policy["lock_dram"] and policy.get("dram_mhz") is not None
    ):
        raise ValueError("Invalid DRAM lock")
    bounded(policy["stabilize_s"], 60, minimum=0)
    for key in ("sm_mhz", "dram_mhz", "tolerance_mhz"):
        if key == "dram_mhz" and not policy["lock_dram"]:
            continue
        if type(policy.get(key)) is not int:
            raise ValueError("Invalid clock settings")
        bounded(policy[key], 10000, minimum=0 if key == "tolerance_mhz" else 1)


@dataclass(frozen=True)
class ExecutionProfile:
    """Canonical, immutable host profile including host-only file bindings.

    Attributes
    ----------
    document
        Validated canonical JSON retained solely in the host ledger.
    """

    document: str

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ExecutionProfile:
        """Validate an operator profile before granting authority or touching hardware."""
        if (
            not isinstance(raw, dict)
            or type(raw.get("version")) is not int
            or raw["version"] not in (1, 2)
        ):
            raise ValueError("Invalid profile version")
        custom = raw["version"] == 2
        process = custom and raw.get("method") == "process"
        extra = {"method", "runtime"} if custom else set()
        if (
            not extra.issubset(raw)
            or not _REQUIRED.issubset(raw)
            or set(raw) - _REQUIRED - _DEFAULTS.keys() - extra
        ):
            raise ValueError("Unknown or missing execution profile property")
        overrides = (
            {"network": "inherit", "read_only": False, "uid": os.geteuid()}
            if process
            else {}
        )
        d = json.loads(canonical({**_DEFAULTS, **overrides, **raw}))
        for key, required in {
            "devices": 1,
            "network": "none",
            "read_only": True,
            **overrides,
        }.items():
            if type(d[key]) is not type(required) or d[key] != required:
                raise ValueError(f"Invalid profile {key}")
        if (
            d["image"] is not None
            if process
            else (not isinstance(d["image"], str) or not _IMAGE.fullmatch(d["image"]))
        ) or not _valid_path(d["entrypoint"]):
            raise ValueError("Pinned image and absolute entrypoint required")
        if not isinstance(d["args"], list) or any(
            not isinstance(x, str) or "\0" in x for x in d["args"]
        ):
            raise ValueError("Malformed argument vector")
        env = d["environment"]
        if not isinstance(env, dict) or any(
            k not in {"OMP_NUM_THREADS", "PYTHONHASHSEED", "LANG", "LC_ALL", "TZ"}
            or not isinstance(v, str)
            or "\0" in v
            for k, v in env.items()
        ):
            raise ValueError("Invalid environment binding")
        for key in ("purposes", "inputs", "outputs", "phases", "private_inputs"):
            fields = d[key]
            if (
                not isinstance(fields, list)
                or (not fields and key != "private_inputs")
                or len(fields) > 64
                or len({identifier(x) for x in fields}) != len(fields)
            ):
                raise ValueError(f"Invalid profile {key}")
        if custom:
            _check_runtime(d)
        privileged = "profile" in d["purposes"]
        if privileged and (d["purposes"] != ["profile"] or d["phases"] != ["profile"]):
            raise ValueError("Profiling requires a separate profile")
        if (
            type(d["uid"]) is not int
            or (d["uid"] != 0 if privileged else not 1 <= d["uid"] <= 2**31 - 1)
            or d["capabilities"] != (["SYS_ADMIN"] if privileged else [])
        ):
            raise ValueError("Invalid execution identity or capabilities")
        if "interface-test" in d["purposes"] and (
            d["phases"] != ["interface"] or len(d["purposes"]) != 1
        ):
            raise ValueError("Interface checks require a separate public profile")
        if (
            set(d["inputs"]) & set(d["private_inputs"])
            or not isinstance(d["private_bindings"], dict)
            or bool(d["private_inputs"]) != bool(d["private_bindings"])
            or bool(d["private_inputs"]) != ("private" in d["phases"])
        ):
            raise ValueError("Incompatible private bindings")
        for key, ref in d["private_bindings"].items():
            identifier(key)
            if (
                not isinstance(ref, dict)
                or set(ref) != {"path", "sha256"}
                or not _valid_path(ref["path"])
                or not isinstance(ref["sha256"], str)
                or not _DIGEST.fullmatch(ref["sha256"])
            ):
                raise ValueError("Invalid private input binding")
        projection = d["private_outputs"]
        if (
            not isinstance(projection, dict)
            or bool(projection) != bool(d["private_inputs"])
            or set(projection) - set(d["outputs"])
            or any(
                not isinstance(schema, dict)
                or not schema
                or any(
                    not identifier(field)
                    or kind not in ("bool", "bool?", "number", "number?")
                    for field, kind in schema.items()
                )
                for schema in projection.values()
            )
        ):
            raise ValueError("Private outputs require a typed projection")
        bounded(d["timeout_s"], 86400)
        for key, ceiling in {
            "cpus": 1024,
            "pids_limit": 65536,
            "memory_mib": 1048576,
        }.items():
            if type(d[key]) is not int:
                raise ValueError("Expected integer resource limit")
            bounded(d[key], ceiling, minimum=1)
        if not d["clocks"] or not isinstance(d["clocks"], dict):
            raise ValueError("Invalid clock policy")
        _check_clocks(d["clocks"])
        return cls(canonical(d))

    @property
    def digest(self) -> str:
        """Return the host pin including private references."""
        return hashlib.sha256(self.document.encode()).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        """Return an independent copy for private storage."""
        return dict(json.loads(self.document))

    def public(self) -> dict[str, Any]:
        """Return the preview contract without disclosing private file bindings."""
        d = self.to_dict()
        del d["private_bindings"]
        if "runtime" in d:
            for key in ("prefix", "source_root", "scorer_prefix"):
                d["runtime"].pop(key, None)
            d["entrypoint"] = PurePosixPath(d["entrypoint"]).name
        d["clocks"].pop("helper_image", None)
        return d

    def check_phase(
        self, phase: str, inputs: dict[str, str], private_refs: dict[str, str]
    ) -> None:
        """Authorize a phase and exact input schema before accepting file references."""
        d = self.to_dict()
        if (
            phase not in d["phases"]
            or not isinstance(inputs, dict)
            or set(inputs) != set(d["inputs"])
            or any(
                not isinstance(v, str) or not _DIGEST.fullmatch(v)
                for v in inputs.values()
            )
        ):
            raise ValueError("Invalid phase or input binding")
        expected = set(d["private_inputs"]) if phase == "private" else set()
        if (
            not isinstance(private_refs, dict)
            or set(private_refs) != expected
            or any(
                identifier(v) not in d["private_bindings"]
                for v in private_refs.values()
            )
        ):
            raise ValueError("Invalid private reference")
