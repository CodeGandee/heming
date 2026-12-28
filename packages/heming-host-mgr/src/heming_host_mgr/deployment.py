"""Verified host deployment and immutable receipt records."""

from __future__ import annotations

import hashlib
import json
import os
import socket
from dataclasses import dataclass, replace
from functools import cached_property
from pathlib import Path

from heming.campaign import (
    ManifestError,
    RunManifest,
    SupportReceiptRef,
    load_run_manifest,
)
from heming.mgr.config import ServeConfig, load_config_file
from heming.mgr.web_policy import WebPolicy
from heming.plugins import EP_PROVIDERS, PluginRegistry, using_registry
from heming.plugins.selection import selected
from heming.python_env import PythonBindings
from heming.support import Request
from heming.support_installation import ENV_PREFIX

from .python_projects import read_receipt
from .support_inputs import (
    Blocked,
    Object,
    checked_path,
    digest,
    require,
)

WORKER_SOCKET = Path("/run/heming-mgr/agent.sock")


def attachment_generation(record: Object) -> int:
    """Select the live Docker generation separately from the provider revision.

    Parameters
    ----------
    record : dict
        Deployment record mapping.

    Returns
    -------
    int
        Positive integer generation bound to the current run container.
    """
    generation = record.get("attachment_generation", record["generation"])
    if type(generation) is not int or generation < 1:
        raise Blocked("invalid attachment generation")
    return generation


def save(path: Path, value: Object) -> None:
    """Create one private immutable host record without clobbering previous evidence.

    Parameters
    ----------
    path : Path
        Target JSON file path (must not already exist).
    value : dict
        JSON-serializable mapping persisted with mode ``0600``.
    """
    with path.open("x", encoding="utf-8") as file:
        os.fchmod(file.fileno(), 0o600)
        json.dump(value, file, sort_keys=True, indent=2, allow_nan=False)
        file.write("\n")


def _campaign_digest(manifest: RunManifest) -> str:
    fixed = manifest.to_dict()
    fixed.pop("support", None)
    return hashlib.sha256(json.dumps(fixed, sort_keys=True).encode()).hexdigest()


def manager_inputs(path: Path) -> tuple[Object, Path | None]:
    """Separate the serializable manager configuration from its private input.

    Parameters
    ----------
    path : Path
        Operator-owned manager startup file.

    Returns
    -------
    tuple of (dict, Path or None)
        Policy for the generated manager file and an optional read-only bind
        source. Never generate a second file containing provider credentials.
    """
    try:
        raw = load_config_file(checked_path(path))
        settings = raw.get("websearch", {})
        WebPolicy.parse(settings)
        private_fields = {"providers", "proxy"}
        inline = private_fields.intersection(settings)
        for field in inline:
            del settings[field]
        if "startup_file" in settings:
            require(not inline, "ambiguous credential sources")
            source = checked_path(settings.pop("startup_file"))
            require(source != path, "recursive startup file")
        elif inline:
            source = path
        else:
            return raw, None
        info = source.stat()
        require(
            source.is_file()
            and info.st_uid == os.geteuid()
            and info.st_nlink == 1
            and not info.st_mode & 0o077,
            "unsafe private file",
        )
        if source != path:
            private = load_config_file(source)
            require(
                private.keys() == {"websearch"}
                and isinstance(private["websearch"], dict)
                and private["websearch"]
                and private["websearch"].keys() <= private_fields,
                "invalid websearch file",
            )
            WebPolicy.parse(private["websearch"])
        return raw, source
    except (ValueError, TypeError, OSError, RuntimeError):
        raise Blocked("invalid private manager websearch input") from None


def manager_input_digest(path: Path) -> str:
    """Pin public startup policy and source identity without hashing credentials.

    Parameters
    ----------
    path : Path
        Original operator manager configuration.

    Returns
    -------
    str
        SHA-256 hex digest of the public policy and private source path.
    """
    raw, source = manager_inputs(path)
    if source is None:
        return digest(path)
    public = json.dumps([raw, str(source)], sort_keys=True, allow_nan=False)
    return hashlib.sha256(public.encode()).hexdigest()


def _manager_config(manifest: RunManifest) -> ServeConfig:
    """Validate the exact serve config and credentials before any grant."""
    path = checked_path(manifest.mgr_config_path)
    services = [s for s in manifest.services if s.name == "manager"]
    require(
        len(services) == 1
        and tuple(services[0].argv[-5:])
        == ("serve", "--run-dir", str(manifest.run_dir), "--config", str(path)),
        "manager command or overrides",
    )
    try:
        cfg = manifest.manager_config()
    except ManifestError:
        raise Blocked("invalid manager configuration or private state_store") from None
    require(
        cfg.run_id == manifest.run_id
        and cfg.agent_container_socket_path == str(WORKER_SOCKET)
        and cfg.admin_socket_path == str(manifest.socket_path("resource_admin"))
        and cfg.agent_socket_path == str(manifest.socket_path("resource_agent"))
        and cfg.resource_backend == manifest.resource_backend,
        "manager scope or backend mismatch",
    )
    require(
        cfg.slots == manifest.slots
        and {u: (p.role, p.owner) for u, p in cfg.pins.items()}
        == {u: (p.role, p.owner) for u, p in manifest.pins.items()},
        "manager slots or pins",
    )
    require(cfg.agent_tokens.keys() == manifest.agents.keys(), "manager token scope")
    for aid, member in manifest.agents.items():
        client = load_config_file(checked_path(member.config_path))
        token = cfg.agent_tokens[aid]
        require(
            client.get("agent_id") == aid
            and client.get("run_id") == manifest.run_id
            and client.get("socket") == member.socket == cfg.agent_container_socket_path
            and client.get("token") == token
            and not {"dsn_file", "dsn", "state_store", "backend"}.intersection(client)
            and hashlib.sha256(token.encode()).hexdigest() == member.token_sha256,
            "manager worker binding",
        )
    return cfg


@dataclass(frozen=True)
class Deployment:
    """Protected host deployment manifest tied to the resolved CLI contract."""

    run: Path
    record: Object
    request: Request
    manifest: RunManifest | None
    teardown_only: bool = False

    @cached_property
    def providers(self) -> PluginRegistry:
        """Return the protected deployment's exact provider selection."""
        return selected(
            {"extensions": self.record.get("task_extensions", [])},
            groups=[EP_PROVIDERS],
        )

    @property
    def root(self) -> Path:
        """Return this run's single support root."""
        return self.run / "support"

    @property
    def installation(self) -> Path:
        """Return the durable shared installation and Compose root."""
        return checked_path(self.record["installation"]) / "support"

    @property
    def registration(self) -> Path:
        """Return this run's only provisioning namespace."""
        require(
            self.record["registration_id"] == self.request.registration_id,
            "registration identity",
        )
        if self.record.get("executors") and not self.env:
            return checked_path(self.root / "provider")
        return checked_path(
            self.installation / "registrations" / self.request.registration_id
        )

    @property
    def service_names(self) -> set[str]:
        """Return only the provider actions entrusted to this executor."""
        return set(self.record.get("executor_services", self.request.services))

    def partitions(self) -> list[Deployment]:
        """Return verified private execution scopes for the same run."""
        grouped = self.record.get("executors")
        if not grouped or "executor_services" in self.record:
            return [self]
        parts = [replace(self, record={**self.record, **item}) for item in grouped]
        names = [name for part in parts for name in part.service_names]
        require(sorted(names) == sorted(self.request.services), "executor coverage")
        for part in parts:
            require(
                all(
                    self.request.services[name].installation_id
                    == part.env.get(f"{ENV_PREFIX}INSTALLATION_ID")
                    for name in part.service_names
                ),
                "unexpected installation",
            )
        return parts

    def manager_socket(self, scope: str) -> Path:
        """Map a run-private controller route to its isolated host bind.

        Parameters
        ----------
        scope : str
            Either ``"agent"`` or ``"admin"``.

        Returns
        -------
        Path
            Host Unix domain socket path for the requested scope.
        """
        if not self.manifest or scope not in {"agent", "admin"}:
            raise Blocked("missing manager socket")
        if not self.record.get("container_receipt"):
            return self.manifest.socket_path(
                "resource_agent" if scope == "agent" else "resource_admin"
            )
        return (
            self.manifest.socks_root
            / (
                "run-"
                + hashlib.sha256(self.request.registration_id.encode()).hexdigest()[:20]
            )
            / scope
            / (scope + ".sock")
        )

    def verify_registration(self) -> None:
        """Match this deployment to its exact support namespace and generation."""
        marker = checked_path(self.registration / "registration.json")
        metadata = json.loads(marker.read_bytes())
        if self.record.get("executors"):
            for path in (
                marker,
                self.registration / "config/support-request.json",
                *(
                    self.registration / "secrets" / key
                    for key in metadata["credentials"]
                ),
            ):
                require(
                    digest(checked_path(path)) == self.record["files"].get(str(path))
                    and not path.stat().st_mode & 0o077,
                    "provider registration drift",
                )
        require(
            metadata["schema_version"] == 1
            and metadata["registration_id"] == self.request.registration_id
            and metadata["installation_id"]
            == self.env.get(f"{ENV_PREFIX}INSTALLATION_ID")
            and (
                "executor_services" not in self.record
                or metadata["services"] == sorted(self.service_names)
            )
            and metadata["revision"] == self.request.revision
            and metadata["run_id"] == self.request.run_id
            and metadata["fleet_id"] == self.request.fleet_id
            and metadata["run_dir"] == str(self.run)
            and type(metadata["generation"]) is int
            and metadata["generation"] == self.record["generation"]
            and metadata["generation"] > 0,
            "foreign registration generation",
        )

    @property
    def env(self) -> dict[str, str]:
        """Return the exact canonical Compose inputs."""
        return self.record["environment"]

    def publish(self, stage: str, details: Object) -> Path:
        """Publish one immutable stage receipt and advance its typed reference.

        Parameters
        ----------
        stage : str
            Completed stage name.
        details : dict
            Safe non-secret receipt observations.

        Returns
        -------
        Path
            Host location of the digest-bound support receipt.
        """
        require(not self.teardown_only, "teardown-only deployment")
        receipt = {
            "schema_version": 1,
            "stage": stage,
            "run_id": self.request.run_id,
            "fleet_id": self.request.fleet_id,
            "revision": self.request.revision,
            "host": socket.gethostname(),
            "deployment_sha256": digest(self.root / "deployment.json"),
            **details,
        }
        sha = hashlib.sha256(json.dumps(receipt, sort_keys=True).encode()).hexdigest()
        path = self.root / "receipts" / f"{sha}.json"
        if path.exists():
            require(json.loads(path.read_bytes()) == receipt, "conflicting receipt")
        else:
            save(path, receipt)
        ref = SupportReceiptRef(path, digest(path))
        if self.manifest:
            self.manifest.publish_support(ref)
        return path

    @classmethod
    def load(cls, run: Path, *, teardown: bool = False) -> Deployment:
        """Recover from the deployment, never by resolving a revised FleetSpec.

        Parameters
        ----------
        run : Path
            Absolute run directory.
        teardown : bool, optional
            Only the down command can omit reading the original authoring
            documents. It requires a receipt for a live, manifest-backed run.

        Returns
        -------
        Deployment
            Verified host deployment instance.
        """
        stamp_path = checked_path(run / "support/published.json")
        require(stamp_path.is_file(), "unpublished or legacy deployment")
        return cls._read_pinned(
            run, json.loads(stamp_path.read_bytes()), teardown=teardown
        )

    @classmethod
    def _read_pinned(
        cls, run: Path, stamp_info: Object, *, teardown: bool = False
    ) -> Deployment:
        root = checked_path(run) / "support"
        path = checked_path(root / "deployment.json")
        original = path.read_bytes()
        require(
            stamp_info["deployment_sha256"] == hashlib.sha256(original).hexdigest(),
            "incomplete deployment",
        )
        record = json.loads(original)
        require(
            record["schema_version"] == 3
            and record.get("plan_version") == "v2"
            and record["staging_key"] == stamp_info["staging_key"]
            and record["hostname"] == socket.gethostname()
            and record["run_dir"] == str(run)
            and record["manifest"] is checked_path(run / "run-manifest.json").is_file(),
            "foreign deployment",
        )
        manifest = load_run_manifest(run) if record["manifest"] else None
        previous: Object = {}
        if manifest:
            if not manifest.support:
                raise Blocked("missing support receipt")
            previous = manifest.support.read(manifest.run_id)
            require(
                previous["deployment_sha256"] == hashlib.sha256(original).hexdigest()
                and previous["host"] == record["hostname"],
                "support receipt deployment",
            )
            require(
                manifest.run_dir == run
                and _campaign_digest(manifest) == record["campaign_sha256"],
                "campaign deployment changed",
            )
        for source, expected in record["files"].items():
            checksum = (
                manager_input_digest
                if manifest and Path(source) == manifest.mgr_config_path
                else digest
            )
            require(checksum(Path(source)) == expected, "changed input " + source)
        with using_registry(
            selected(
                {"extensions": record.get("task_extensions", [])}, groups=[EP_PROVIDERS]
            )
        ):
            request = Request.model_validate_json(
                (root / "config/support-request.json").read_bytes()
            )
        require(request.revision == record["revision"], "request revision")
        require(
            record["registration_id"] == request.registration_id,
            "registration mismatch",
        )
        if record["environment"]:
            require(
                record["environment"][f"{ENV_PREFIX}INSTALLATION_DIR"]
                == record["installation"],
                "installation mismatch",
            )
        if manifest:
            require(
                manifest.run_id == request.run_id
                and previous["revision"] == request.revision
                and previous["fleet_id"] == request.fleet_id,
                "campaign identity",
            )
            if not teardown and "manager" in record["host_services"]:
                config = _manager_config(manifest)
                require(
                    config.state_store.backend == record["manager_backend"],
                    "changed manager backend",
                )
        else:
            require(
                not request.agents and not record["host_services"], "missing campaign"
            )
        if request.agents:
            bindings = PythonBindings.model_validate(record["python_bindings"])
            require(bindings.fleet_id == request.fleet_id, "foreign Python fleet")
            bindings.check_run(request.run_id, None, run)
            for project in bindings.projects.values():
                read_receipt(project)
        pinned = previous.get("stage") in {"ready-to-provision", "bound"}
        if not (
            teardown and pinned and (record["environment"] or record.get("executors"))
        ):
            for source, expected in record.get("authoring_files", {}).items():
                require(digest(Path(source)) == expected, "changed input " + source)
        stamp = checked_path(run / "run-service/config/attachment.json")
        if stamp.exists():
            attach = json.loads(stamp.read_bytes())
            require(
                attach["registration"] == request.registration_id
                and attach["version"] == 1
                and type(attach["generation"]) is int
                and attach["generation"] >= record["generation"]
                and stamp.stat().st_uid == os.geteuid()
                and not stamp.stat().st_mode & 0o022,
                "stale attachment",
            )
            record["attachment_generation"] = attach["generation"]
        deployment = cls(run, record, request, manifest, teardown_only=teardown)
        for part in deployment.partitions():
            if part.env or record.get("executors"):
                part.verify_registration()
        return deployment
