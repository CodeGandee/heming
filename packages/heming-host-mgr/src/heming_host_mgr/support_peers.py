"""Verify installation identities and wire the local peers of one private run bridge."""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from ipaddress import IPv4Address
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

from heming.support_installation import (
    ENV_PREFIX,
    SERVICES,
    Invalid,
    allocate,
    digest,
    installation_alias,
)

from .containers import Document, Identifier, fingerprint, inspect_container

type _Digest = Annotated[str, Field(pattern="^[a-f0-9]{64}$")]
type _Docker = Callable[..., str]


class _Peer(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    installation_id: Identifier
    root: str
    alias: str
    project: str
    image_id: Annotated[str, Field(pattern="^sha256:[a-f0-9]{64}$")]
    container_id: _Digest
    allocation_sha256: _Digest
    support_started_at: Annotated[str, Field(min_length=1)]
    services: list[str]

    @property
    def path(self) -> Path:
        return Path(self.root) / "support"

    def inspect(self) -> Document:
        """Match a running Compose instance and its current stores to the pinned plan."""
        try:
            alias = installation_alias(self.installation_id)
            path = self.path
            if (
                self.alias != alias
                or self.project != alias
                or not path.is_absolute()
                or path.resolve(strict=True) != path
                or digest(path / "config" / "allocation.json") != self.allocation_sha256
            ):
                raise ValueError("support installation mismatch")
            data = allocate(path / "support.env", verify_only=True)
        except (Invalid, OSError) as exc:
            raise ValueError("invalid support allocation") from exc
        env = data["environment"]
        obj = inspect_container(self.container_id)
        if obj is None:
            raise ValueError("missing support peer")
        cfg, host, state = obj["Config"], obj["HostConfig"], obj["State"]
        labels = cfg["Labels"]
        mounted = {
            mount["Destination"]: (mount["Source"], not mount["RW"])
            for mount in obj["Mounts"]
            if mount["Type"] == "bind"
        }
        if (
            env["INSTALLATION_ID"] != self.installation_id
            or env["PROJECT_NAME"] != self.project
            or env["INSTALLATION_DIR"] != self.root
            or any(env["ENABLE_" + name.upper()] != "1" for name in self.services)
            or not state["Running"]
            or state["Health"]["Status"] != "healthy"
            or state["StartedAt"] != self.support_started_at
            or obj["Image"] != self.image_id
            or cfg["Image"] != env["IMAGE"]
            or labels.get("com.docker.compose.service") != "support"
            or labels.get("com.docker.compose.project") != self.project
            or {entry for entry in cfg["Env"] if entry.startswith(ENV_PREFIX)}
            != {ENV_PREFIX + k + "=" + v for k, v in env.items()}
            or not host["ReadonlyRootfs"]
            or host["Privileged"]
            or any(
                host.get(key) for key in ("DeviceRequests", "Devices", "PortBindings")
            )
            or any(m["Type"] == "volume" for m in obj["Mounts"])
            or mounted
            != {
                dst: (item["source"], item["read_only"])
                for dst, item in data["mounts"].items()
            }
        ):
            raise ValueError("support peer identity changed")
        return dict(obj["NetworkSettings"]["Networks"])


def peer_from_receipt(live: Document, root: Path, services: list[str]) -> Document:
    """Copy verified deployment evidence and selected local client routes into a plan.

    Parameters
    ----------
    live : dict
        Result of inspecting the selected installation.
    root : Path
        Canonical operator-owned installation directory.
    services : list of str
        Locally selected client protocols in this registration.

    Returns
    -------
    dict of str to Any
        Peer descriptor ready for inclusion in ``support_peers``.
    """
    return {
        **{
            key: live[key]
            for key in (
                "installation_id",
                "project",
                "image_id",
                "container_id",
                "allocation_sha256",
                "support_started_at",
            )
        },
        "root": str(root),
        "alias": installation_alias(live["installation_id"]),
        "services": sorted(services),
    }


class RunNetwork:
    """Manage one labelled bridge using the operator's pinned peer list.

    Parameters
    ----------
    docker : callable
        Operator's bounded Docker command runner.
    plan : dict
        Protected plan or exact container receipt.
    """

    def __init__(self, docker: _Docker, plan: Document) -> None:
        self.docker = docker
        self.name: str = plan["registration"]
        self.network: str = plan.get("config", plan)["network"]
        self.peers = [_Peer.model_validate(p) for p in plan.get("support_peers", [])]
        self.active = {p.container_id: p for p in self.peers if p.services}
        routes = [name for p in self.peers for name in p.services]
        self.digest = fingerprint([p.model_dump() for p in self.peers])
        if (
            not set(routes) <= set(SERVICES)
            or len(set(routes)) != len(routes)
            or any(
                len({getattr(p, key) for p in self.peers}) != len(self.peers)
                for key in (
                    "alias",
                    "project",
                    "container_id",
                    "installation_id",
                    "root",
                )
            )
            or (
                "config" in plan
                and (self.peers or plan["config"].get("support_digest") is not None)
                and plan["config"].get("support_digest") != self.digest
            )
        ):
            raise ValueError("unverified support peer selection")
        self.network_id: str | None = plan.get("network_id")
        self.roles: Document = plan.get("roles", {})
        self.role_names = set(plan.get("config", plan).get("roles", {}))
        if any(peer.alias in self._aliases() for peer in self.peers):
            raise ValueError("conflicting support alias")

    def _aliases(self) -> set[str]:
        return {"heming-" + name for name in self.role_names}

    def _members(self) -> set[str]:
        (bridge,) = json.loads(self.docker("network", "inspect", self.network))
        if (
            bridge["Name"] != self.network
            or bridge["Driver"] != "bridge"
            or bridge["Labels"].get("heming.registration") != self.name
            or bridge["Labels"].get("heming.support") != self.digest
            or (self.network_id and self.network_id != bridge["Id"])
        ):
            raise ValueError("unverified run network")
        self.network_id = bridge["Id"]
        return set(bridge["Containers"] or {})

    def _routes(self, peer: _Peer, endpoint: Document, *, action: str) -> None:
        aliases = set(endpoint.get("Aliases") or ())
        if (
            endpoint["NetworkID"] != self.network_id
            or peer.alias not in aliases
            or "support" in aliases
            or bool(self._aliases() & aliases)
            or any(other.alias in aliases for other in self.peers if other is not peer)
        ):
            raise ValueError("unexpected support alias or bridge")
        ip = str(IPv4Address(endpoint["IPAddress"]))
        folder = peer.path / "worker-routes" / ip
        marker = fingerprint(
            [
                self.network_id,
                self.name,
                self.digest,
                peer.container_id,
                endpoint["EndpointID"],
            ]
        )
        if action == "allow" and not folder.exists():
            with TemporaryDirectory(dir=folder.parent) as tmp:
                staging = Path(tmp)
                (staging / ".owner").write_text(marker, encoding="utf-8")
                for name in peer.services:
                    (staging / name).touch(mode=0o400)
                staging.chmod(0o711)
                staging.rename(folder)
        if action in {"check_detach", "detach"} and not folder.exists():
            return
        if (
            folder.is_symlink()
            or not folder.is_dir()
            or folder.stat().st_uid != os.geteuid()
            or {f.name for f in folder.iterdir()} != {".owner", *peer.services}
            or any(f.is_symlink() or not f.is_file() for f in folder.iterdir())
            or (folder / ".owner").read_text(encoding="utf-8") != marker
        ):
            raise ValueError("unverified support routes")
        if action == "detach":
            with TemporaryDirectory(dir=folder.parent) as tmp:
                folder.rename(Path(tmp) / "retired")

    def connect(self) -> None:
        """Verify every peer before wiring any, then authorize selected routes only."""
        states = {p.container_id: p.inspect() for p in self.peers}
        if (
            self.network
            not in self.docker("network", "ls", "--format", "{{.Name}}").splitlines()
        ):
            self.network_id = self.docker(
                "network",
                "create",
                "--label",
                "heming.registration=" + self.name,
                "--label",
                "heming.support=" + self.digest,
                self.network,
            )
        existing = self._members()
        if not existing <= self.active.keys():
            raise ValueError("unexpected run network peer")
        for cid in existing:
            self._routes(self.active[cid], states[cid][self.network], action="allow")
        for cid, peer in self.active.items():
            if cid not in existing:
                if self.network in states[cid]:
                    raise ValueError("inconsistent peer membership")
                self.docker(
                    "network", "connect", "--alias", peer.alias, self.network, cid
                )
                self._routes(peer, peer.inspect()[self.network], action="allow")
        self.verify()

    def verify(self, instance: Document | None = None) -> None:
        """Confirm exact membership and routes for the selected generation."""
        members = self._members()
        if instance is not None and "agent" not in self.roles:
            raise ValueError("agent outside role inventory")
        for role, current in self.roles.items():
            if not current.get("container_id") or current.get("removed"):
                continue
            obj = (
                instance
                if role == "agent" and instance is not None
                else inspect_container(current["container_id"])
            )
            if not obj or obj["Id"] != current["container_id"]:
                raise ValueError("missing role identity")
            labels = obj["Config"]["Labels"]
            if (
                labels.get("heming.registration") != self.name
                or labels.get("heming.role") != role
                or labels.get("heming.generation") != str(current["generation"])
            ):
                raise ValueError("foreign role identity")
            networks = obj["NetworkSettings"]["Networks"]
            if set(networks) != {self.network}:
                raise ValueError("unexpected run bridge")
            endpoint = networks[self.network]
            if obj["State"]["Running"]:
                aliases = set(endpoint.get("Aliases") or ())
                if (
                    obj["Id"] not in members
                    or endpoint["NetworkID"] != self.network_id
                    or self._aliases() & aliases != {"heming-" + role}
                    or any(p.alias in aliases for p in self.peers)
                    or not aliases
                    <= {
                        "heming-" + role,
                        obj["Id"],
                        obj["Id"][:12],
                        obj.get("Name", "").lstrip("/"),
                    }
                    or not endpoint.get("EndpointID")
                    or current.get("endpoint_id", endpoint["EndpointID"])
                    != endpoint["EndpointID"]
                ):
                    raise ValueError("unverified role endpoint")
                members.remove(obj["Id"])
        if members != self.active.keys():
            raise ValueError("unexpected run network peer")
        for peer in self.peers:
            networks = peer.inspect()
            if peer.services:
                self._routes(peer, networks[self.network], action="verify")
            elif self.network in networks:
                raise ValueError("unselected peer attachment")

    def disconnect(self) -> None:
        """Retire only the routes and network of the verified stopped run."""
        if (
            self.network
            not in self.docker("network", "ls", "--format", "{{.Name}}").splitlines()
        ):
            return
        members = self._members()
        if not members <= self.active.keys():
            raise ValueError("refusing to detach an unknown peer")
        endpoints = {cid: self.active[cid].inspect()[self.network] for cid in members}
        for cid in members:
            self._routes(self.active[cid], endpoints[cid], action="check_detach")
        for cid in sorted(members):
            peer = self.active[cid]
            self._routes(peer, endpoints[cid], action="detach")
            self.docker("network", "disconnect", self.network, cid)
        if self._members():
            raise ValueError("refusing to remove occupied network")
        self.docker("network", "rm", self.network)
