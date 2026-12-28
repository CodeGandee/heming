"""Authenticated, run-scoped publication and retrieval of public worker assignments."""

from __future__ import annotations

import hashlib
import json
import math
import re
import threading
import time
from collections.abc import Callable
from dataclasses import asdict
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from heming.mgr.catalog import CATALOG_VERSION, command_catalog
from heming.mgr.deadline import DeadlineLedger
from heming.mgr.guidance_members import MemberGuidance
from heming.mgr.guidance_render import (
    available_topics,
    collaboration,
    render,
    render_python_env,
    render_python_list,
)
from heming.mgr.service_urls import checked_endpoint
from heming.mgr.state import RunState, StateError
from heming.mgr.storage import ManagerStore
from heming.plugins import PluginRegistry, get_registry
from heming.python_env import PythonBindings, PythonPair, inventory, observe
from heming.worker_guidance import (
    CATALOG_VERSION as DESCRIPTION_CATALOG,
)
from heming.worker_guidance import (
    GUIDANCE_SECRET as _SECRET,
)
from heming.worker_guidance import (
    GuidanceDocument,
    Task,
    channel_bindings,
    reminder_blocks,
    task_blocks,
)

type Row = dict[str, Any]
type Choice = tuple[PythonPair, str]

_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}")
_CORE_ORIGINS = frozenset({"git", "cccc", "jmap", "observer"})


def _digest(data: object) -> str:
    return hashlib.sha256(
        json.dumps(
            data, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode()
    ).hexdigest()


def _require(ok: object) -> None:
    if not ok:
        raise StateError(
            400,
            "invalid_guidance",
            "Check the public assignment, binding and control fields",
        )


def _text(value: object) -> bool:
    return (
        isinstance(value, str)
        and 0 < len(value.strip()) <= 240
        and value.isprintable()
        and not _SECRET.search(value)
        and "```" not in value
    )


def _items(value: object) -> bool:
    return isinstance(value, list) and len(value) <= 24 and all(_text(s) for s in value)


def _allowed_origins(registry: PluginRegistry) -> set[str]:
    allowed = set(_CORE_ORIGINS)
    allowed.update(registry.service_kinds())
    allowed.update(registry.service_name_kind_map())
    for topic in registry.facility_topics().values():
        allowed.update(topic.required_origins)
    return allowed


def _validate_member(row: Row, phase: str, registry: PluginRegistry) -> None:
    keys = {
        "workdir",
        "generation",
        "branch",
        "topics",
        "origins",
        "channels",
        "operator_replies",
        "reporting",
    }
    optional_keys = {
        "route_proofs",
        "peer_routes",
        "peer_directory",
        "persona",
        "extensions",
    }
    _require(isinstance(row, dict) and keys <= row.keys() <= keys | optional_keys)
    path = row["workdir"]
    _require(
        isinstance(path, str)
        and path.isprintable()
        and "```" not in path
        and Path(path).is_absolute()
        and ".." not in Path(path).parts
        and not _SECRET.search(path)
    )
    _require(_items(row["reporting"]) and type(row["operator_replies"]) is bool)
    generation = row["generation"]
    _require(generation is None if phase == "prepared" else _text(generation))

    topics_map = available_topics(registry)
    topics = row["topics"]
    _require(
        _items(topics)
        and len(set(topics)) == len(topics)
        and set(topics) <= topics_map.keys()
    )
    branch = row["branch"]
    if branch is not None:
        _require(
            _text(branch)
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]*", branch)
            and ".." not in branch
            and not branch.startswith(("heming-tests/", "refs/"))
        )
    plugin_topics = registry.facility_topics()
    needs_branch = "git" in topics or any(
        plugin_topics[t].requires_branch for t in topics if t in plugin_topics
    )
    _require(branch or not needs_branch)

    origins = row["origins"]
    allowed_origins = _allowed_origins(registry)
    _require(isinstance(origins, dict) and origins.keys() <= allowed_origins)
    for name, value in origins.items():
        _require(isinstance(value, str))
        checked_endpoint(value, "git" if name == "git" else "observer")
        url = urlsplit(value)
        _require(
            _text(
                value.replace("ssh://" + str(url.username) + "@", "ssh://", 1)
                if url.scheme == "ssh"
                else value
            )
        )
    proofs = row.get("route_proofs")
    if proofs is not None:
        _require(
            isinstance(proofs, dict)
            and proofs.keys() == origins.keys()
            and all(
                isinstance(h, str) and re.fullmatch("[a-f0-9]{64}", h)
                for h in proofs.values()
            )
        )
    required_origins = {"git"} if "git" in topics else set()
    for t in topics:
        if t in plugin_topics:
            required_origins.update(plugin_topics[t].required_origins)
    _require(required_origins <= origins.keys())

    channels = row["channels"]
    _require(
        isinstance(channels, dict)
        and channels.keys() <= {"cccc", "filesystem", "stalwart"}
    )
    _require(bool(channels) == ("communicate" in topics))
    for key, channel in (("cccc", "cccc"), ("jmap", "stalwart")):
        _require(key not in origins or channel in channels)
        if proofs is not None:
            _require((key in origins) == (channel in channels))
    for channel, contact in channels.items():
        fields = (
            {"group_id", "actor_generation", "instance", "gateway_incarnation"}
            if channel == "cccc"
            else {"address", "binding_id"}
        )
        _require(
            isinstance(contact, dict)
            and contact.keys() == fields
            and all(_text(v) for v in contact.values())
        )
    for plugin in registry.facilities():
        plugin.validate_member_fields(row, phase=phase)


def _prepared_member(member: Row) -> Row:
    """Compare immutable assignment fields independently of live contacts."""
    return {
        **member,
        "generation": None,
        "channels": {},
        "peer_routes": {},
        "topics": [topic for topic in member["topics"] if topic != "communicate"],
        **{
            field: {
                k: v
                for k, v in member.get(field, {}).items()
                if k not in {"cccc", "jmap"}
            }
            for field in ("origins", "route_proofs")
        },
    }


def _number(value: object) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value > 0
    )


def _control(data: Row, last: Row | None) -> None:
    _require(
        isinstance(data, dict) and data.keys() == {"desired", "deadline_utc", "epoch"}
    )
    epoch, desired, deadline = data["epoch"], data["desired"], data["deadline_utc"]
    _require(
        type(epoch) is int
        and epoch >= 0
        and desired in ("prepared", "active", "hold", "closed")
    )
    if desired == "prepared":
        _require(deadline is None and epoch == 0)
    else:
        _require(
            _number(deadline)
            and deadline < 253402300799
            and (desired == "closed" or epoch % 2 == int(desired == "hold"))
        )
    if (
        last
        and last != data
        and (
            last["desired"] == "closed"
            or (last["deadline_utc"] is not None and last["deadline_utc"] != deadline)
            or not (last["epoch"] <= epoch <= last["epoch"] + 1)
        )
    ):
        raise StateError(
            409, "stale_control", "Verify the original control epoch and cutoff"
        )


def _workflow(data: Row, roster: set[str], registration: str | None) -> None:
    """Check fleet provenance and roster before committing a publication."""
    plan = data["workflow"]
    required_plan = {
        "fleet_id",
        "run_id",
        "registration",
        "resource_revision",
        "agents",
        "teams",
        "task",
    }
    optional_plan = {"handoffs", "communication_topology", "extensions"}
    _require(
        isinstance(plan, dict)
        and required_plan <= plan.keys() <= required_plan | optional_plan
        and data["assignment_revision"] == _digest(plan)
        and plan["resource_revision"] == data["revision"]
        and plan["run_id"] == data["run_id"]
        and _text(plan["registration"])
        and (registration is None or plan["registration"] == registration)
        and plan["fleet_id"] == data["python_bindings"]["fleet_id"]
        and not _SECRET.search(json.dumps(plan))
    )
    public = data["task"]
    seed = (
        plan["task"].get("guidance_sha256") if isinstance(plan["task"], dict) else None
    )
    _require(isinstance(seed, str) and re.fullmatch("[a-f0-9]{64}", seed))
    expected: dict[str, Any] = {
        "guidance_sha256": seed,
        "task_id": public["task_id"],
    }
    if "kind" in plan["task"]:
        expected["kind"] = plan["task"]["kind"]
    _require(plan["task"] == expected and _digest(expected) == public["digest"])

    agents = plan["agents"]
    teams = plan["teams"]
    rules = plan.get("handoffs", [])
    _require(
        isinstance(agents, dict)
        and agents.keys() == roster
        and isinstance(teams, dict)
        and isinstance(rules, list)
    )
    agent_fields = {
        "team",
        "role",
        "class",
        "execution",
        "houmao_profile",
        "git_branch",
        "workdir",
    }
    optional_agent = {"python_environment", "persona"}
    for aid, row in agents.items():
        member = data["members"][aid]
        _require(
            isinstance(row, dict)
            and agent_fields <= row.keys() <= agent_fields | optional_agent
            and all(_text(row[k]) for k in agent_fields)
            and (
                row.get("python_environment") is None
                or _text(row["python_environment"])
            )
            and row["git_branch"] == member["branch"]
            and row["workdir"] == f"agents/{aid}"
            and Path(member["workdir"]).parts[-2:] == ("agents", aid)
        )
    _require(len({row["houmao_profile"] for row in agents.values()}) == len(agents))
    assigned: set[str] = set()
    for team_id, team in teams.items():
        _require(
            _ID.fullmatch(team_id)
            and isinstance(team, dict)
            and {"definition", "roles"}
            <= team.keys()
            <= {"definition", "roles", "charter"}
            and _text(team["definition"])
            and isinstance(team["roles"], dict)
            and team["roles"]
        )
        for role, names in team["roles"].items():
            _require(_ID.fullmatch(role) and isinstance(names, list) and names)
            for aid in names:
                _require(aid in roster and aid not in assigned)
                assigned.add(aid)
                _require(agents[aid]["team"] == team_id and agents[aid]["role"] == role)
    required = {"from", "to", "event", "channel"}
    optional = {"when", "message_schema"}
    for rule in rules:
        _require(
            isinstance(rule, dict)
            and required <= rule.keys() <= required | optional
            and rule["from"] in roster
            and rule["to"] in roster
            and rule["channel"] in ("chat", "email")
            and _text(rule["event"])
            and all(
                rule.get(key) is None
                or (isinstance(rule[key], str) and rule[key].strip())
                for key in optional
            )
        )
    sessions = data["native_sessions"]
    _require(
        assigned == roster
        and isinstance(sessions, dict)
        and sessions.keys() == data["native_ids"].keys()
        and all(_text(sid) for sid in sessions.values())
        and len(set(sessions.values())) == len(sessions)
    )


def _validate(
    data: Row,
    roster: set[str],
    registry: PluginRegistry,
    registration: str | None = None,
) -> GuidanceDocument:
    keys = {
        "version",
        "run_id",
        "revision",
        "phase",
        "task",
        "guidance",
        "description_catalog",
        "catalog",
        "members",
        "control",
    }
    python_fields = {"python_bindings", "python_evidence", "native_ids"}
    private = {"workflow", "assignment_revision", "native_sessions"}
    if registration is not None:
        _require(data.get("control_files") is True)
    if private.intersection(data) or registration is not None:
        keys.update(private | python_fields)
    _require(
        keys <= data.keys() <= keys | {"control_files", "provider"} | python_fields
    )
    _require(
        type(data["version"]) is int
        and data["version"] == 2
        and type(data["description_catalog"]) is int
        and data["description_catalog"] == DESCRIPTION_CATALOG
        and _text(data["revision"])
    )
    _require(
        type(data.get("control_files", False)) is bool
        and type(data.get("provider", False)) is bool
    )
    _require(data["phase"] in ("prepared", "attached"))
    _require(data["phase"] == "attached" or data["control"]["desired"] == "prepared")
    expected_catalog_digest = _digest(command_catalog(registry))
    _require(_digest(data["catalog"]) == expected_catalog_digest)
    task = data["task"]
    document = GuidanceDocument.from_wire(data["guidance"])
    _require(
        document.by_instance.keys() <= roster
        and not _SECRET.search(json.dumps(data["guidance"]))
    )
    base = {"task_id", "objectives", "digest", "reporting"}
    optional_task = {"kind", "criteria", "extensions"}
    _require(isinstance(task, dict) and base <= task.keys() <= base | optional_task)
    _require(
        _text(task["task_id"])
        and task["objectives"] == document.task.objectives
        and _items(task["reporting"])
        and re.fullmatch("[a-f0-9]{64}", task["digest"])
    )
    if "criteria" in task:
        _require(_items(task["criteria"]) and task["criteria"])
    _require(
        isinstance(data["members"], dict)
        and roster
        and data["members"].keys() == roster
    )
    attached: set[str] = set()
    for aid, member in data["members"].items():
        _require(_ID.fullmatch(aid) and aid.casefold() not in {"admin-operator", "all"})
        if (
            data["phase"] == "attached"
            and "native_ids" in data
            and isinstance(member, dict)
            and member.get("generation") is None
        ):
            _validate_member(member, "prepared", registry.for_member(aid))
            _require(not member["channels"] and not member.get("peer_routes"))
        else:
            _validate_member(member, data["phase"], registry.for_member(aid))
            if data["phase"] == "attached":
                attached.add(aid)
    _require(data["phase"] != "attached" or attached)
    for aid, member in data["members"].items():
        routes = member.get("peer_routes", {})
        _require(
            isinstance(routes, dict)
            and routes.keys() <= member["channels"].keys()
            and (not routes or data["phase"] == "attached")
        )
        for channel, contacts in routes.items():
            _require(isinstance(contacts, dict) and contacts.keys() <= roster - {aid})
            for peer, target in contacts.items():
                other = data["members"][peer]["channels"].get(channel)
                _require(
                    other
                    and peer.casefold() not in {"admin-operator", "all"}
                    and _text(target)
                )
                current = member["channels"][channel]
                if channel == "cccc":
                    _require(target == peer)
                else:
                    _require(
                        re.fullmatch(r"[\w.+-]+@[\w.-]+", target)
                        and target.casefold() != current["address"].casefold()
                    )
            _require(len(set(contacts.values())) == len(contacts))
    if data.get("control_files") or python_fields.intersection(data):
        _require(python_fields <= data.keys())
        bindings = PythonBindings.model_validate(data["python_bindings"])
        for project in bindings.projects.values():
            _require(project.run_id in (None, data["run_id"]))
            path = str(project.manifest)
            _require(
                path.isprintable() and "```" not in path and not _SECRET.search(path)
            )
        evidence = data["python_evidence"]
        native = data["native_ids"]
        _require(
            bindings.overrides.keys() <= roster
            and isinstance(evidence, dict)
            and evidence.keys() == bindings.projects.keys()
            and all(isinstance(item, dict) and item for item in evidence.values())
            and isinstance(native, dict)
            and native.keys() == attached
            and all(
                _text(i) and "/" not in i and i not in (".", "..")
                for i in native.values()
            )
            and len(set(native.values())) == len(native)
        )
    if "workflow" in data:
        _workflow(data, roster, registration)
    return document


class Guidance:
    """Publish complete revisions and serve single-member projections.

    Parameters
    ----------
    store
        The service's exclusive SQL store.
    state
        The service's resource/slot scheduler.
    run_dir
        Host directory for controller projections.
    clock
        Wall clock used for current controls and freshness.
    supervision
        Optional callback returning supervision health.
    registry
        Optional plugin registry override.
    """

    def __init__(
        self,
        store: ManagerStore,
        state: RunState,
        run_dir: Path,
        *,
        clock: Callable[[], float] = time.time,
        supervision: Callable[[], Row] | None = None,
        registry: PluginRegistry | None = None,
    ) -> None:
        self.store = store
        self.state = state
        self.registry = registry or get_registry()
        self.settings = state.config.host_binding or {}
        self.supervision = supervision
        if supervision is None and self.settings.get("supervision_file"):
            self.supervision = self._supervision_file
        self.search_status: Callable[[], dict[str, str | None]] = dict
        self.search_available: Callable[[], bool] = lambda: False
        self.root = Path(self.settings.get("control_root", run_dir))
        self.clock = clock
        self._lock = threading.RLock()
        self.deadlines = DeadlineLedger(self)
        self.members = MemberGuidance(self)
        self._verified = False

    def _read(self) -> Row | None:
        return self.store.documents("guidance").get("active")

    def inspect(self) -> Row:
        """Inspect only publication identities and current control metadata."""
        with self._lock:
            data = self._read()
            if not data:
                return {
                    "phase": "empty",
                    "run_id": self.store.run_id,
                    "binding_digest": None,
                    "verified": False,
                }
            return {
                **{
                    k: data[k]
                    for k in (
                        "phase",
                        "revision",
                        "run_id",
                        "binding_digest",
                        "task_revision",
                        "control",
                    )
                },
                **(
                    {"assignment_revision": data["assignment_revision"]}
                    if "workflow" in data
                    else {}
                ),
                "members": {
                    aid: row["generation"] for aid, row in data["members"].items()
                },
                "guidance_revisions": self.members.revisions(data),
                "description_catalog": data["description_catalog"],
                "verified": self._verified,
            }

    def readiness(self, payload: Row | None = None) -> Row:
        """Read or publish the private startup observation for this attachment."""
        from heming.lifecycle import Readiness

        with self._lock:
            previous = self.store.documents("readiness").get("active")
            raw = previous if payload is None else payload
            if raw is None:
                raise StateError(404, "no_readiness")
            try:
                ready = Readiness.model_validate(raw)
                report = ready.model_dump(mode="json")
                if _SECRET.search(json.dumps(report)):
                    raise ValueError
            except ValueError:
                raise StateError(400, "invalid_readiness") from None

            current = self._read()
            scope = ready.scope
            if (
                not self._verified
                or not current
                or current["phase"] != "attached"
                or scope.run_id != self.store.run_id
                or scope.revision != current["revision"]
                or scope.registration_id
                != self.settings.get("registration", scope.registration_id)
                or scope.generation != self.settings.get("generation", scope.generation)
                or ready.binding_digest != current["binding_digest"]
            ):
                raise StateError(409, "stale_readiness")
            members = current["members"]
            native = current.get("native_ids", {})
            if (
                ready.sessions.keys() | ready.issues.keys() != members.keys()
                or ("native_ids" in current and ready.sessions.keys() != native.keys())
                or len({s.native_session_id for s in ready.sessions.values()})
                != len(ready.sessions)
                or any(
                    session.generation != members[aid]["generation"]
                    or session.native_id != native.get(aid, aid)
                    for aid, session in ready.sessions.items()
                )
            ):
                raise StateError(409, "stale_readiness_member")
            if payload is None or previous == report:
                return report
            if previous:
                old = Readiness.model_validate(previous)
                if old.scope.generation == scope.generation and (
                    old.scope != scope
                    or old.observed_at >= ready.observed_at
                    or any(
                        old.sessions[aid].generation == session.generation
                        and old.sessions[aid] != session
                        for aid, session in ready.sessions.items()
                        if aid in old.sessions
                    )
                ):
                    raise StateError(409, "conflicting_readiness")
            self.store.put_documents(
                {("readiness", "active"): report},
                "readiness_published",
                generation=scope.generation,
                binding_digest=ready.binding_digest,
                session_count=len(ready.sessions),
            )
            return report

    def publish(self, payload: Row, *, actor: str = "operator") -> Row:
        """Compare the predecessor and atomically commit a publication or control."""
        with self._lock:
            if payload.get("run_id") != self.store.run_id:
                raise StateError(409, "run_mismatch")
            old = self._read()
            data = dict(payload)
            predecessor = data.pop("previous_digest", None)
            if data.keys() == {"run_id", "unavailable"}:
                if (
                    not old
                    or old["phase"] == "retired"
                    or old["binding_digest"] != predecessor
                ):
                    raise StateError(409, "stale_predecessor")
                affected = data["unavailable"]
                allowed_origins = _allowed_origins(self.registry)
                _require(
                    isinstance(affected, list)
                    and bool(affected)
                    and all(
                        isinstance(k, str) and k in allowed_origins for k in affected
                    )
                )
                failures = self.store.documents("route_status").get("active", {})
                previous = (
                    failures.get("unavailable", [])
                    if failures.get("digest") == predecessor
                    else []
                )
                failure = {
                    "digest": predecessor,
                    "unavailable": sorted(set(previous + affected)),
                }
                if failure != failures:
                    self.store.put_documents(
                        {("route_status", "active"): failure},
                        "route_unavailable",
                        binding_digest=predecessor,
                    )
                return self.inspect()
            control_only = data.keys() == {"run_id", "control"}
            retire = data.keys() == {"run_id", "phase"} and data["phase"] == "retired"
            if control_only or retire:
                if old is None:
                    raise StateError(409, "guidance_unbound")
                data = {**old, **data}
                data.pop("binding_digest")
                data.pop("task_revision")
            try:
                _control(data["control"], old["control"] if old else None)
                document: GuidanceDocument | None = None
                if not retire:
                    document = _validate(
                        data,
                        set(self.state.config.agent_tokens),
                        self.registry,
                        self.settings.get("registration"),
                    )
                task_revision = _digest(data["task"])
                binding = _digest({k: v for k, v in data.items() if k != "control"})
            except StateError:
                raise
            except (ValueError, TypeError, KeyError, OverflowError):
                raise StateError(400, "invalid_guidance") from None
            data.update(binding_digest=binding, task_revision=task_revision)
            if old and (
                task_revision != old["task_revision"]
                or data.get("guidance") != old.get("guidance")
                or data.get("description_catalog") != old.get("description_catalog")
                or data["revision"] != old["revision"]
                or data.get("assignment_revision") != old.get("assignment_revision")
                or data.get("python_bindings") != old.get("python_bindings")
                or data.get("python_evidence") != old.get("python_evidence")
                or (old["phase"] == "retired" and not retire)
                or (old["phase"] == "attached" and data["phase"] == "prepared")
            ):
                raise StateError(409, "guidance_conflict")
            if (
                control_only
                and not self._verified
                and data["control"]["desired"] != "closed"
            ):
                raise StateError(409, "reverify_bindings")
            if old and control_only and predecessor != old["binding_digest"]:
                raise StateError(409, "stale_predecessor")
            if old and not retire and old["phase"] == "attached":
                for aid, member in old["members"].items():
                    if "route_proofs" in member:
                        replacement = data["members"][aid]
                        if (member["generation"] is None) != (
                            replacement["generation"] is None
                        ):
                            if (
                                old["control"]["desired"] != "prepared"
                                or data["control"]["desired"] != "prepared"
                                or _prepared_member(member)
                                != _prepared_member(replacement)
                            ):
                                raise StateError(409, "resource_mismatch")
                            continue
                        if (
                            member["channels"] != replacement["channels"]
                            or member["generation"] != replacement["generation"]
                        ) and (
                            data["control"] != old["control"]
                            or data["control"]["desired"] not in {"prepared", "hold"}
                        ):
                            raise StateError(409, "recovery_requires_hold")
                        if (
                            member["route_proofs"] != replacement.get("route_proofs")
                            or member["branch"] != replacement["branch"]
                            or channel_bindings(member["channels"])
                            != channel_bindings(replacement["channels"])
                        ):
                            raise StateError(409, "resource_mismatch")
            restore = not (control_only or retire) and self.store.documents(
                "route_status"
            ).get("active", {}).get("unavailable")
            if old != data or restore:
                if predecessor != (old["binding_digest"] if old else None):
                    raise StateError(409, "stale_predecessor")
                records = {("guidance", "active"): data}
                if old is None and document is not None:
                    records.update(self.members.seed(data, document, actor))
                if data["phase"] == "attached" and not control_only:
                    known = self.store.documents("native_generation")
                    latest = {v["worker"]: k for k, v in known.items()}
                    for aid, attached in data["members"].items():
                        generation = attached["generation"]
                        if generation is None:
                            continue
                        key = _digest([aid, generation])
                        identity = {
                            "worker": aid,
                            "session": data.get("native_sessions", {}).get(aid),
                            "native_id": data.get("native_ids", {}).get(aid),
                        }
                        if key in known and (
                            known[key] != identity or latest[aid] != key
                        ):
                            raise StateError(409, "stale_generation")
                        if key not in known:
                            records[("native_generation", key)] = identity
                if restore:
                    records[("route_status", "active")] = {
                        "digest": binding,
                        "unavailable": [],
                    }
                if not old or old["binding_digest"] != binding:
                    records[("publication", binding)] = data
                self.store.put_documents(
                    records,
                    "guidance_published",
                    binding_digest=binding,
                    task_revision=task_revision,
                    epoch=data["control"]["epoch"],
                    phase=data["phase"],
                    desired=data["control"]["desired"],
                )
            self._verified = not retire
            return self.inspect()

    def _selection(
        self, bindings: PythonBindings, aid: str, *, reset: bool = False
    ) -> Choice:
        if not reset:
            saved = self.store.documents("python_preference").get(aid, {}).get("pair")
            if saved is not None:
                return PythonPair.model_validate(saved), "worker"
        source = "instance" if aid in bindings.overrides else "run"
        return bindings.selection(aid), source

    def python_env(
        self, aid: str, native_id: str, method: str, body: Row, *, listing: bool
    ) -> Row:
        """Observe or change one attached worker's advisory Python selection."""
        with self._lock:
            data = self._read()
            if (
                not self._verified
                or not data
                or data["phase"] != "attached"
                or data.get("native_ids", {}).get(aid) != native_id
            ):
                raise StateError(403, "inactive_binding")
            bindings = PythonBindings.model_validate(
                data["python_bindings"]
            ).for_member(aid)
            prior = self._selection(bindings, aid)
            if method == "PUT":
                try:
                    pair = PythonPair.model_validate(body)
                except ValueError:
                    raise StateError(400, "invalid_python_selection") from None
                if pair.project not in bindings.projects:
                    raise StateError(400, "invalid_python_selection")
                source = "worker"
            else:
                if body:
                    raise StateError(400, "invalid_scope")
                pair, source = (
                    self._selection(bindings, aid, reset=True)
                    if method == "DELETE"
                    else prior
                )

        result: Row = {
            "run_id": data["run_id"],
            "agent_id": aid,
            "houmao_agent_id": native_id,
            "generation": data["members"][aid]["generation"],
        }
        if listing:
            entries = inventory(bindings)
            result.update(environments=entries, markdown=render_python_list(entries))
        else:
            result.update(observe(bindings, pair), source=source)
            if method == "PUT" and not result["available"]:
                raise StateError(
                    409,
                    "python_env_unavailable",
                    "List available environments before selecting",
                )
            result["markdown"] = render_python_env(result)

        with self._lock:
            if not self._verified or self._read() != data:
                raise StateError(409, "guidance_changed")
            current = self._selection(bindings, aid)
            if current != prior and current != (pair, source):
                raise StateError(409, "python_selection_changed")
            if method in ("PUT", "DELETE") and current != (pair, source):
                self.store.put_documents(
                    {
                        ("python_preference", aid): {
                            "pair": pair.model_dump() if source == "worker" else None
                        }
                    },
                    "python_selection_changed",
                    agent_id=aid,
                    houmao_agent_id=native_id,
                    generation=result["generation"],
                    previous={**current[0].model_dump(), "source": current[1]},
                    selected={**pair.model_dump(), "source": source},
                )
        return result

    def _current(self, data: Row, aid: str) -> str:
        control = data["control"]
        if not self._verified:
            return "unknown"
        if restriction := self.deadlines.restriction():
            return restriction
        if data.get("control_files"):
            path = self.root / "worker-control" / f"{aid}.json"
            try:
                view = json.loads(path.read_bytes())
                if (
                    path.resolve() != path
                    or view["run_id"] != data["run_id"]
                    or view["agent_id"] != aid
                    or view.get("desired") != control["desired"]
                    or view.get("epoch") != control["epoch"]
                    or (
                        view.get("deadline_utc") != control["deadline_utc"]
                        and not self.deadlines.previous(view.get("deadline_utc"))
                    )
                ):
                    return "unknown"
            except (OSError, KeyError, TypeError, ValueError):
                return "unknown"
        if (
            control["deadline_utc"] is not None
            and self.clock() >= control["deadline_utc"]
        ):
            return "closed"
        if self.state.lifecycle in ("draining", "stopped"):
            return "closed"
        if self.state.lifecycle == "paused":
            return "hold"
        return str(control["desired"])

    def _supervision_file(self) -> Row:
        try:
            path = Path(self.settings["supervision_file"])
            data = json.loads(path.read_bytes())
            if (
                path.resolve() == path
                and data["registration"] == self.settings["registration"]
                and data["generation"] == self.settings["generation"]
                and 0 <= self.clock() - data["observed_at"] < 5
            ):
                return dict(data)
        except (OSError, ValueError, KeyError, TypeError):
            pass
        return {"healthy": False}

    def operation_member(self, aid: str) -> str:
        """Require a verified, attached worker for operations and receipt access."""
        with self._lock:
            if aid not in self.state.config.agent_tokens:
                raise StateError(403, "inactive_binding")
            return str(self.authorize_web(aid, False))

    def operation_window(self, aid: str) -> tuple[str, float]:
        """Require active authoring and reject the preflight-only window."""
        with self._lock:
            self.operation_member(aid)
            data = self._read()
            if not data or self._discovery_phase(data, aid) != "active":
                raise StateError(409, "authoring_closed")
            window, _, deadline = self.authorize_worker(aid)
            return window, deadline

    def authorize_worker(self, aid: str) -> tuple[str, int, float]:
        """Resolve a worker authorization window from the verified binding."""
        with self._lock:
            health = self.supervision() if self.supervision else {}
            cutoff = health.get("cutoff")
            if (
                self.state.lifecycle != "active"
                or aid not in self.state.config.agent_tokens
                or health.get("healthy") is not True
                or cutoff is None
                or type(cutoff) not in (int, float)
                or not math.isfinite(cutoff)
                or self.clock() >= cutoff
            ):
                raise StateError(409, "authoring_closed", "No verified worker window")
            data = self._read()
            epoch = 0
            member = None
            if data and data["phase"] == "retired":
                raise StateError(403, "inactive_binding")
            if data and data["phase"] == "attached":
                if not self._verified:
                    raise StateError(503, "reverify_bindings")
                if (
                    aid not in data["members"]
                    or data["members"][aid]["generation"] is None
                ):
                    raise StateError(403, "inactive_binding")
                member = data["members"][aid]["generation"]
                current = self._current(data, aid)
                epoch = data["control"]["epoch"]
            else:
                current = "prepared"
            if current == "active" and data and health.get("authoring") is True:
                cutoff = min(cutoff, data["control"]["deadline_utc"])
            elif current != "prepared" or health.get("preflight") is not True:
                raise StateError(
                    409,
                    "authoring_closed",
                    "Worker control is held, closed or unverified",
                )
            return (
                _digest(
                    [
                        health["generation"],
                        health.get("cohort"),
                        aid,
                        member,
                        current,
                        epoch,
                        cutoff if current == "prepared" else None,
                    ]
                ),
                epoch,
                float(cutoff),
            )

    def authorize_web(self, aid: str, outbound: bool) -> str | None:
        """Check the token's attached assignment and current dispatch window."""
        with self._lock:
            data = self._read()
            if (
                not data
                or not self._verified
                or data["phase"] != "attached"
                or aid not in data["members"]
                or data["members"][aid]["generation"] is None
            ):
                raise StateError(403, "inactive_binding")
            if outbound:
                current = self._current(data, aid)
                allowed = current == "active"
                if self.supervision:
                    health = self.supervision()
                    cutoff = health.get("cutoff")
                    allowed = bool(
                        health.get("healthy")
                        and isinstance(cutoff, (float, int))
                        and self.clock() < cutoff
                        and (
                            (allowed and health.get("authoring"))
                            or (current == "prepared" and health.get("preflight"))
                        )
                    )
                if not allowed:
                    raise StateError(
                        409,
                        "authoring_closed",
                        "Web search requires authorized work or preflight",
                    )
            return str(data["members"][aid]["generation"])

    def _discovery_phase(self, data: Row, aid: str) -> str:
        phase = self._current(data, aid)
        if phase == "active" and self.supervision is not None:
            health = self.supervision()
            if (
                health.get("healthy") is not True
                or health.get("authoring") is not True
                or not _number(health.get("cutoff"))
                or self.clock() >= health["cutoff"]
            ):
                return "unknown"
        return phase

    def _view(self, data: Row, aid: str, topic: str, revision: int) -> Row:
        return {
            "run_id": data["run_id"],
            "agent_id": aid,
            "revision": data["revision"],
            "task_revision": data["task_revision"],
            "assignment_revision": data.get(
                "assignment_revision", data["task_revision"]
            ),
            "binding_digest": data["binding_digest"],
            "generation": data["members"][aid]["generation"],
            "guidance_revision": revision,
            "epoch": data["control"]["epoch"],
            "observed_at": self.clock(),
            "topic": topic,
            "catalog_version": CATALOG_VERSION,
            "description_catalog": DESCRIPTION_CATALOG,
            "deadline": self.deadlines.view(worker=aid),
            "phase": self._discovery_phase(data, aid),
        }

    def query(
        self, aid: str, topic: str, body: Row, *, generation: str | None = None
    ) -> Row:
        """Read a scoped view for core or ``FacilityPlugin`` topics."""
        expected_catalog_digest = _digest(command_catalog(self.registry))
        with self._lock:
            data = self._read()
            if not data:
                raise StateError(404, "no_assignment", "No assignment is published")
            if data["phase"] == "retired" or aid not in data["members"]:
                raise StateError(403, "inactive_binding")
            if (
                _digest(data.get("catalog")) != expected_catalog_digest
                or data.get("description_catalog") != DESCRIPTION_CATALOG
                or data.get("version") != 2
            ):
                raise StateError(
                    409, "stale_catalog", "Republish matching manager commands"
                )
            member = data["members"][aid]
            if (
                (data["phase"] == "attached" and member["generation"] is None)
                or (generation is not None and generation != member["generation"])
                or (
                    self.state.config.host_binding
                    and generation != member["generation"]
                )
            ):
                raise StateError(403, "inactive_binding")
            revision = self.members.revision(aid)
            if topic == "reminders":
                if body:
                    raise StateError(400, "invalid_observations")
                view = self._view(data, aid, topic, revision)
                view["blocks"] = []
                if view["phase"] == "active":
                    record = self.members.read(aid, revision)
                    view["blocks"] = reminder_blocks(Task.from_wire(record["task"]))
                return view
            if topic == "research" and not self.state.config.websearch.enabled:
                raise StateError(404, "unknown_topic")
            if topic not in ("task", "topics") and topic not in member["topics"]:
                raise StateError(
                    404,
                    "unknown_topic",
                    "List available topics with heming-run-mgr agent how",
                )
            plugin_topics = self.registry.for_member(aid).facility_topics()
            if body and topic not in plugin_topics:
                raise StateError(400, "invalid_observations")
            route_state = self.store.documents("route_status").get("active", {})
            affected: set[str] = set()
            if route_state.get("digest") == data["binding_digest"]:
                affected = set(route_state["unavailable"]).intersection(
                    member["origins"]
                )
                depends = {"git": {"git"}}
                if topic in plugin_topics:
                    depends[topic] = set(plugin_topics[topic].required_origins)
                if affected.intersection(depends.get(topic, set())):
                    raise StateError(
                        409,
                        "route_unavailable",
                        "The operator must verify the service route again",
                    )
            if (
                topic in {"communicate", "task"}
                and member["channels"]
                and data.get("control_files")
            ):
                path = self.root / "worker-control" / f"operator-{aid}.json"
                try:
                    contact = json.loads(path.read_bytes())
                    expected = {
                        "run_id": self.store.run_id,
                        "revision": data["revision"],
                        "agent_id": aid,
                        "generation": member["generation"],
                        "operator": "admin-operator",
                        "operator_replies": member["operator_replies"],
                        "channels": member["channels"],
                    }
                    if path.resolve() != path or contact != expected:
                        raise ValueError
                except (OSError, ValueError):
                    if topic == "communicate":
                        raise StateError(
                            409,
                            "contact_unavailable",
                            "Refresh operator contacts before reporting",
                        ) from None
                    affected.update({"cccc", "jmap", "filesystem"})
            before = self._discovery_phase(data, aid)
            bindings = (
                PythonBindings.model_validate(data["python_bindings"]).for_member(aid)
                if "python_bindings" in data and topic not in ("topics", "research")
                else None
            )
            choice = self._selection(bindings, aid) if bindings else None

        python_env = observe(bindings, choice[0]) if bindings and choice else None
        status_view = self.state.get_status()
        available = topic == "research" and self.search_available()

        with self._lock:
            view = self._view(data, aid, topic, revision)
            if (
                self._read() != data
                or self.members.revision(aid) != revision
                or view["phase"] != before
                or (bindings and self._selection(bindings, aid) != choice)
            ):
                raise StateError(
                    409,
                    "guidance_changed",
                    "Refresh the assignment and current worker environment",
                )
            if self.store.documents("route_status").get("active", {}) != route_state:
                raise StateError(409, "stale_binding")
            summary = collaboration(data, aid, before, affected)
            search = self.search_status() if topic == "research" else None
            limits = None
            if search is not None:
                policy = self.state.config.websearch
                usage = self.store.document("websearch", "usage") or {}
                limits = {
                    "request_limit": policy.request_limit,
                    "used": usage.get("count", 0),
                    "default_rpm": policy.default_rpm,
                    "providers": {name: policy.limit(name) for name in search},
                    "retained_results": available
                    and data["phase"] == "attached"
                    and self._verified,
                }
            if topic == "topics" and not self.state.config.websearch.enabled:
                member = {
                    **member,
                    "topics": [key for key in member["topics"] if key != "research"],
                }
                data = {**data, "members": {**data["members"], aid: member}}
            live = render(
                data,
                aid,
                topic,
                body,
                before,
                status_view,
                self.root,
                view["observed_at"],
                search,
                python_env,
                summary=summary,
                deadline_view=view["deadline"],
                search_limits=limits,
                observer_available=(
                    route_state.get("digest") != data["binding_digest"]
                    or "observer" not in route_state["unavailable"]
                ),
                registry=self.registry.for_member(aid),
            )
            if topic == "task":
                record = self.members.read(aid, revision)
                live["blocks"] = (
                    task_blocks(Task.from_wire(record["task"])) + live["blocks"]
                )
                view["collaboration"] = asdict(summary)
            return {**view, **live}
