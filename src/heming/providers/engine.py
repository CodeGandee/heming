"""Scoped orchestration over native provider observations and durable intent."""

from __future__ import annotations

import json
import os
from contextlib import nullcontext, suppress

from pydantic import ValidationError

from heming.plugins import using_registry
from heming.support import (
    BUILTIN_SUPPORT_SERVICES,
    Agent,
    Failure,
    Receipt,
    Request,
    Resource,
    configured_services,
    postgres_dependent_services,
    resolve_service_plugin,
    revision_for,
    support_ports,
)
from heming.support_installation import ENV_PREFIX, LOGS

from . import (
    activation,
    chat,
    database,
    exports,
    forgejo,
    git,
    mail,
    observer,
    operator,
    prepared,
)
from .session import (
    Blocked,
    Json,
    Missing,
    Paths,
    Session,
    journal,
    private_write,
    require,
)


def _select(request: Request, scope: str) -> list[Agent]:
    if scope == "run":
        return request.agents
    kind, _, name = scope.partition(":")
    if kind == "service":
        pg_dependents = postgres_dependent_services()
        require(
            name in request.services
            or name == "postgres"
            and any(
                k in pg_dependents and v.mode == "provision"
                for k, v in request.services.items()
            ),
            "unknown_service",
        )
        return []
    require(kind == "agent", "unknown_scope")
    selected = [a for a in request.agents if a.agent_id == name]
    require(selected, "unknown_scope")
    return selected


def _extension_services(s: Session) -> list[str]:
    return [name for name in sorted(s.services) if name not in BUILTIN_SUPPORT_SERVICES]


def _check_services(s: Session) -> None:
    request = s.request
    pg_dependents = postgres_dependent_services()
    configured = set(configured_services())
    selected = (
        s.receipt.scope.removeprefix("service:")
        if s.receipt.scope.startswith("service:")
        else None
    )
    require(
        not selected
        or selected in s.services
        or selected == "postgres"
        and "postgres" not in request.services
        and any(
            k in s.services and request.services[k].mode == "provision"
            for k in pg_dependents
        ),
        "unknown_service",
    )
    names = [selected] if selected else [k for k in request.services if k in s.services]
    if (
        not selected
        and "postgres" not in request.services
        and any(
            k in pg_dependents and request.services[k].mode == "provision"
            for k in names
        )
    ):
        names.insert(0, "postgres")
    for name in names:
        s.service = name
        s.step = "service"
        spec = request.services.get(name)
        if spec and spec.mode == "attach":
            require(s.command not in {"restart", "logs"}, "external_ownership")
            s.note("service", spec.native_id, owner=spec.owner)
            continue
        if spec and name not in BUILTIN_SUPPORT_SERVICES:
            plugin = resolve_service_plugin(name, spec.kind)
            if plugin is not None and plugin.spec.internal_port is None:
                require(s.command not in {"restart", "logs"}, "run_local_service")
                s.note("service", name)
                continue
        if s.command == "restart":
            require(name != "postgres", "database_restart_scope")
            activation.safe_to_change(s)
            s.wrote = True
            s.control("restart", name)
        if s.command == "logs":
            log = s.control("logs", name)["log_path"]
            require(log == str(LOGS / f"{name}.log"), "unsafe_log_path")
            if name == "postgres":
                s.receipt.resources.append(
                    Resource(
                        service=name,
                        key="logs",
                        native_id=log,
                        owner="run",
                        endpoint=None,
                    )
                )
            else:
                s.note("logs", log)
            continue
        status = s.control("status", name)["services"][name]
        healthy = status["status"] == "healthy"
        if name == "postgres":
            require(healthy, "database_unavailable")
            if selected:
                s.receipt.resources.append(
                    Resource(
                        service=name,
                        key="service",
                        owner="run",
                        endpoint=None,
                        native_id=name,
                    )
                )
            continue
        if name in configured:
            if selected and s.command in {"verify", "restart"}:
                require(
                    status.get("revision") == activation.revision(s),
                    "revision_mismatch",
                )
            elif status["status"] == "pending":
                if s.command in {"status", "list", "show"}:
                    s.receipt.resources.append(
                        Resource(
                            service=name,
                            key="service",
                            owner="run",
                            endpoint=request.services[name].endpoint,
                            native_id=name,
                            state="pending",
                        )
                    )
                    continue
                healthy = True
        require(healthy, "unhealthy_service")
        s.note("service", name)


def _base(
    s: Session,
    agents: list[Agent],
    files: dict[str, Json],
    *,
    inspect_only: bool = False,
) -> None:
    for name in (s.git, "cccc", "stalwart"):
        if name not in s.services:
            continue
        s.service = name
        if inspect_only and not s.existing:
            continue
        if name == "stalwart":
            members = [a for a in agents if a.mail == "stalwart"]
            if members:
                with suppress(Missing):
                    parent = mail.domain(s)
                    if s.existing:
                        identities = [mail._account(s, a.agent_id) for a in members] + [
                            mail._account(s, "admin-operator")
                        ]
                        require(
                            all(
                                len(
                                    {
                                        item[key].casefold()
                                        if key == "address"
                                        else item[key]
                                        for item in identities
                                    }
                                )
                                == len(identities)
                                for key in ("account_id", "address")
                            ),
                            "mail_identity",
                        )
                    for a in members:
                        with suppress(Missing):
                            files[a.agent_id].update(mail.enroll(s, a, parent))
                    with suppress(Missing):
                        mail.operator(s, parent)
            continue
        if name == "cccc":
            routes = {
                r.agent_id: r.namespace
                for r in s.request.operator_routes
                if r.channel == "cccc"
            }
            groups: set[str] = set()
            for namespace in dict.fromkeys(
                routes[a.agent_id] for a in agents if a.agent_id in routes
            ):
                with suppress(Missing):
                    gid = chat.group(s, namespace)
                    require(gid not in groups, "duplicate_chat_group")
                    groups.add(gid)
                    for a in agents:
                        if routes.get(a.agent_id) == namespace:
                            with suppress(Missing):
                                files[a.agent_id]["chat.json"] = chat.enroll(s, a, gid)
                    chat.operator(s, namespace, gid)
            continue
        if agents:
            repository = s.request.services[s.git].repository
            assert repository
            with suppress(Missing):
                repo = forgejo.repository(s, repository) if not s.existing else ""
                for a in agents:
                    with suppress(Missing):
                        files[a.agent_id].update(
                            git.enroll(s, a)
                            if s.existing
                            else forgejo.enroll(s, a, repo)
                        )


def _test_git(s: Session) -> Json:
    s.service = s.git
    if s.existing:
        return git.enroll(s, s.test_account)
    repo = forgejo.repository(s, s.test_account.agent_id)
    return forgejo.enroll(s, s.test_account, repo)


def _preflight(s: Session, agents: list[Agent]) -> None:
    # Never start creating managed resources before proving available ordinary access.
    if not agents:
        return
    for name in sorted(s.services):
        s.service = name
        spec = s.request.services[name]
        if name == "postgres":
            database.check(s)
        elif name == "cccc":
            s.step = "management_access"
            chat.preflight(s)
        elif name not in BUILTIN_SUPPORT_SERVICES:
            plugin = resolve_service_plugin(name, spec.kind)
            if plugin is not None:
                s.step = "management_access"
                plugin.preflight(s, agents)
            elif spec.mode == "attach" and not s.existing:
                raise Blocked("unsupported_management")
        elif spec.mode == "attach" and not s.existing:
            s.step = "management_access"
            if name == s.git:
                require(
                    forgejo._api(s, "/user").get("is_admin") is True,
                    "git_admin_permission",
                )
            elif name == "stalwart":
                mail.domain(s)
            elif name == "observer":
                require(
                    s.inputs(name).get("upstream") and spec.upstream_url,
                    "observer_upstream",
                )
                observer.preflight(s)
            else:
                raise Blocked("unsupported_management")
    files: dict[str, Json] = {a.agent_id: {} for a in agents}
    _base(s, agents, files, inspect_only=True)
    if (
        s.git in s.services
        and s.request.services[s.git].provisioning == "existing"
        and s.request.services[s.git].reference_endpoint
    ):
        _test_git(s)
        for member in [*agents, s.test_account]:
            git.mirror(s, member)
    if (
        "observer" in s.services
        and s.request.services["observer"].provisioning == "existing"
    ):
        s.service = "observer"
        observer.existing(s, agents, files)


def _retire(s: Session, agent: Agent) -> None:
    aid = agent.agent_id
    row = s.db.execute("SELECT status FROM retirement WHERE agent=?", (aid,)).fetchone()
    if row == ("retired",):
        return
    activation.safe_to_change(s)
    s.db.execute(
        "INSERT OR IGNORE INTO retirement VALUES (?,'pending',?)",
        (aid, s.request.revision),
    )
    s.wrote = True
    (s.paths.state / "prepared.json").unlink(missing_ok=True)
    for name in configured_services():
        if name in s.services and (name != "observer" or agent.observer):
            s.service = name
            if s.existing:
                s.detach("token/" + aid)
            else:
                activation.configure(s, [agent], {})
    for name in _extension_services(s):
        if name in configured_services():
            continue
        s.service = name
        plugin = resolve_service_plugin(name, s.request.services[name].kind)
        if plugin is not None:
            plugin.retire(s, agent)
        elif s.existing:
            s.detach("grant/" + aid)
    for name, adapter, key in (
        ("cccc", chat, "grant/"),
        ("stalwart", mail, "mailbox/"),
        (s.git, forgejo, "account/"),
    ):
        if name == "cccc" and not s.request.chat_enabled(agent):
            continue
        if name == "stalwart" and agent.mail != "stalwart":
            continue
        if name in s.services:
            s.service = name
            if s.existing and name != "cccc":
                s.detach(key + aid)
            else:
                adapter.retire(s, agent)
    if s.test_account_retired() and s.git in s.services:
        git_spec = s.request.services[s.git]
        if git_spec.reference_endpoint or s.request.extensions.get("reference_git"):
            s.service = s.git
            if s.existing:
                s.detach("account/" + s.test_account.agent_id)
            else:
                forgejo.retire(s, s.test_account)
            (s.paths.state / "git-handoff.json").unlink(missing_ok=True)
    exports.withdraw(s, agent)
    s.db.execute("UPDATE retirement SET status='retired' WHERE agent=?", (aid,))


def _reconcile_extensions(
    s: Session,
    agents: list[Agent],
    files: dict[str, Json],
    *,
    configured: set[str],
    activating: bool = False,
) -> None:
    for name in _extension_services(s):
        if not activating and name in configured:
            continue
        spec = s.request.services[name]
        plugin = resolve_service_plugin(name, spec.kind)
        if plugin is None:
            continue
        s.service = name
        if activating:
            plugin.verify(s, agents, files)
            plugin.export(s, agents, files)
        elif s.applying:
            plugin.reconcile(s, agents, files)
        else:
            plugin.verify(s, agents, files)
        if s.command == "export" and not s.receipt.pending:
            plugin.export(s, agents, files)


def _run(s: Session, agents: list[Agent]) -> None:
    from .task_grants import reconcile_task_grants

    s.receipt.prior_exports = exports.prior(s)
    _check_services(s)
    if s.command in {"doctor", "plan", "apply", "prepare", "activate"} and agents:
        probe = Session(s.request, s.paths, s.db, "doctor", Receipt())
        try:
            # Recheck protocol access on activation without traversing the whole
            # roster again. Keep full enrollment checks in explicit preparation.
            sample = agents
            if s.command == "activate":
                sample = agents[:1]
                for enabled in (
                    s.request.chat_enabled,
                    lambda a: a.mail == "stalwart",
                    lambda a: a.observer,
                ):
                    if not any(enabled(a) for a in sample):
                        sample.extend([a for a in agents if enabled(a)][:1])
                if "cccc" in s.services:
                    # Recheck every selected operator through its actual endpoint.
                    seen = {a.chat_group for a in sample}
                    for agent in agents:
                        if agent.chat_group not in seen and s.request.chat_enabled(
                            agent
                        ):
                            sample.append(agent)
                            seen.add(agent.chat_group)
            _preflight(probe, sample)
            s.chat_gateway = probe.chat_gateway
            if s.chat_gateway is not None:
                s.chat_gateway.session = s
        except Exception:
            s.service, s.step = probe.service, probe.step
            raise
    if s.command in ("doctor", "list", "restart", "logs") or s.receipt.scope.startswith(
        "service:"
    ):
        return
    if s.command == "retire":
        if s.receipt.scope == "run":
            reconcile_task_grants(s)
            for agent in agents:
                _retire(s, agent)
            operator.retire(s)
            for name in _extension_services(s):
                s.service = name
                plugin = resolve_service_plugin(name, s.request.services[name].kind)
                if plugin is not None:
                    plugin.retire(s, None)
            if "postgres" in s.services:
                database.retire(s)
            private_write(
                s.paths.state / "retired.json",
                json.dumps(
                    {
                        "registration_id": s.paths.registration_id,
                        "revision": s.request.revision,
                    }
                ).encode(),
            )
            return
        require(
            s.receipt.scope.startswith("agent:") and len(agents) == 1,
            "retirement_scope",
        )
        _retire(s, agents[0])
        return
    require(not s.withdrawn().intersection(s.receipt.agents), "agent_withdrawn")
    files: dict[str, Json] = {
        a.agent_id: {
            "peers.json": {
                "agent_id": a.agent_id,
                "peers": s.peers(a),
                "directory": [
                    entry.model_dump(mode="json", exclude_none=True)
                    for entry in s.peer_directory(a)
                ],
            }
        }
        for a in agents
    }
    private: Json = {}
    configured = set(configured_services())
    if s.command == "activate":
        skip = (
            {("postgres", "db-role"), ("postgres", "database")}
            if "postgres" in s.services
            else None
        )
        files, private = prepared.load(s, skip_resources=skip)
        if "postgres" in s.services:
            s.service = "postgres"
            database.provision(s)
        if "cccc" in s.services:
            chat.confirm(s, files)
        if "observer" in s.services:
            s.service = "observer"
            if not s.existing:
                # One aggregate binding read checks every model-token digest
                # without reissuing credentials or invoking the model.
                probe = Session(s.request, s.paths, s.db, "verify", Receipt())
                probe.service = s.service
                activation.configure(probe, [], {})
                require(not probe.receipt.pending, "pending_observer")
        _reconcile_extensions(s, agents, files, configured=configured, activating=True)
    elif agents:
        _base(s, agents, files)
        if "postgres" in s.services and not s.receipt.pending:
            s.service = "postgres"
            with suppress(Missing):
                database.provision(s)
        if "cccc" in s.services and not s.receipt.pending and s.applying:
            chat.confirm(s, files)
        if (
            s.git in s.services
            and len(agents) == len(s.request.agents)
            and (
                s.request.services[s.git].reference_endpoint
                or s.request.extensions.get("reference_git")
            )
        ):
            with suppress(Missing):
                private = _test_git(s)
                if s.command == "prepare" and not s.receipt.pending:
                    activation.publish_git(s, private)
        if not s.receipt.pending:
            for name in configured_services():
                if name in s.services:
                    s.service = name
                    activation.configure(s, agents, files)
            _reconcile_extensions(
                s, agents, files, configured=configured, activating=False
            )
    if not s.receipt.pending:
        reconcile_task_grants(s)
    if s.receipt.pending:
        if s.command not in {"plan", "status", "show"}:
            raise Blocked("missing_prerequisite", retryable=True)
    elif s.command == "prepare":
        prepared.stage(s, files, private)
    elif s.command in {"export", "activate"}:
        s.service = ""
        s.step = "export"
        s.receipt.export = exports.publish(s, agents, files)


def execute(command: str, scope: str, paths: Paths) -> Receipt:
    """Validate, inspect, and perform one administration request.

    Parameters
    ----------
    command
        Click action verb.
    scope
        Logical scope (``"run"``, ``"agent:<id>"``, ``"service:<name>"``, or
        ``"operator"``).
    paths
        Deployment layout for the selected registration.

    Returns
    -------
    Receipt
        Redacted outcome and any incomplete work.
    """
    return _perform(command, scope, paths)[0]


def deliver(command: str, payload: str, paths: Paths) -> Json:
    """Perform one service-authorized operator delivery or observation.

    Parameters
    ----------
    command
        Operator action (``"send"`` or ``"inbox"``).
    payload
        JSON input from the run service.
    paths
        Private deployment layout.

    Returns
    -------
    dict of str to Any
        A native submission or inbox page, or a redacted failure receipt.
    """
    receipt, response = _perform(command, "operator", paths, payload)
    return response if receipt.outcome == "ok" else receipt.model_dump(mode="json")


def _perform(
    command: str, scope: str, paths: Paths, payload: str | None = None
) -> tuple[Receipt, Json]:
    with (
        using_registry(paths.registry) if paths.registry is not None else nullcontext()
    ):
        return _perform_scoped(command, scope, paths, payload)


def _perform_scoped(
    command: str, scope: str, paths: Paths, payload: str | None
) -> tuple[Receipt, Json]:
    result = Receipt()
    response: Json = {}
    field = "request"
    try:
        data = paths.request.read_bytes()
        if paths.registry is not None:
            require(
                revision_for(json.loads(data)) == paths.revision, "registration_scope"
            )
        request = Request.model_validate_json(data)
        require(request.registration_id == paths.registration_id, "run_identity")
        ports = support_ports()
        for name, provider in request.services.items():
            if (
                (paths.service_names is None or name in paths.service_names)
                and name in ports
                and provider.mode == "provision"
            ):
                require(
                    os.environ.get(f"{ENV_PREFIX}ENABLE_" + name.upper(), "1") == "1",
                    "service_selection",
                )
        require(
            command in {"doctor", "list", "status", "show", "retire"}
            or not (paths.state / "retired.json").exists(),
            "registration_retired",
        )
        field = "scope"
        agents = [] if scope == "operator" else _select(request, scope)
        result = Receipt(
            fleet_id=request.fleet_id,
            run_id=request.run_id,
            revision=request.revision,
            scope=scope,
            agents=[a.agent_id for a in agents],
            registration_id=request.registration_id,
        )
        field = "journal"
        with journal(
            paths,
            request,
            command
            in {"prepare", "activate", "apply", "export", "retire", "restart", "send"},
        ) as db:
            session = Session(request, paths, db, command, result)
            try:
                session.pin()
                if scope != "operator":
                    _run(session, agents)
                elif command == "retire":
                    operator.retire(session)
                else:
                    response = operator.dispatch(session, payload)
            except Exception as error:  # noqa: BLE001 -- keep arbitrary provider errors off stdout
                session.fail(error)
    except Exception as error:  # noqa: BLE001 -- keep arbitrary provider errors off stdout
        code = "invalid_request"
        if isinstance(error, ValidationError):
            issue = error.errors(include_input=False)[0]
            field = (
                str(issue["loc"][0])
                if issue["loc"] and issue["loc"][0] in Request.model_fields
                else "request"
            )
            reason = issue.get("ctx", {}).get("error")
            if isinstance(reason, ValueError) and str(reason).isidentifier():
                field = str(reason)
        elif isinstance(error, Blocked):
            code = error.code
        result.outcome = "blocked"
        result.errors.append(
            Failure(
                code=code,
                service=None,
                step=field,
                retryable=False,
                action="resolve_precondition",
            )
        )
        result.pending.append(field)
    return result, response
