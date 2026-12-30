"""Static release evidence validation and ownership-aware support closeout."""

from __future__ import annotations

import hashlib
import json
import re
import time
from pathlib import Path
from uuid import UUID, uuid4

from heming.campaign import uds_request, validate_release_assessment_dir
from heming.campaign.operator_proofs import OperatorProofError, verify_proofs
from heming.campaign.supervisor import SupervisorError, verify_manager_status
from heming.mgr.admin_auth import admin_token
from heming.mgr.web_policy import PROVIDERS
from heming.plugins.selection import selected
from heming.support import Agent, Receipt
from heming.support_installation import ENV_PREFIX

from .deployment import Deployment, attachment_generation, save
from .provider_actions import operation as provider_operation
from .python_projects import inspection_identity
from .runtime_plan import manager_idle
from .support_access import withdraw_worker
from .support_inputs import (
    Blocked,
    Object,
    checked_path,
    digest,
    document,
    require,
    require_coverage,
)
from .support_services import (
    _check_config,
    _invoke,
    _remaining,
    compose,
    container,
)
from .support_workers import inspect_workers


def _artifact(folder: Path, reference: Object) -> Path:
    path = folder / reference["ref"]
    require(
        path.is_relative_to(folder)
        and digest(path) == reference["sha256"]
        and path.stat().st_size > 0,
        "missing or stale evidence",
    )
    return path


def _search_proof(row: Object) -> None:
    """Check two sanitized manager receipts from one authenticated worker."""
    search, fetch = row.get("search"), row.get("fetch")
    if not isinstance(search, dict) or not isinstance(fetch, dict):
        raise Blocked("missing worker search or fetch receipt")
    fields = {"run_id", "agent_id", "generation", "request_id", "provider", "operation"}
    for op_name, proof, extra in (
        ("search", search, {"urls_sha256"}),
        ("fetch", fetch, {"url_sha256", "content_sha256", "content_chars"}),
    ):
        require(
            proof.keys() == fields | extra
            and proof["operation"] == op_name
            and all(proof[k] == row[k] for k in ("run_id", "generation", "agent_id"))
            and proof["provider"] in PROVIDERS,
            "invalid worker websearch " + op_name + " receipt",
        )
        try:
            request_id = UUID(str(proof["request_id"]))
        except ValueError:
            raise Blocked("websearch request UUID") from None
        require(
            str(request_id) == proof["request_id"] and request_id.version == 4,
            "websearch request UUID",
        )
    urls = search["urls_sha256"]
    require(
        search["provider"] == fetch["provider"]
        and search["request_id"] != fetch["request_id"]
        and isinstance(urls, list)
        and fetch["url_sha256"] in urls
        and all(
            isinstance(v, str) and re.fullmatch("[a-f0-9]{64}", v)
            for v in [*urls, fetch["content_sha256"]]
        )
        and type(fetch["content_chars"]) is int
        and fetch["content_chars"] > 0
        and fetch["content_sha256"] != hashlib.sha256(b"").hexdigest(),
        "websearch URL or fetched content",
    )


def _channel_peers(dep: Deployment, agent: Agent, kind: str) -> list[str]:
    return dep.request.peers_for(agent, "cccc" if kind == "cccc" else agent.mail)


def _proof(
    dep: Deployment,
    folder: Path,
    agent: Agent,
    kind: str,
    row: Object,
    attempt: str,
) -> None:
    aid = agent.agent_id
    peers = dep.request.peers_for(agent)
    if kind in {"cccc", "mail"}:
        peers = _channel_peers(dep, agent, kind)
    if kind == "model":
        require(
            row["turn_id"] and row["tool_call_id"] and row["tool_success"] is True,
            "native tool action",
        )
        _artifact(folder, row["effect"])
    elif kind == "git":
        require(
            row["branch"] == agent.ref
            and re.fullmatch("[a-f0-9]{40}", row["pushed_commit"])
            and row["pushed_commit"] == row["fetched_commit"]
            and row["pushed_sha256"] == row["fetched_sha256"]
            and re.fullmatch("[a-f0-9]{64}", row["pushed_sha256"])
            and (not peers or row["fetched_by"] in peers),
            "peer Git evidence",
        )
    elif kind == "cccc":
        recipient = row["recipient"]
        messages = document(_artifact(folder, row["history"]))["messages"]
        require(
            recipient in peers
            and any(
                m["id"] == row["message_id"]
                and m["by"] == aid
                and recipient in m["data"]["to"]
                and f"[TEST {attempt}]" in m["data"]["text"]
                for m in messages
            ),
            "CCCC recipient history",
        )
    elif kind == "mail":
        require(
            agent.mail == row["transport"]
            and row["recipient"] in peers
            and row["sent_id"]
            and row["sent_id"] == row["received_id"],
            "mail receipt",
        )
        _artifact(folder, row["recipient_receipt"])
    elif kind == "search":
        _search_proof(row)
    else:
        raise Blocked("unknown interaction")


def interactions(
    dep: Deployment, folder: Path, current: Object, release: Object
) -> None:
    """Require matching per-consumer observations for every enabled interaction.

    Parameters
    ----------
    dep : Deployment
        Current host deployment.
    folder : Path
        Checksummed release evidence root.
    current : dict
        Live observed native identities.
    release : dict
        Sealed release assessment record.
    """
    path = folder / "interactions.json"
    require(
        digest(path) == release["interactions_sha256"], "interaction evidence changed"
    )
    data = json.loads(path.read_bytes())
    require(
        data["schema_version"] == 1
        and data["attempt_id"] == release["attempt_id"]
        and data["attempt_id"],
        "attempt identity",
    )
    for key in (
        "run_id",
        "revision",
        "container_id",
        "container_started_at",
        "support_container_id",
        "native_bindings",
    ):
        require(data[key] == current[key] == release[key], key + " drift")
    agents = {a.agent_id: a for a in dep.request.agents}
    required = {(a.agent_id, "model") for a in agents.values()}
    runtime = document(checked_path(dep.record["target"]))
    for agent in agents.values():
        if runtime.get("support", {}).get("require_websearch", False):
            required.add((agent.agent_id, "search"))
        for provider, kind in (
            ("git" if "git" in dep.request.services else "forgejo", "git"),
            ("cccc", "cccc"),
        ):
            if provider in dep.request.services and (
                kind != "cccc" or _channel_peers(dep, agent, kind)
            ):
                required.add((agent.agent_id, kind))
        if _channel_peers(dep, agent, "mail"):
            required.add((agent.agent_id, "mail"))
    seen: set[tuple[str, str]] = set()
    for item in data["observations"]:
        aid = item["agent_id"]
        kind = item["kind"]
        require(
            aid in agents
            and item["generation"] == current["native_bindings"][aid]["generation"],
            "stale generation",
        )
        require(
            item["outcome"] == "passed" and not item.get("repaired_after_readiness"),
            "failed attempt retained",
        )
        for key in ("run_id", "revision", "attempt_id"):
            require(item[key] == data[key], key + " mismatch")
        proof = document(_artifact(folder, item["reference"]))
        require(
            proof["label"] == f"[TEST {data['attempt_id']}]"
            and proof["container_id"] == current["container_id"]
            and proof["native_session_id"]
            == current["native_bindings"][aid]["native_session_id"],
            "test identity",
        )
        for field in ("run_id", "revision", "generation", "kind", "agent_id"):
            require(proof[field] == item[field], "mismatched observation " + field)
        require(
            type(proof["capacity"]) is int
            and proof["capacity"] == item["capacity"]
            and proof["capacity"]
            >= runtime.get("required_capacity", {}).get(
                kind, len(agents) if kind == "model" else 1
            ),
            "partial capacity",
        )
        if kind in {"model", "git", "cccc", "mail", "search"}:
            _proof(dep, folder, agents[aid], kind, proof, data["attempt_id"])
        seen.add((aid, kind))
    require(required <= seen, "missing interactions " + str(sorted(required - seen)))


def assess(
    dep: Deployment, evidence: Path, deadline: float | None = None, *, live: bool = True
) -> Object:
    """Check a release against fresh identities, stable checks and worker evidence.

    Parameters
    ----------
    dep : Deployment
        Verified host deployment.
    evidence : Path
        Release assessment evidence directory.
    deadline : float or None, optional
        Monotonic upper bound on worker inspection.
    live : bool, optional
        Re-verify live workers when ``True``.

    Returns
    -------
    dict of str to Any
        Sealed identities and audit hook findings on success.
    """
    require_coverage(dep.request)
    folder = checked_path(evidence.absolute())
    release = json.loads((folder / "release.json").read_bytes())
    current = json.loads(
        _artifact(dep.root / "receipts", release["inspection"]).read_bytes()
    )
    require(
        current["run_id"] == dep.request.run_id
        and current["revision"] == dep.request.revision,
        "inspection identity",
    )
    if dep.manifest is None or dep.manifest.support is None:
        raise Blocked("missing support receipt")
    bound = dep.manifest.support.read(dep.request.run_id)
    require(
        bound["stage"] == "bound"
        and current["support_container_id"] == bound["container_id"],
        "changed support binding",
    )
    from .support_guidance import verify_release

    verify_release(dep, bound, current, release)
    for member in dep.request.agents:
        active = document(
            checked_path(dep.run / "launch-receipts" / f"{member.agent_id}.json")
        )
        for field in ("generation", "native_session_id"):
            require(
                current["native_bindings"][member.agent_id][field] == active[field],
                "worker changed since inspection",
            )
    if live:
        seconds = int(dep.env.get(f"{ENV_PREFIX}SETUP_SECONDS", "300"))
        require(seconds > 0, "setup timeout")
        until = time.monotonic() + seconds
        if deadline is not None:
            until = min(until, deadline)
        observed = inspect_workers(dep, until)
        _remaining(until)
        require(
            inspection_identity(observed) == inspection_identity(current),
            "live worker identity changed since inspection",
        )
    gate = validate_release_assessment_dir(
        folder,
        expected_run_id=dep.request.run_id,
        expected_container_id=current["container_id"],
        expected_container_started_at=current["container_started_at"],
        expected_roster=[a.agent_id for a in dep.request.agents],
        current_native_bindings=current["native_bindings"],
    )
    require(gate.passed, "campaign release gate")
    interactions(dep, folder, current, release)
    require(
        current["operator_sha256"] == release["operator_sha256"],
        "operator contact drift",
    )
    binding = current["operator_binding"]
    verify_operator_release(dep, folder, release, binding)
    return {
        "operator_digest": binding["digest"],
        "release_sha256": digest(folder / "release.json"),
        "revision": dep.request.revision,
    }


def verify_operator_release(
    dep: Deployment, folder: Path, release: Object, binding: Object
) -> None:
    """Match the sealed operator proof against this run and worker generation.

    Parameters
    ----------
    dep : Deployment
        Verified host deployment.
    folder : Path
        Release evidence directory.
    release : dict
        Sealed release assessment mapping.
    binding : dict
        Operator route binding captured at inspection.
    """
    require_coverage(dep.request)
    require(
        {(r.agent_id, r.channel, r.namespace) for r in dep.request.operator_routes}
        == {(r["worker"], r["channel"], r["namespace"]) for r in binding["routes"]}
        and binding["allow_replies"] is dep.request.operator_replies
        and binding["digest"] == release["operator_digest"]
        and digest(folder / "interactions.json") == release["interactions_sha256"],
        "operator audience drift",
    )
    for member in dep.request.agents:
        path = dep.run / "worker-control" / f"operator-{member.agent_id}.json"
        require(
            digest(path) == release["operator_sha256"][member.agent_id],
            "operator contact changed",
        )
    try:
        verify_proofs(
            folder,
            dep.request.run_id,
            dep.request.revision,
            binding,
            release["attempt_id"],
            {k: v["generation"] for k, v in release["native_bindings"].items()},
        )
    except OperatorProofError as exc:
        raise Blocked(str(exc)) from None


def _retire(dep: Deployment, deadline: float, aid: str) -> Object:
    result = provider_operation(dep, deadline, "retire", "agent:" + aid, compose)
    reply = Receipt.model_validate_json(result.stdout)
    path = dep.root / "receipts" / f"retire-{aid}-{uuid4().hex}.json"
    save(path, reply.model_dump(mode="json"))
    require(result.returncode == 0, "retirement failed " + aid)
    _verify_retired(dep, aid, reply)
    return {"ref": path.name, "sha256": digest(path)}


def _verify_retired(dep: Deployment, aid: str, reply: Receipt) -> None:
    require(
        reply.outcome == "ok"
        and reply.registration_id == dep.request.registration_id
        and reply.revision == dep.request.revision
        and reply.fleet_id == dep.request.fleet_id
        and reply.run_id == dep.request.run_id
        and reply.scope == "agent:" + aid
        and reply.agents == [aid]
        and not reply.errors
        and not reply.pending,
        "incomplete retirement " + aid,
    )
    require(
        all(
            not (
                p.registration / "exports" / dep.request.revision / "agents" / aid
            ).exists()
            for p in dep.partitions()
        ),
        "worker export retained",
    )


def _final_inbox(dep: Deployment, deadline: float, receipt: Object) -> Object | None:
    if receipt.get("stage") != "bound" or not dep.request.operator_routes:
        return None
    from .support_notices import collect_final

    path = checked_path(dep.root / "operator-final.json")
    if not path.exists():
        result = collect_final(dep, deadline)
        require(
            result["offline_retired"] is True
            and result["reports_sha256"] == digest(dep.root / "final-reports.json"),
            "operator final inbox incomplete",
        )
        temp = path.with_name(".final-" + uuid4().hex)
        save(
            temp,
            {"run_id": dep.request.run_id, "revision": dep.request.revision, **result},
        )
        temp.replace(path)
    result = document(path)
    require(
        result["run_id"] == dep.request.run_id
        and result["revision"] == dep.request.revision
        and result["offline_retired"] is True
        and result["reports_sha256"] == digest(dep.root / "final-reports.json"),
        "operator final inbox changed",
    )
    return result


def _retire_operator(dep: Deployment, deadline: float) -> Object | None:
    if not any(r.channel != "filesystem" for r in dep.request.operator_routes):
        return None
    result = provider_operation(dep, deadline, "retire", "operator", compose)
    reply = Receipt.model_validate_json(result.stdout)
    path = dep.root / "receipts" / f"operator-retire-{uuid4().hex}.json"
    save(path, reply.model_dump(mode="json"))
    require(result.returncode == 0, "operator retirement failed")
    return {"ref": path.name, "sha256": digest(path)}


def _verify_operator(dep: Deployment, receipt: Object, state: Object) -> None:
    expected = {
        (
            r.channel,
            "operator/grant/" + r.namespace
            if r.channel == "cccc"
            else "operator/mailbox",
        )
        for r in dep.request.operator_routes
        if r.channel != "filesystem"
    }
    final = state["final_inbox"]
    if receipt.get("stage") == "bound" and dep.request.operator_routes:
        require(
            final
            and final == document(checked_path(dep.root / "operator-final.json"))
            and final["run_id"] == dep.request.run_id
            and final["revision"] == dep.request.revision
            and final["offline_retired"] is True
            and final["reports_sha256"] == digest(dep.root / "final-reports.json"),
            "operator final evidence",
        )
    else:
        require(final is None, "unexpected operator final evidence")
    ref = state["operator_retirement"]
    if not expected:
        require(ref is None, "unselected operator retirement")
        return
    require(
        ref and re.fullmatch("operator-retire-[0-9a-f]{32}[.]json", ref["ref"]),
        "operator retirement reference",
    )
    path = _artifact(dep.root / "receipts", ref)
    reply = Receipt.model_validate_json(path.read_bytes())
    retired = {(r.service, r.key): (r.native_id, r.parent) for r in reply.resources}
    require(
        reply.outcome == "ok"
        and reply.registration_id == dep.request.registration_id
        and reply.revision == dep.request.revision
        and reply.fleet_id == dep.request.fleet_id
        and reply.run_id == dep.request.run_id
        and reply.scope == "operator"
        and not reply.agents
        and not reply.errors
        and not reply.pending
        and len(retired) == len(reply.resources)
        and retired.keys() <= expected
        and all(
            r.owner
            == (
                dep.request.services[r.service].owner
                if dep.request.services[r.service].provisioning == "existing"
                else "run"
            )
            and r.state == "retired"
            and r.native_id
            and r.parent
            and r.endpoint == dep.request.services[r.service].endpoint
            for r in reply.resources
        ),
        "incomplete operator retirement",
    )
    if receipt.get("stage") == "bound":
        bound = {
            (r["service"], r["key"]): (r["native_id"], r["parent"])
            for r in receipt["bindings"]
            if (r["service"], r["key"]) in expected
        }
        require(
            retired.keys() == expected and retired == bound,
            "operator retirement changed",
        )


def _manager_idle(dep: Deployment, deadline: float) -> None:
    if dep.manifest and "manager" in dep.record["host_services"]:
        status = uds_request(
            dep.manager_socket("admin"),
            "GET",
            "/v1/status",
            token=admin_token(dep.run),
            timeout_s=_remaining(deadline),
        ).body
        try:
            verify_manager_status(
                status, dep.request.run_id, dep.record["manager_backend"]
            )
        except SupervisorError as exc:
            raise Blocked("unverified manager status") from exc
        require(manager_idle(status), "manager still busy")


def _cutoff(dep: Deployment, deadline: float) -> Object:
    from .support_control import _supervise

    path = checked_path(dep.root / "controller.json")
    if not path.exists():
        if dep.request.agents:
            observed = _invoke(
                [
                    "docker",
                    "ps",
                    "--quiet",
                    "--no-trunc",
                    "--filter",
                    "label=heming.registration=" + dep.request.registration_id,
                    "--filter",
                    "label=heming.role=agent",
                ],
                deadline,
            )
            require(observed.returncode == 0, "run inventory")
            ids = observed.stdout.decode().split()
            if ids:
                require(len(ids) == 1, "ambiguous live generation")
                target = _invoke(["docker", "inspect", ids[0]], deadline)
                require(target.returncode == 0, "run generation")
                actual = json.loads(target.stdout)[0]
                status = _supervise(
                    dep,
                    {
                        "generation": attachment_generation(dep.record),
                        "target": {
                            "container_id": ids[0],
                            "started_at": actual["State"]["StartedAt"],
                        },
                    },
                    "status",
                )
                require(
                    status["healthy"]
                    and status["generation"] == attachment_generation(dep.record)
                    and status["registration"] == dep.request.registration_id
                    and status["cleanup"] in {"unarmed", "verified"}
                    and not status.get("authoring")
                    and not status.get("preflight"),
                    "unknown worker disposition",
                )
                return {"cleanup": status["cleanup"], "cohort": status.get("cohort")}
        return {"cleanup": "unarmed", "cohort": None}
    state = document(path)
    require(
        state["run_id"] == dep.request.run_id
        and state["revision"] == dep.request.revision
        and state["generation"] == attachment_generation(dep.record),
        "foreign controller",
    )
    status = _supervise(dep, state, "status")
    require(
        status["registration"] == dep.request.registration_id
        and status["generation"] == state["generation"]
        and status["cohort"] == state["job_id"]
        and status["cutoff"] == state["deadline"]
        and status["cleanup"] == "verified"
        and status["healthy"]
        and not status["authoring"],
        "unresolved local cutoff",
    )
    return {
        key: status[key]
        for key in ("registration", "generation", "cohort", "cutoff", "cleanup")
    }


def _retire_registration(dep: Deployment, deadline: float) -> Object:
    result = provider_operation(dep, deadline, "retire", "run", compose)
    reply = Receipt.model_validate_json(result.stdout)
    require(
        result.returncode == 0
        and reply.scope == "run"
        and reply.outcome == "ok"
        and not reply.errors
        and not reply.pending
        and reply.run_id == dep.request.run_id
        and reply.fleet_id == dep.request.fleet_id
        and reply.registration_id == dep.request.registration_id
        and reply.revision == dep.request.revision
        and set(reply.agents) == {a.agent_id for a in dep.request.agents},
        "registration retirement",
    )
    path = dep.root / "receipts" / f"retire-run-{uuid4().hex}.json"
    save(path, reply.model_dump(mode="json"))
    return {"ref": path.name, "sha256": digest(path)}


def _stop(dep: Deployment, deadline: float) -> Object:
    if not dep.manifest or "manager" not in dep.record["host_services"]:
        return {"state": "unselected"}
    expected = {
        "schema_version": 1,
        "state": "stopped",
        "run_id": dep.request.run_id,
        "generation": attachment_generation(dep.record),
        "registration_id": dep.request.registration_id,
    }
    proof = checked_path(
        (
            dep.manager_socket("admin").parent
            if dep.record.get("container_receipt")
            else dep.run
        )
        / "manager-stop.json"
    )
    if proof.is_file():
        require(
            all(document(proof).get(key) == value for key, value in expected.items()),
            "foreign stop receipt",
        )
        return expected
    _manager_idle(dep, deadline)
    response = uds_request(
        dep.manager_socket("admin"),
        "POST",
        "/v1/lifecycle/stop",
        {},
        token=admin_token(dep.run),
        timeout_s=_remaining(deadline),
    ).body
    require(
        response.get("run_id") == dep.request.run_id
        and response.get("state") == response.get("effective_state") == "stopped"
        and response.get("stale", False) is False,
        "logical stop unconfirmed",
    )
    return expected


def _down(dep: Deployment, deadline: float, evidence: Path) -> Object:
    if not dep.env and not dep.record.get("executors"):
        require(
            not dep.request.agents and not dep.manifest,
            "worker teardown requires verification",
        )
        return {"detached": sorted(dep.request.services)}
    from .support_guidance import retire

    folder = checked_path(evidence.absolute())
    ref = dep.manifest.support if dep.manifest else None
    receipt = ref.read(dep.request.run_id) if ref else {}
    if dep.manifest:
        require(
            receipt.get("stage") in {"ready-to-provision", "bound"},
            "teardown identity changed",
        )
    marker = checked_path(
        dep.root / ("down-" + (ref.sha256 if ref else dep.request.revision) + ".json")
    )
    identity = {
        "schema_version": 1,
        "run_id": dep.request.run_id,
        "registration_id": dep.request.registration_id,
        "generation": attachment_generation(dep.record),
        "revision": dep.request.revision,
        "receipt_sha256": ref.sha256 if ref else None,
    }
    state: Object = (
        document(marker) if marker.exists() else {**identity, "retirements": {}}
    )
    require(
        all(state.get(k) == v for k, v in identity.items()),
        "invalid closeout checkpoint",
    )
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)

    def confirm_closeout() -> None:
        if dep.request.agents:
            from .containers import save as save_proof

            save_proof(checked_path(dep.run / "run-service" / "closeout.json"), state)

    def persist() -> None:
        pending = marker.with_name(".close-" + uuid4().hex)
        save(pending, state)
        pending.replace(marker)

    agents = [a.agent_id for a in dep.request.agents]
    require(state["retirements"].keys() <= set(agents), "unselected retirement")
    for aid, reference in state["retirements"].items():
        require(
            re.fullmatch(
                f"retire-{re.escape(aid)}-[a-f0-9]{{32}}[.]json", reference["ref"]
            ),
            "retirement reference",
        )
        path = _artifact(dep.root / "receipts", reference)
        _verify_retired(dep, aid, Receipt.model_validate_json(path.read_bytes()))
    if "operator_retirement" in state:
        _verify_operator(dep, receipt, state)
    if "registration_retirement" in state:
        require(
            state["retirements"].keys() == set(agents)
            and "operator_retirement" in state,
            "partial retirement",
        )
        _artifact(dep.root / "receipts", state["registration_retirement"])
    if "result" in state:
        result = state["result"]
        require(
            digest(checked_path(result["closeout"])) == result["sha256"],
            "closeout receipt changed",
        )
        confirm_closeout()
        return dict(result)

    if "registration_retirement" not in state:
        cutoff = _cutoff(dep, deadline)
        require(state.get("cutoff", cutoff) == cutoff, "changed closeout evidence")
        state["cutoff"] = cutoff
        persist()
        _manager_idle(dep, deadline)
        if dep.request.agents and "task_drain" not in state:
            from .role_lifecycle import operate

            deployment = operate(
                "drain",
                checked_path(dep.record["container_receipt"]),
                attachment_generation(dep.record),
                plan=None,
                role=None,
                support=None,
                deadline=deadline,
            )
            require(deployment["drained"], "pending task receipts")
            if "detachment" in deployment:
                require(
                    deployment["detachment"]["revoked"], "pending service detachment"
                )
                state["service_detachment"] = deployment["detachment"]
            state["task_drain"] = {
                name: {"generation": role["generation"], "settled": role.get("drained")}
                for name, role in deployment["roles"].items()
                if name != "agent"
            }
            persist()
        hook_findings = selected(
            {"extensions": dep.record.get("task_extensions", [])}
        ).run_audit_hooks(
            "closeout",
            {
                "run_id": dep.request.run_id,
                "registration_id": dep.request.registration_id,
                "generation": attachment_generation(dep.record),
            },
        )
        require(
            all(finding.passed for finding in hook_findings),
            "closeout audit hook failed",
        )
        if hook_findings:
            state["audit_findings"] = [f.to_dict() for f in hook_findings]
        persist()
        _check_config(dep, deadline)
        live = container(dep, deadline)
        require(
            not ref or all(receipt.get(k) == v for k, v in live.items()),
            "teardown identity changed",
        )
        require(state.get("live", live) == live, "support generation changed")
        state["live"] = live
        if "guidance" not in state:
            state["guidance"] = retire(dep, deadline)
            persist()
        if "final_inbox" not in state:
            state["final_inbox"] = _final_inbox(dep, deadline, receipt)
            persist()
        for aid in agents:
            if aid not in state["retirements"]:
                state["retirements"][aid] = _retire(dep, deadline, aid)
                withdraw_worker(dep, aid)
                persist()
        if "operator_retirement" not in state:
            state["operator_retirement"] = _retire_operator(dep, deadline)
            _verify_operator(dep, receipt, state)
            persist()
        require(container(dep, deadline) == live, "support replaced during retirement")
        state["registration_retirement"] = _retire_registration(dep, deadline)
        persist()
    if "logical_stop" not in state:
        state["logical_stop"] = _stop(dep, deadline)
        persist()
    audit = {
        **state,
        "retired": agents,
        "support_retained": True,
        "external_access_retained": sorted(
            k for k, s in dep.request.services.items() if s.provisioning == "existing"
        ),
        "container_action": None,
        "allocation_action": None,
    }
    output = (
        folder
        / f"closeout-{dep.request.registration_id}-{dep.record['generation']}.json"
    )
    if not output.exists():
        save(output, audit)
    require(document(checked_path(output)) == audit, "conflicting closeout")
    state["result"] = {"closeout": str(output), "sha256": digest(output)}
    persist()
    confirm_closeout()
    return dict(state["result"])


def check(dep: Deployment, deadline: float, action: str, evidence: Path) -> Object:
    """Dispatch the read-only qualification gate or reconciled logical closeout.

    Parameters
    ----------
    dep : Deployment
        Active or retiring host deployment.
    deadline : float
        Monotonic deadline in seconds.
    action : str
        Either ``"assess"`` or ``"down"``.
    evidence : Path
        Evidence input (for ``assess``) or output (for ``down``) directory.

    Returns
    -------
    dict of str to Any
        Assessment verification or logical closeout receipt.
    """
    if action == "assess":
        return assess(dep, evidence, deadline, live=False)
    require(action == "down", "unsupported operation")
    return _down(dep, deadline, evidence)
