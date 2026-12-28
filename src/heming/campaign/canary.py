"""Self-contained 1-worker throwaway canary preflight with ``LifecycleAuditHook`` support."""

from __future__ import annotations

import json
import os
import secrets
import shutil
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, suppress
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from heming.campaign.manifest import (
    RunConfig,
    RunManifest,
    build_run_manifest,
    load_run_manifest,
    validate_model_transport,
)
from heming.campaign.supervisor import UdsClientError, uds_request
from heming.mgr.admin_auth import admin_token
from heming.mgr.client import HemingMgrClient
from heming.mgr.server import HemingMgrService
from heming.mgr.storage import ManagerStore, StorageError
from heming.mgr.supervisor import RunSpec, run_supervised_workload
from heming.plugins import PluginRegistry, get_registry

_DEFAULT_AGENT_PROBE_CODE = (
    "import json, os; "
    "lid = os.environ.get('HEMING_MGR_LEASE_ID', ''); "
    "assert lid, 'missing HEMING_MGR_LEASE_ID'; "
    "print(json.dumps({'lease_id': lid}))"
)


class CanaryError(RuntimeError):
    """Raised when canary preflight execution encounters an unrecoverable error."""


@dataclass(frozen=True)
class CanarySpec:
    """Inputs defining a self-contained 1-worker throwaway canary preflight.

    Attributes
    ----------
    production_config : RunConfig
        Production run configuration cloned into an isolated throwaway canary
        directory (the production ``run_dir`` is never mutated).
    task_id : str
        Logical task identifier recorded in hook context.
    agent_probe_command : tuple of str or None, optional
        Command executed under a supervised slot lease (defaults to a fast
        Python check verifying ``HEMING_MGR_LEASE_ID``).
    run_model_burst : bool, optional
        When ``True``, run a concurrent HTTP burst against
        ``production_config.endpoints.model_transport.endpoint_url``.
    model_key_file : Path or None, optional
        Private host-only bearer credential for the model transport probe.
    model_probe_path : str, optional
        Relative path appended to ``model_transport.endpoint_url``.
    burst_concurrency : int or None, optional
        Concurrent request count for model-transport burst validation.
    burst_timeout_s : float, optional
        Per-request HTTP timeout in seconds for the transport burst check.
    startup_timeout_s : float, optional
        Service startup wait budget in seconds.
    keep_artifacts : bool, optional
        When ``True``, preserve ``<tmp>/canary-<id>/`` on disk after teardown.
    tmp_parent : Path or None, optional
        Parent directory for ``canary-<id>/`` (defaults to system temporary dir).
    hook_context : Mapping[str, Any] or None, optional
        Optional domain-specific context forwarded to ``LifecycleAuditHook.run_canary``.
    """

    production_config: RunConfig
    task_id: str = "canary-task"
    agent_probe_command: tuple[str, ...] | None = None
    run_model_burst: bool = False
    model_key_file: Path | None = None
    model_probe_path: str = "/models"
    burst_concurrency: int | None = None
    burst_timeout_s: float = 10.0
    startup_timeout_s: float = 20.0
    keep_artifacts: bool = False
    tmp_parent: Path | None = None
    hook_context: Mapping[str, Any] | None = None


@dataclass(frozen=True)
class CanaryStageResult:
    """Outcome of a single canary preflight verification stage."""

    name: str
    passed: bool
    detail: str
    data: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this stage outcome to a JSON-compatible dictionary."""
        return {
            "name": self.name,
            "passed": self.passed,
            "detail": self.detail,
            "data": dict(self.data),
        }


@dataclass(frozen=True)
class CanaryReport:
    """Complete outcome of a 1-worker throwaway canary preflight run."""

    canary_run_id: str
    canary_dir: Path
    passed: bool
    stages: tuple[CanaryStageResult, ...]
    teardown_clean: bool
    duration_s: float

    def to_dict(self) -> dict[str, Any]:
        """Serialize this canary report to a JSON-compatible dictionary."""
        return {
            "canary_run_id": self.canary_run_id,
            "canary_dir": str(self.canary_dir),
            "passed": self.passed,
            "teardown_clean": self.teardown_clean,
            "duration_s": self.duration_s,
            "stages": [stage.to_dict() for stage in self.stages],
        }


def _read_agent_token_from_yaml(config_path: Path) -> str:
    """Read the bearer token written into a private per-agent config file."""
    for raw_line in config_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if line.startswith("token:"):
            val = line.split(":", 1)[1].strip()
            if val.startswith('"') and val.endswith('"'):
                return str(json.loads(val))
            return val.strip("'\"")
    raise CanaryError(f"Could not locate bearer token in {config_path}")


def _check_model_transport_burst(
    endpoint_url: str,
    *,
    expected_model: str,
    probe_path: str,
    concurrency: int,
    timeout_s: float,
    model_key_file: Path | None = None,
) -> CanaryStageResult:
    """Fire ``concurrency`` simultaneous HTTP requests against the model endpoint."""
    base = endpoint_url.rstrip("/")
    suffix = probe_path if probe_path.startswith("/") else "/" + probe_path
    url = base + suffix
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    key = ""
    if model_key_file is not None:
        info = model_key_file.stat()
        if (
            not url.startswith("https://")
            or model_key_file.is_symlink()
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
        ):
            raise CanaryError(
                "A model key requires HTTPS and a private owner-only file"
            )
        key = model_key_file.read_text(encoding="utf-8").strip()
        if not key or any(c.isspace() for c in key):
            raise CanaryError("Invalid model credential")

    def _one_request(index: int) -> tuple[int, int | None, str | None]:
        req = urllib.request.Request(url, method="GET")
        if model_key_file is not None:
            req.add_unredirected_header("Authorization", "Bearer " + key)
        try:
            with opener.open(req, timeout=timeout_s) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                status = int(resp.status)
                if status != 200:
                    return index, status, f"HTTP {status}"
                if probe_path.rstrip("/").endswith("/models"):
                    parsed = json.loads(body)
                    models = [
                        item.get("id")
                        for item in parsed.get("data", [])
                        if isinstance(item, Mapping)
                    ]
                    if expected_model not in models:
                        return (
                            index,
                            status,
                            f"model {expected_model!r} missing from {models!r}",
                        )
                return index, status, None
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return index, None, f"{type(exc).__name__}: {exc}"

    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        outcomes = list(pool.map(_one_request, range(concurrency)))

    failures = [
        {"worker": idx, "status": status, "error": err}
        for idx, status, err in outcomes
        if err is not None
    ]
    passed = len(failures) == 0
    return CanaryStageResult(
        name="model_transport_burst",
        passed=passed,
        detail=(
            f"{concurrency}/{concurrency} concurrent requests succeeded against {url}"
            if passed
            else f"{len(failures)}/{concurrency} concurrent requests failed against {url}"
        ),
        data={
            "url": url,
            "concurrency": concurrency,
            "succeeded": concurrency - len(failures),
            "failures": failures,
        },
    )


def _verify_storage_probe(
    manifest: RunManifest, expected_backend: str, *, retain: bool
) -> bool:
    """Rebind only the stopped canary and verify lifecycle transitions in SQL."""
    try:
        if not (manifest.run_dir / "manager-state/binding.json").is_file():
            return False
        cfg = manifest.manager_config()
        if cfg.state_store.backend != expected_backend:
            return False
        with closing(ManagerStore(manifest.run_dir, cfg)) as store:
            transitions = [
                event["event"]
                for event in store.lifecycle()
                if event["event"].startswith("lifecycle_")
            ]
            if store.generation <= 1 or transitions != [
                "lifecycle_pause",
                "lifecycle_resume",
                "lifecycle_stop",
            ]:
                return False
            if not retain:
                store.discard_canary()
            return True
    except (StorageError, ValueError):
        return False


def run_canary_preflight(
    spec: CanarySpec,
    *,
    registry: PluginRegistry | None = None,
) -> CanaryReport:
    """Execute a domain-agnostic 1-worker throwaway canary preflight.

    Builds an isolated throwaway manifest in ``<tmp>/canary-<id>/``, boots an
    isolated ``HemingMgrService``, verifies dual-socket auth/isolation, slot
    lease supervision, optional model-transport burst, and all registered
    ``LifecycleAuditHook`` canary checks, then verifies durable SQL storage
    and tears down cleanly without mutating production run state.

    Parameters
    ----------
    spec : CanarySpec
        Canary preflight configuration cloning ``production_config``.
    registry : PluginRegistry or None, optional
        Optional plugin registry override.

    Returns
    -------
    CanaryReport
        Structured pass/fail preflight report across all verification stages.
    """
    started = time.monotonic()
    active_registry = registry or get_registry()
    validate_model_transport(spec.production_config.endpoints.model_transport)

    production = spec.production_config
    run = production.run_dir.resolve()
    if (run / "run-manifest.json").exists():
        prepared = load_run_manifest(run)
        if (
            prepared.run_dir != run
            or prepared.run_id != production.run_id
            or prepared.manager_config().state_store != production.state_store
        ):
            raise CanaryError("Production manager storage binding does not match")
    elif (run / "heming-run-mgr-serve.yaml").exists() or (
        run / "manager-state"
    ).exists():
        raise CanaryError("Missing production manifest for existing manager")

    short_id = secrets.token_hex(8)
    canary_run_id = f"canary-{short_id}"
    parent_tmp = (
        spec.tmp_parent.resolve()
        if spec.tmp_parent is not None
        else Path(tempfile.gettempdir())
    )
    if parent_tmp.is_relative_to(run) or canary_run_id == production.run_id:
        raise CanaryError("Canary scope must be separate from production")

    canary_dir = Path(tempfile.mkdtemp(prefix=f"{canary_run_id}-", dir=str(parent_tmp)))
    canary_socks_root = Path(
        tempfile.mkdtemp(prefix="heming-cs-", dir=str(Path(tempfile.gettempdir())))
    )

    canary_slots = dict(production.slots)
    canary_slots.setdefault("canary_slots", 1)
    canary_config = replace(
        production,
        run_id=canary_run_id,
        run_dir=canary_dir,
        socks_root=canary_socks_root,
        slots=canary_slots,
        agent_ids=("canary-01",),
        agent_tokens={},
        agent_config_dir=None,
        max_socket_path_bytes=None,
    )
    canary_manifest = build_run_manifest(canary_config, write_files=True)

    stages: list[CanaryStageResult] = []
    teardown_clean = False
    service: HemingMgrService | None = None

    try:
        serve_cfg = canary_manifest.manager_config()
        service = HemingMgrService(
            canary_dir,
            serve_cfg,
            registry=active_registry,
            start_background_monitor=True,
        )
        service.start()

        agent_spec = canary_manifest.agents["canary-01"]
        agent_token = _read_agent_token_from_yaml(agent_spec.config_path)
        agent_sock = canary_manifest.socket_path("resource_agent")
        admin_sock = canary_manifest.socket_path("resource_admin")
        adm_token = admin_token(canary_dir)

        # Stage 1: Health, agent/admin isolation, and lifecycle controls.
        agent_status = uds_request(
            agent_sock, "GET", "/v1/status", token=agent_token, timeout_s=5.0
        ).body
        admin_rejected = False
        try:
            uds_request(
                agent_sock,
                "POST",
                "/v1/lifecycle/pause",
                {},
                token=agent_token,
                timeout_s=5.0,
            )
        except UdsClientError as exc:
            admin_rejected = exc.status_code == 403

        paused = uds_request(
            admin_sock, "POST", "/v1/lifecycle/pause", {}, token=adm_token, timeout_s=5.0
        ).body
        resumed = uds_request(
            admin_sock,
            "POST",
            "/v1/lifecycle/resume",
            {},
            token=adm_token,
            timeout_s=5.0,
        ).body

        stage1_ok = (
            agent_status.get("run_id") == canary_run_id
            and "state_store" not in agent_status
            and admin_rejected
            and paused.get("state") == "paused"
            and resumed.get("state") == "active"
        )
        stages.append(
            CanaryStageResult(
                name="service_health_and_isolation",
                passed=stage1_ok,
                detail=(
                    "Run manager healthy, agent.sock rejected admin mutation, lifecycle transitions verified"
                    if stage1_ok
                    else "Service health, agent.sock isolation, or lifecycle check failed"
                ),
                data={
                    "admin_mutation_rejected_403": admin_rejected,
                    "paused_state": paused.get("state"),
                    "resumed_state": resumed.get("state"),
                },
            )
        )

        # Stage 2: Supervised slot lease execution + clean receipt.
        py = production.python_executable or sys.executable
        probe_cmd = (
            list(spec.agent_probe_command)
            if spec.agent_probe_command is not None
            else [py, "-c", _DEFAULT_AGENT_PROBE_CODE]
        )
        receipt_path = canary_dir / "agent-run-receipt.json"
        agent_client = HemingMgrClient(
            agent_sock,
            token=agent_token,
            expected_worker=(canary_run_id, "canary-01"),
        )
        run_result = run_supervised_workload(
            agent_client,
            RunSpec(
                command=probe_cmd,
                slots={"canary_slots": 1},
                wait_s=5.0,
                timeout_s=30.0,
                receipt_path=receipt_path,
            ),
            interactive_tty=False,
        )
        stage2_ok = (
            run_result.exit_code == 0
            and run_result.quality == "good"
            and receipt_path.is_file()
        )
        stages.append(
            CanaryStageResult(
                name="slot_lease_supervision",
                passed=stage2_ok,
                detail=(
                    "Supervised slot lease executed probe cleanly with atomic receipt"
                    if stage2_ok
                    else f"Supervised probe failed (rc={run_result.exit_code})"
                ),
                data={
                    "exit_code": run_result.exit_code,
                    "quality": run_result.quality,
                    "receipt": run_result.receipt,
                },
            )
        )

        # Stage 3 (optional): Concurrent model transport burst.
        if spec.run_model_burst:
            mt = production.endpoints.model_transport
            stages.append(
                _check_model_transport_burst(
                    mt.endpoint_url,
                    expected_model=mt.model,
                    probe_path=spec.model_probe_path,
                    concurrency=spec.burst_concurrency or mt.max_concurrent_requests,
                    timeout_s=spec.burst_timeout_s,
                    model_key_file=spec.model_key_file,
                )
            )

        # Stage 4: Plugin LifecycleAuditHook canary checks.
        findings = active_registry.run_audit_hooks(
            "canary",
            {
                "canary_run_id": canary_run_id,
                "canary_dir": str(canary_dir),
                "task_id": spec.task_id,
                "manifest": canary_manifest.to_dict(),
                "agent_socket": str(agent_sock),
                "admin_socket": str(admin_sock),
                **(dict(spec.hook_context) if spec.hook_context else {}),
            },
        )
        for finding in findings:
            stages.append(
                CanaryStageResult(
                    name=f"hook:{finding.hook_name}:{finding.check_id}",
                    passed=finding.passed,
                    detail=finding.detail,
                    data=dict(finding.data),
                )
            )

        # Graceful admin stop before storage durability probe.
        uds_request(
            admin_sock, "POST", "/v1/lifecycle/stop", {}, token=adm_token, timeout_s=5.0
        )
        service.wait_until_stopped(timeout=10.0)
        service.stop()
        service = None

        remaining = [
            str(b.host_path)
            for b in canary_manifest.sockets.values()
            if b.host_path.exists() or b.host_path.is_symlink()
        ]
        storage_ok = _verify_storage_probe(
            canary_manifest,
            canary_config.state_store.backend,
            retain=spec.keep_artifacts,
        )
        stages.append(
            CanaryStageResult(
                name="storage_durability",
                passed=storage_ok,
                detail=(
                    "Manager SQL store verified lifecycle journal across restart"
                    if storage_ok
                    else "Manager SQL store failed durability verification"
                ),
                data={"backend": canary_config.state_store.backend, "durable": storage_ok},
            )
        )
        teardown_clean = not remaining and storage_ok
    finally:
        if service is not None:
            with suppress(Exception):
                service.stop()
        if not spec.keep_artifacts:
            with suppress(OSError):
                shutil.rmtree(canary_dir, ignore_errors=True)
        with suppress(OSError):
            shutil.rmtree(canary_socks_root, ignore_errors=True)

    passed = teardown_clean and all(stage.passed for stage in stages)
    return CanaryReport(
        canary_run_id=canary_run_id,
        canary_dir=canary_dir,
        passed=passed,
        stages=tuple(stages),
        teardown_clean=teardown_clean,
        duration_s=round(time.monotonic() - started, 4),
    )
