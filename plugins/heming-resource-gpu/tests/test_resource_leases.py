"""GPU lease admission through the resource backend and the core run manager."""

from collections.abc import Iterator, Sequence
from pathlib import Path

import pytest

from heming.mgr.config import PinConfig, ServeConfig
from heming.mgr.state import ClaimRequest, RunState, StateError
from heming.mgr.storage import ManagerStore
from heming.plugins import ResourceBusyError, ResourceClaimSpec
from heming_resource_gpu.plugin import GpuResourceBackendPlugin
from heming_resource_gpu.telemetry import FakeGPUProvider, TelemetryError


@pytest.mark.parametrize("strict", [False, True])
def test_missing_device_cannot_complete_a_claim(strict: bool) -> None:
    """A partial scan must leave every device unleased until enough are verified."""
    provider = FakeGPUProvider(gpu_count=2)
    backend = GpuResourceBackendPlugin(provider=provider)
    first, second = backend.discover()
    request = ResourceClaimSpec(
        lease_id="both", holder="ada", role="agent", count=2, options={"strict": strict}
    )
    provider.set_present(second.unit_id, False)
    with pytest.raises(ResourceBusyError, match="telemetry"):
        backend.claim(request)
    assert backend.status()["leased_units"] == 0

    provider.set_present(second.unit_id, True)
    allocation = backend.claim(request)
    assert allocation.unit_ids == (first.unit_id, second.unit_id)
    backend.release(request.lease_id, allocation)


@pytest.mark.parametrize("strict", [False, True])
def test_probe_failure_does_not_authorize_a_lease(strict: bool) -> None:
    """Reject unverified capacity when the driver scan fails."""

    def fail_probe(uuids: Sequence[str] | None) -> None:
        raise TelemetryError("driver unavailable")

    provider = FakeGPUProvider(gpu_count=1, on_probe=fail_probe)
    backend = GpuResourceBackendPlugin(provider=provider)
    request = ResourceClaimSpec(
        lease_id="one", holder="ada", role="agent", count=1, options={"strict": strict}
    )
    with pytest.raises(TelemetryError, match="telemetry"):
        backend.claim(request)
    assert backend.status()["leased_units"] == 0


@pytest.fixture
def gpu_run(tmp_path: Path) -> Iterator[tuple[RunState, FakeGPUProvider, str, str]]:
    """Provide two worker devices and one device reserved for a different holder."""
    provider = FakeGPUProvider(gpu_count=3)
    backend = GpuResourceBackendPlugin(provider=provider)
    first, second, reserved = backend.discover()
    config = ServeConfig(
        run_id="lease-test",
        slots={"worker": 1},
        pins={reserved.unit_id: PinConfig(owner="other")},
    )
    store = ManagerStore(tmp_path / "run", config)
    try:
        state = RunState(config, store=store, resource_backend=backend)
        yield state, provider, first.unit_id, second.unit_id
    finally:
        backend.close()
        store.close()


@pytest.mark.parametrize("unavailable", ["busy", "missing", "unknown-utilization"])
def test_claim_skips_unverified_or_busy_first_choice(
    gpu_run: tuple[RunState, FakeGPUProvider, str, str], unavailable: str
) -> None:
    """A single scan can find a later eligible device for a strict claim."""
    state, provider, first, second = gpu_run
    if unavailable == "busy":
        provider.set_device(first, memory_used_mib=2048)
    elif unavailable == "missing":
        provider.set_present(first, False)
    else:
        provider.set_device(first, utilization_pct=None)
    code, grant = state.claim_lease(
        ClaimRequest(holder="ada", resources=1, strict=True, nonblock=True)
    )
    assert code == 200
    assert grant["resource_ids"] == [second]
    assert grant["env"]["CUDA_VISIBLE_DEVICES"] == second
    assert provider.probe_count == 1


def test_busy_nonblocking_claim_never_runs_later(
    gpu_run: tuple[RunState, FakeGPUProvider, str, str],
) -> None:
    """Respect exclusions and pins and persist a terminal nonblocking refusal."""
    state, provider, first, second = gpu_run
    provider.set_device(first, memory_used_mib=2048)
    request = ClaimRequest(
        holder="ada",
        stable_id="immediate",
        resources=1,
        exclude_resource_ids=[second],
        slots={"worker": 1},
        nonblock=True,
    )
    with pytest.raises(StateError) as exc:
        state.claim_lease(request)
    assert (exc.value.status_code, exc.value.error_code) == (409, "busy")
    assert state.get_queue()["queue"] == []

    provider.set_device(first)
    state.set_slot("worker", 2)  # Trigger another scheduling pass.
    assert state.get_status()["leases"] == []
    assert state.get_slot("worker")["in_use"] == 0
    assert state.get_status()["backend_status"]["leased_units"] == 0
    _, replay = state.claim_lease(request)
    assert replay["status"] == "cancelled"
    assert replay["end_reason"] == "busy"


def test_waiting_claim_rechecks_all_candidates(
    gpu_run: tuple[RunState, FakeGPUProvider, str, str],
) -> None:
    """A waiting request holds no slots and can take a later idle candidate."""
    state, provider, first, second = gpu_run
    provider.set_device(first, memory_used_mib=2048)
    provider.set_device(second, memory_used_mib=2048)
    code, pending = state.claim_lease(
        ClaimRequest(holder="ada", resources=1, slots={"worker": 1})
    )
    assert code == 202 and pending["status"] == "queued"
    assert state.get_slot("worker")["in_use"] == 0
    provider.set_device(second)
    state.set_slot("worker", 2)
    grant = state.get_lease(pending["lease_id"], caller_id="ada", from_admin=False)
    assert grant["status"] == "granted"
    assert grant["resource_ids"] == [second]
    assert state.get_slot("worker")["holders"] == ["ada"]
