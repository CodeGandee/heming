"""External operator and limited participant commands."""

import json
import os
from pathlib import Path
from typing import Any

import click

from heming.fleet.common import read_yaml
from heming.service_protocol import Enrollment, call, client_file

from . import containers as c
from .service_access import enroll
from .service_lifecycle import operate
from .service_plan import load, locked, stage
from .support_inputs import checked_path, require


class _ServiceGroup(click.Group):
    def invoke(self, ctx: click.Context) -> Any:
        try:
            return super().invoke(ctx)
        except click.ClickException:
            raise
        except PermissionError:
            raise click.ClickException("Service access denied") from None
        except OSError:
            raise click.ClickException("Service or local state unavailable") from None
        except Exception:  # noqa: BLE001 - keep credentials and private inputs out of errors
            raise click.ClickException(
                "Invalid service request or deployment state"
            ) from None


@click.group("task-service", cls=_ServiceGroup)
def task_service() -> None:
    """Manage an independent task instance."""


def _register_plan(action: str) -> None:
    @task_service.command(action)
    @click.option("--definition", type=click.Path(path_type=Path), required=True)
    @click.option("--target", type=click.Path(path_type=Path), required=True)
    @click.option("--state-dir", type=click.Path(path_type=Path), required=True)
    def command(state_dir: Path, definition: Path, target: Path) -> None:
        click.echo(
            json.dumps(stage(state_dir, definition, target, dry=action == "plan"))
        )


for _action in ("plan", "stage"):
    _register_plan(_action)


@click.group("participant", cls=_ServiceGroup)
def participant() -> None:
    """Submit or retrieve work with a human participant grant."""


def _register_operator(action: str) -> None:
    @task_service.command(action)
    @click.option("--state-dir", type=click.Path(path_type=Path), required=True)
    def command(state_dir: Path) -> None:
        click.echo(json.dumps(operate(state_dir, action)))


for _action in (
    "start",
    "status",
    "open",
    "hold",
    "resume",
    "close",
    "drain",
    "retire",
    "participants",
):
    _register_operator(_action)


@task_service.command("replace")
@click.option("--state-dir", type=click.Path(path_type=Path), required=True)
@click.option("--role", required=True)
@click.option("--generation", type=click.IntRange(min=2), required=True)
def replacement(state_dir: Path, role: str, generation: int) -> None:
    """Replace the specified service role under its original plan."""
    click.echo(
        json.dumps(operate(state_dir, "replace", role=role, generation=generation))
    )


@task_service.command("enroll")
@click.option("--state-dir", type=click.Path(path_type=Path), required=True)
@click.option("--grant", type=click.Path(path_type=Path), required=True)
@click.option("--client-out", type=click.Path(path_type=Path), required=True)
def human(state_dir: Path, grant: Path, client_out: Path) -> None:
    """Issue or recover an explicit human client. Runs use their protected plan."""
    spec = Enrollment.model_validate(read_yaml(grant))
    require(spec.kind == "human", "organization requires verified binding")
    checked_path(client_out)
    require(not client_out.is_relative_to(state_dir), "credential inside deployment")
    with locked(state_dir):
        plan = load(state_dir)
        require(
            not client_out.is_relative_to(plan.entry),
            "credential inside participant directory",
        )
        client = enroll(plan, spec)
        if client_out.exists():
            old = client_file(client_out, reader=spec.uid)
            require(
                old["grant"] == client["grant"]
                and old["scope"]["registration"] == client["scope"]["registration"],
                "client owner changed",
            )
        if spec.uid == os.geteuid():
            c.save(client_out, client)
        else:
            from heming.task_client import _put

            _put(client_out, json.dumps(client).encode(), spec.uid)
    click.echo(json.dumps({"id": spec.id}))


@task_service.command("revoke")
@click.option("--state-dir", type=click.Path(path_type=Path), required=True)
@click.option("--id", "pid", required=True)
def revoke(state_dir: Path, pid: str) -> None:
    """Revoke a single participant grant."""
    click.echo(json.dumps(operate(state_dir, "revoke", id=pid)))


def _participant(action: str) -> None:
    @participant.command(action)
    @click.option("--client", type=click.Path(path_type=Path), required=True)
    @click.option("--key")
    @click.option("--handle")
    @click.option("--operation")
    @click.option("--target")
    @click.option("--input", "source", type=click.Path(path_type=Path))
    def command(
        client: Path,
        key: str | None,
        handle: str | None,
        operation: str | None,
        target: str | None,
        source: Path | None,
    ) -> None:
        """Use an immutable task input or query its existing key or handle."""
        cfg = client_file(client)
        require(
            cfg["grant"]["kind"] == "human" and bool(key) != bool(handle),
            "select key or handle",
        )
        data: dict[str, Any] = {"key": key} if key else {"handle": handle}
        if action == "request":
            if not (operation and key and target and source):
                raise click.UsageError("request needs operation, target, key and input")
            data.update(operation=operation, target=target, input=read_yaml(source))
        else:
            require(not any((operation, target, source)), "lookup only")
        click.echo(json.dumps(call(cfg, action, **data)))


for _method in ("request", "status", "result"):
    _participant(_method)


@task_service.command("supervise")
@click.option("--run-dir", type=click.Path(path_type=Path), required=True)
@click.option("--once", is_flag=True)
def supervise(run_dir: Path, once: bool) -> None:
    """Renew one enrollment only while its verified worker wave is live."""
    import fcntl
    import time

    from .deployment import Deployment
    from .service_enrollment import synchronize

    while True:
        with checked_path(run_dir / "support/operator.lock").open("a") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            interval = synchronize(Deployment.load(run_dir))
        if once or not interval:
            click.echo(json.dumps({"renew_after_seconds": interval}))
            return
        time.sleep(interval)
