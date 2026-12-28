"""Check readiness and advertised origins of each local Heming support installation."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import Mock

import pytest

from heming.providers.session import Blocked
from heming.support_installation import Invalid, installation_alias
from heming_support_mgr.runtime import services


def test_database_boot_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    """Allow a startup probe to retry while the local server opens its socket."""
    query = Mock(side_effect=[Blocked("postgres_command"), "1"])
    monkeypatch.setattr(services, "_pg", query)
    assert not services._probe("postgres", None)
    assert services._probe("postgres", None)


@pytest.mark.parametrize("identity", ["blue.1", "red_1"])
def test_advertised_origins(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, identity: str
) -> None:
    """Expose Git and JMAP through the selected alias and reject a foreign store."""
    monkeypatch.setenv("HEMING_INSTALLATION_ID", identity)
    monkeypatch.setattr(services, "DATA", tmp_path)
    monkeypatch.setattr(services, "_identity", lambda _: (os.getuid(), os.getgid()))
    monkeypatch.setattr(services, "_secret", lambda *_: "test")
    for service in ("forgejo", "stalwart"):
        (tmp_path / service / "state").mkdir(parents=True)
    origin = "http://" + installation_alias(identity)
    assert origin.startswith("http://heming-")
    conf = Path(services._forgejo()[-1])
    lines = conf.read_text().splitlines()
    assert "APP_NAME = Heming" in lines
    assert "ROOT_URL = " + origin + ":3000/" in lines
    assert services._forgejo()[-1] == str(conf)

    (tmp_path / "stalwart/.initialized").touch()
    spawn = Mock()
    monkeypatch.setattr(services, "_spawn", spawn)
    monkeypatch.setattr(services, "_wait", Mock())
    services._start("stalwart", None, 0)
    assert spawn.call_args.args[2]["STALWART_PUBLIC_URL"] == origin + ":8080"

    monkeypatch.setenv("HEMING_INSTALLATION_ID", "another")
    with pytest.raises(Invalid, match="installation origin"):
        services._forgejo()
