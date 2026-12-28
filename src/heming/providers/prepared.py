"""Keep private, scoped resource material sealed between prepare and activate."""

from __future__ import annotations

import json
import os

from heming.support import Resource

from .session import Json, Session, private_write, require, sha


def _scope(s: Session) -> Json:
    return {
        "version": 2,
        "registration": s.paths.registration_id,
        "generation": s.paths.generation,
        "revision": s.request.revision,
        "services": sorted(s.services),
        "members": s.receipt.agents,
    }


def stage(s: Session, files: dict[str, Json], private: Json) -> None:
    """Save a restricted projection and seal it in the registration journal.

    Parameters
    ----------
    s
        Verified provider session.
    files
        Member inputs keyed by agent ID.
    private
        Optional private reference material preserved across prepare/activate.
    """
    require(s.receipt.scope == "run" and not s.withdrawn(), "full_roster_required")
    document = {
        "scope": _scope(s),
        "resources": [
            r.model_dump(mode="json") for r in s.receipt.resources if r.key != "service"
        ],
        "files": files,
        "reference": private,
    }
    data = json.dumps(document, sort_keys=True).encode()
    path = s.paths.state / "prepared.json"
    # This stays in the provider namespace, never a worker mount or public export.
    if path.exists():
        require(
            path.resolve() == path
            and not path.stat().st_mode & 0o077
            and path.read_bytes() == data,
            "preparation_conflict",
        )
    else:
        private_write(path, data)
        info = s.paths.state.stat()
        os.chown(path, info.st_uid, info.st_gid)
    s.db.execute(
        "INSERT OR IGNORE INTO resources VALUES ('','prepared',?,'ready',NULL,NULL,NULL,?)",
        (s.request.revision, sha(data)),
    )
    _read(s)


def _read(s: Session) -> Json:
    path = s.paths.state / "prepared.json"
    require(
        s.receipt.scope == "run"
        and not s.withdrawn()
        and path.resolve() == path
        and path.is_file()
        and path.stat().st_nlink == 1
        and not path.stat().st_mode & 0o077,
        "missing_preparation",
    )
    data = path.read_bytes()
    row = s.db.execute(
        "SELECT revision,attributes FROM resources WHERE service='' AND key='prepared' AND status='ready'"
    ).fetchone()
    require(row == (s.request.revision, sha(data)), "preparation_digest")
    doc: Json = json.loads(data)
    require(doc["scope"] == _scope(s), "preparation_identity")
    return doc


def load(
    s: Session,
    *,
    skip_resources: set[tuple[str, str]] | None = None,
) -> tuple[dict[str, Json], Json]:
    """Restore this executor's prepared bindings under the journal lock.

    Parameters
    ----------
    s
        Scoped activation session with current service health observations.
    skip_resources
        Optional ``(service, key)`` pairs that activation will re-observe live
        rather than copying directly from the prepared snapshot.

    Returns
    -------
    tuple of (dict, dict)
        Restored member input files and private reference payload.
    """
    record = _read(s)
    skipped = skip_resources or set()
    for entry in record["resources"]:
        resource = Resource.model_validate(entry)
        require(
            resource.service in s.services and resource.key != "service",
            "preparation_identity",
        )
        if (resource.service, resource.key) in skipped:
            continue
        s.receipt.resources.append(resource)
    return record["files"], record["reference"]
