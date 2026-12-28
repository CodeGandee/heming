"""Manage one pinned CCCC gateway through its signed, revisioned public CLI."""

from __future__ import annotations

import json
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from heming.support_installation import ADMIN

from . import chat_keys
from .native import identity
from .session import Blocked, Json, Session, require, sha

LOCAL_GATEWAY = "http://127.0.0.1:18850"


def pin(s: Session) -> Json:
    """Select the trusted service identity before considering native resources.

    Parameters
    ----------
    s
        Registration with protected installation or remote settings.

    Returns
    -------
    dict of str to Any
        Pinned ``service_id`` and ``service_public_key``.
    """
    spec = s.request.services["cccc"]
    sid, key = spec.service_id, spec.service_public_key
    if spec.mode == "provision" or spec.installation_id:
        path = ADMIN / "cccc-service.json"
        require(path.resolve() == path and path.is_file(), "cccc_service_receipt")
        receipt = json.loads(path.read_bytes())
        require(
            (
                not spec.installation_id
                or receipt.get("installation_id") == spec.installation_id
            )
            and (not sid or sid == receipt.get("service_id"))
            and (not key or key == receipt.get("service_public_key")),
            "cccc_service_identity",
        )
        if spec.installation_id:
            ca = ADMIN / "cccc-ca.pem"
            require(
                ca.resolve() == ca
                and ca.is_file()
                and not ca.stat().st_mode & 0o022
                and receipt.get("ca_sha256") == sha(ca.read_bytes()),
                "cccc_service_trust",
            )
        sid, key = receipt["service_id"], receipt["service_public_key"]
    require(sid and key, "cccc_service_identity")
    return {"service_id": sid, "service_public_key": key}


def _admin(s: Session, *args: str, data: Json | None = None) -> Json:
    spec = s.request.services["cccc"]
    require(not s.existing, "external_ownership")
    service = pin(s)
    trust: Path | None = None
    if spec.mode == "provision":
        endpoint = LOCAL_GATEWAY
        signer = ADMIN / "cccc-admin.json"
    else:
        require(
            spec.gateway_admin_endpoint and spec.gateway_admin_ref, "cccc_gateway_admin"
        )
        endpoint = str(spec.gateway_admin_endpoint)
        signer = s.protected(str(spec.gateway_admin_ref))
        trust = s.trust("cccc")
    command = [
        "houmao-cccc-gateway",
        "admin",
        "--endpoint",
        endpoint,
        "--service-id",
        service["service_id"],
        "--service-public-key",
        service["service_public_key"],
    ]
    if trust:
        command.extend(["--ca-bundle", str(trust)])
    with chat_keys.executor_signer(signer) as local:
        command.extend(["--signer", str(local)])
        if data is None:
            return chat_keys.invoke(*command, *args)
        with tempfile.NamedTemporaryFile(dir=s.paths.state) as source:
            source.write(json.dumps(data).encode())
            source.flush()
            return chat_keys.invoke(*command, *args, "--data", source.name)


@dataclass
class Gateway:
    """Read one consistent revision and reconcile mutations against its public records."""

    session: Session
    revision: int = -1
    admins: dict[str, Json] = field(default_factory=dict)
    bindings: dict[str, Json] = field(default_factory=dict)
    clients: dict[str, Json] = field(default_factory=dict)

    def _list(self, resource: str, field_name: str, count: int) -> dict[str, Json]:
        records: dict[str, Json] = {}
        cursors: set[str] = set()
        args: list[str] = []
        while True:
            page = _admin(self.session, resource, "list", "--limit", "100", *args)
            if page.get("revision") != self.revision:
                raise Blocked("cccc_revision_conflict", retryable=True)
            require(isinstance(page.get("items"), list), "cccc_inventory")
            for item in page["items"]:
                require(
                    isinstance(item, dict)
                    and isinstance(item.get(field_name), str)
                    and item[field_name] not in records
                    and type(item.get("revision")) is int
                    and 0 <= item["revision"] <= self.revision,
                    "cccc_inventory",
                )
                records[item[field_name]] = item
            cursor = page.get("next_cursor")
            if cursor is None:
                require(len(records) == count, "cccc_inventory")
                return records
            require(
                isinstance(cursor, str)
                and cursor
                and cursor not in cursors
                and 0 < len(records) < count
                and page["items"],
                "cccc_inventory",
            )
            cursors.add(cursor)
            args = ["--cursor", cursor]

    def refresh(self) -> None:
        """Verify protected administration and obtain a consistent paginated snapshot."""
        for _ in range(3):
            status = _admin(self.session, "status")
            counts = status.get("counts", {})
            require(
                status.get("mode") == "keyed"
                and status.get("service_id") == pin(self.session)["service_id"]
                and type(status.get("revision")) is int
                and status["revision"] >= self.revision
                and counts.get("keys", 0) > 0,
                "cccc_gateway_admin",
            )
            self.revision = status["revision"]
            try:
                admins = self._list("keys", "key_id", counts["keys"])
                bindings = self._list("bindings", "binding_id", counts["bindings"])
                clients = self._list("clients", "enrollment_id", counts["clients"])
            except Blocked as exc:
                if exc.code != "cccc_revision_conflict":
                    raise
                continue
            self.admins, self.bindings, self.clients = admins, bindings, clients
            return
        raise Blocked("cccc_revision_conflict", retryable=True)

    def _check_key(self, eid: str, key_id: str) -> None:
        require(
            key_id not in self.admins
            and all(
                client["key_id"] != key_id
                for identifier, client in self.clients.items()
                if identifier != eid
            ),
            "cccc_client_key_reuse",
        )

    def _change(
        self,
        resource: str,
        action: str,
        identifier: str,
        *args: str,
        data: Json | None = None,
    ) -> None:
        s = self.session
        s.wrote = True
        payload = json.dumps(
            {"data": data, "args": list(args), "service": pin(s)}, sort_keys=True
        )
        row = s.db.execute(
            "INSERT INTO chat_mutations(resource,action,identifier,request,expected_revision) VALUES(?,?,?,?,?)",
            (resource, action, identifier, payload, self.revision),
        )
        old = self.revision
        try:
            result = _admin(
                s, resource, action, *args, "--expected-revision", str(old), data=data
            )
        except Blocked as exc:
            if not exc.retryable:
                raise
            self.refresh()
            if self.revision == old:
                raise
            # Never issue the same mutation blindly. The caller now checks
            # the entire affected resource before making another decision.
            return
        require(
            result.get("mode") == "keyed" and result.get("revision") == old + 1,
            "cccc_admin_commit",
        )
        s.db.execute(
            "UPDATE chat_mutations SET committed_revision=? WHERE rowid=?",
            (old + 1, row.lastrowid),
        )
        self.revision = old + 1
        if action == "create":
            require(data and result.get("binding") == data, "cccc_binding_conflict")
            self.bindings[identifier] = {
                **(data or {}),
                "retired": False,
                "revision": self.revision,
            }
        elif action in {"enroll", "rotate"}:
            desc = result["descriptor"]
            require(
                desc["binding"]
                == _binding(self.bindings[desc["binding"]["binding_id"]])
                and all(desc.get(k) == v for k, v in pin(s).items()),
                "cccc_descriptor_conflict",
            )
            self.clients[identifier] = {
                **{
                    k: desc[k]
                    for k in (
                        "enrollment_id",
                        "principal_id",
                        "client_type",
                        "actions",
                        "key_id",
                    )
                },
                "binding_id": desc["binding"]["binding_id"],
                "revision": self.revision,
                "revoked": False,
            }
        elif action == "revoke":
            self.clients[identifier].update(revoked=True, revision=self.revision)
        else:
            self.bindings[identifier].update(retired=True, revision=self.revision)

    def ensure(self, key: str, binding: Json, public: str, operator: bool) -> Json:
        """Enforce registration ownership and recover equivalent lost replies.

        Parameters
        ----------
        key
            Resource intent key.
        binding
            Native group and actor scope.
        public
            Client OpenSSH Ed25519 public key.
        operator
            Whether this enrollment is a standalone operator or managed worker.

        Returns
        -------
        dict of str to Any
            Verified public enrollment descriptor.
        """
        s = self.session
        bid = binding["binding_id"]
        eid = identity(s, "enrollment/" + key)
        client = {
            "enrollment_id": eid,
            "binding_id": bid,
            "principal_id": identity(s, "principal/" + key),
            "client_type": "standalone" if operator else "managed",
            "actions": chat_keys.OPERATOR_ACTIONS
            if operator
            else chat_keys.WORKER_ACTIONS,
        }
        for _ in range(6):
            self._check_key(eid, chat_keys.fingerprint(public))
            bound = self.bindings.get(bid)
            if bound is None:
                require(
                    s.applying and (s.lookup(key) or ("",))[0] == "intent",
                    "cccc_binding_missing",
                )
                self._change("bindings", "create", bid, data=binding)
                continue
            require(
                _binding(bound) == binding and bound.get("retired") is False,
                "cccc_binding_conflict",
            )
            actual = self.clients.get(eid)
            if actual is None:
                require(
                    s.applying and (s.lookup(key) or ("",))[0] == "intent",
                    "cccc_enrollment_missing",
                )
                self._change(
                    "clients", "enroll", eid, data={**client, "public_key": public}
                )
                continue
            require(
                all(actual.get(k) == v for k, v in client.items())
                and actual.get("revoked") is False
                and actual.get("key_id") == chat_keys.fingerprint(public),
                "cccc_client_conflict",
            )
            if s.applying:
                # A lost reply can be recovered from a matched public row. Keep
                # the originating revision, even after unrelated later writes.
                for action, identifier, observed in (
                    ("create", bid, bound["revision"]),
                    ("enroll", eid, actual["revision"]),
                ):
                    s.db.execute(
                        "UPDATE chat_mutations SET committed_revision=? "
                        "WHERE identifier=? AND action=? AND expected_revision=? AND committed_revision IS NULL",
                        (observed, identifier, action, observed - 1),
                    )
            return {
                **pin(s),
                "binding": binding,
                **{k: v for k, v in client.items() if k != "binding_id"},
                "key_id": actual["key_id"],
            }
        raise Blocked("cccc_revision_conflict", retryable=True)

    def confirm(self, descriptor: Json) -> None:
        """Verify public registration evidence against a live administration snapshot.

        Parameters
        ----------
        descriptor
            Public descriptor stored during the previous preparation.
        """
        binding = descriptor["binding"]
        self._check_key(descriptor["enrollment_id"], descriptor["key_id"])
        current = self.bindings.get(binding["binding_id"], {})
        enrollment = self.clients.get(descriptor["enrollment_id"], {})
        require(
            _binding(current) == binding
            and current.get("retired") is False
            and enrollment.get("revoked") is False
            and enrollment.get("binding_id") == binding["binding_id"]
            and all(
                enrollment.get(k) == descriptor[k]
                for k in ("key_id", "principal_id", "actions", "client_type")
            )
            and all(descriptor.get(k) == v for k, v in pin(self.session).items()),
            "cccc_activation_conflict",
        )

    def rotate(self, descriptor: Json, public: str) -> None:
        """Replace only the matching client's key under one revision.

        Parameters
        ----------
        descriptor
            Last verified enrollment descriptor.
        public
            Newly approved client public key.
        """
        eid = descriptor["enrollment_id"]
        new = chat_keys.fingerprint(public)
        for _ in range(3):
            self._check_key(eid, new)
            client = self.clients[eid]
            require(
                client.get("revoked") is False
                and client["binding_id"] == descriptor["binding"]["binding_id"]
                and all(
                    client[k] == descriptor[k]
                    for k in ("principal_id", "client_type", "actions")
                ),
                "cccc_client_conflict",
            )
            if client["key_id"] == new:
                return
            require(client["key_id"] == descriptor["key_id"], "cccc_client_conflict")
            self._change("clients", "rotate", eid, eid, "--public-key", public)
        raise Blocked("cccc_revision_conflict", retryable=True)

    def withdraw(self, descriptor: Json) -> None:
        """Disable only owned access and leave shared binding dependents intact.

        Parameters
        ----------
        descriptor
            Verified enrollment and its binding, retained across interruptions.
        """
        eid = descriptor["enrollment_id"]
        bid = descriptor["binding"]["binding_id"]
        for _ in range(4):
            client = self.clients.get(eid, {})
            bound = self.bindings.get(bid, {})
            require(
                _binding(bound) == descriptor["binding"]
                and client.get("binding_id") == bid
                and all(
                    client.get(k) == descriptor[k]
                    for k in ("key_id", "principal_id", "client_type", "actions")
                )
                and all(descriptor.get(k) == v for k, v in pin(self.session).items()),
                "cccc_client_conflict",
            )
            if client.get("revoked") is False:
                self._change("clients", "revoke", eid, eid)
                continue
            require(client.get("revoked") is True, "cccc_revocation_unconfirmed")
            if bound["retired"] or any(
                c["binding_id"] == bid and not c["revoked"]
                for c in self.clients.values()
            ):
                return
            self._change("bindings", "retire", bid, bid)
        raise Blocked("cccc_revision_conflict", retryable=True)


def _binding(record: Json) -> Json:
    return {k: v for k, v in record.items() if k not in {"retired", "revision"}}


def gateway(s: Session) -> Gateway:
    """Return the authenticated administration snapshot for this locked operation.

    Parameters
    ----------
    s
        Current registration session.

    Returns
    -------
    Gateway
        Cached or freshly synchronized gateway snapshot.
    """
    if s.chat_gateway is None:
        instance = Gateway(s)
        instance.refresh()
        s.chat_gateway = instance
    return s.chat_gateway
