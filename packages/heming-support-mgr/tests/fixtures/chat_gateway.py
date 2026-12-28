"""Protocol-level fake for native Web administration and the signed CLI boundary."""

from __future__ import annotations

import base64
import json
from hashlib import md5
from pathlib import Path
from typing import Any

import pytest

from heming.providers import chat, chat_admin, chat_keys
from heming.providers.session import (
    Blocked,
    Json,
    Session,
    private_write,
    sha,
)

PIN = {
    "service_id": "site-gateway",
    "service_public_key": base64.b64encode(b"k" * 32).decode(),
}


def public(label: str) -> str:
    """Build a deterministic public key fixture for one role."""
    return (
        "ssh-ed25519 "
        + base64.b64encode(
            b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
            + sha(label.encode())[:32].encode()
        ).decode()
    )


class Chat:
    """Keep revisioned membership, subscriptions, and role-specific CLI receipts."""

    def __init__(self) -> None:
        self.groups: list[Json] = []
        self.actors: dict[str, list[Json]] = {}
        self.clients: dict[str, Json] = {}
        self.admin_key = chat_keys.fingerprint(public("site-admin"))
        self.bindings: dict[str, Json] = {}
        self.revision = 0
        self.history: list[Json] = []
        self.sends: list[Json] = []
        self.writes: list[str] = []
        self.delivery_records: list[Json] = []
        self.delivery_truncated = False
        self.error = ""
        self.calls: list[tuple[str, ...]] = []
        self.page_size = 100

    @property
    def grants(self) -> dict[str, Json]:
        """Return only live enrollments by group and actor."""
        return {
            b["actor_id"] + ("-" + b["group_id"] if b["group_id"] != "g1" else ""): c
            for c in self.clients.values()
            if not c["revoked"]
            for b in [self.bindings[c["binding_id"]]]
        }

    def bind(self, mp: pytest.MonkeyPatch) -> None:
        """Route only the external interfaces to a controlled fake."""
        mp.setattr(chat, "http", self)
        mp.setattr(chat_keys, "invoke", self.cli)
        mp.setattr(chat_admin, "_admin", self.admin)
        mp.setattr(chat_admin, "pin", lambda s: PIN)
        mp.setattr(chat, "_worker_keys", self.workers)

    def workers(self, s: Session) -> Json:
        """Publish role-separated test worker public keys."""
        return {
            "keys": {
                a.agent_id: public(s.request.registration_id + a.agent_id)
                for a in s.request.agents
            }
        }

    def __call__(self, url: str, path: str, **kwargs: Any) -> Json:
        del url
        data = kwargs.get("body", {})
        result: Json = {}
        if path.endswith("/identity"):
            return {
                "protocol_version": 1,
                "service_id": PIN["service_id"],
                "incarnation": "test",
            }
        if kwargs.get("method", "GET") == "GET":
            if path.endswith("session"):
                result = {
                    "web_access_session": {
                        "is_admin": True,
                        "principal_kind": "token",
                        "bootstrap_required": False,
                    }
                }
            elif path.endswith("ping"):
                result = {"daemon": {"ipc_v": 1}, "web": {"read_only": False}}
            elif path.endswith("groups"):
                result = {"groups": self.groups}
            elif path.endswith("/actors"):
                result = {"actors": self.actors.get(path, [])}
            else:
                result = {
                    "group": next(
                        g for g in self.groups if g["group_id"] == path.split("/")[-1]
                    )
                }
        else:
            self.writes.append(path)
            if path.endswith("groups"):
                self.groups.append(
                    {
                        "group_id": f"g{len(self.groups) + 1}",
                        "state": "active",
                        "generation": "group-1",
                        **data,
                    }
                )
                if self.error == "lost-group":
                    raise TimeoutError
            elif path.endswith("actors"):
                assert data["enabled"] is False and data["command"] == []
                self.actors.setdefault(path, []).append(
                    {
                        "id": data["actor_id"],
                        "running": False,
                        "generation": "generation-" + data["actor_id"],
                        **data,
                    }
                )
            else:
                raise AssertionError(path)
        return {"ok": True, "result": result}

    def admin(
        self, s: Session, resource: str, *args: str, data: Json | None = None
    ) -> Json:
        """Check revision discipline and emulate committed writes with lost replies."""
        del s
        if self.error == "offline":
            raise OSError("secret-should-never-appear")
        if resource == "status":
            return {
                "service_id": PIN["service_id"],
                "mode": "open" if self.error == "open" else "keyed",
                "counts": {
                    "keys": 1,
                    "bindings": len(self.bindings),
                    "clients": len(self.clients),
                },
                "revision": self.revision,
            }
        table = {
            "keys": {self.admin_key: {"key_id": self.admin_key, "revision": 0}},
            "bindings": self.bindings,
            "clients": self.clients,
        }[resource]
        if args[0] == "list":
            start = int(args[-1]) if "--cursor" in args else 0
            rows = list(table.values())
            stop = start + self.page_size
            if start and self.error == "stale-page":
                self.error = ""
                self.revision += 1
            return {
                "items": rows[start:stop],
                "revision": self.revision,
                "next_cursor": str(stop) if stop < len(rows) else None,
            }
        assert int(args[-1]) == self.revision and "private_key" not in json.dumps(data)
        self.revision += 1
        if self.error == "race":
            self.error = ""
            raise Blocked("cccc_revision_conflict", retryable=True)
        self.writes.append(args[0])
        reply: Json = {"revision": self.revision, "mode": "keyed"}
        if args[0] == "create":
            assert data
            self.bindings[data["binding_id"]] = {
                **data,
                "retired": False,
                "revision": self.revision,
            }
            reply["binding"] = data
        elif args[0] in {"enroll", "rotate"}:
            if data:
                entry = dict(data)
                key = entry.pop("public_key")
            else:
                entry = dict(self.clients[args[1]])
                key = args[3]
            entry.update(
                key_id=chat_keys.fingerprint(key), revoked=False, revision=self.revision
            )
            self.clients[entry["enrollment_id"]] = entry
            reply["descriptor"] = self.descriptor(entry)
        elif args[0] == "revoke":
            self.clients[args[1]].update(revoked=True, revision=self.revision)
        elif args[0] == "retire":
            self.bindings[args[1]].update(retired=True, revision=self.revision)
        else:
            raise AssertionError(args)
        if self.error == "lost-" + args[0]:
            raise TimeoutError
        return reply

    def descriptor(self, c: Json) -> Json:
        """Reproduce the gateway public descriptor shape."""
        binding = self.bindings[c["binding_id"]]
        return {
            **PIN,
            "binding": {
                k: v for k, v in binding.items() if k not in {"retired", "revision"}
            },
            **{
                k: v
                for k, v in c.items()
                if k not in {"revoked", "binding_id", "revision"}
            },
        }

    def cli(
        self, *args: str, directory: Path | None = None, body: str | None = None
    ) -> Json:
        """Emulate the client-only commands, with no worker profile fallback."""
        self.calls.append(args)

        def path(flag: str) -> Path:
            return Path(args[args.index(flag) + 1])

        if "generate" in args:
            private_write(
                path("--output"),
                json.dumps(
                    {
                        "private_key": "private-fake",
                        "public_key": public(str(path("--output"))),
                    }
                ).encode(),
            )
            return {}
        if "export" in args:
            return {
                "public_key": json.loads(path("--signer").read_bytes())["public_key"]
            }
        if "import" in args:
            desc = json.loads(path("--descriptor").read_bytes())
            assert desc["key_id"] == chat_keys.fingerprint(
                json.loads(path("--signer").read_bytes())["public_key"]
            )
            common = {
                **desc["binding"],
                "service_id": desc["service_id"],
                "endpoint": args[args.index("--endpoint") + 1],
            }
            private_write(
                path("--output"),
                json.dumps(
                    {
                        **common,
                        "enrollment_id": desc["enrollment_id"],
                        "server_public_key": desc["service_public_key"],
                        "private_key": "private-fake",
                    }
                ).encode(),
            )
            if "--profile-output" in args:
                assert desc["client_type"] == "standalone"
                private_write(
                    path("--profile-output"),
                    json.dumps({**common, "schema_version": 2}).encode(),
                )
            return {**common, "enrollment_id": desc["enrollment_id"]}
        assert directory is not None
        profile = json.loads((directory / (args[2] + ".json")).read_bytes())
        client = self.clients[
            json.loads(Path(profile["credential_ref"]).read_bytes())["enrollment_id"]
        ]
        assert not client["revoked"]
        if args[4] == "discovery":
            return {
                **profile,
                "protocol_version": 2,
                "operations": [] if self.error == "legacy" else client["actions"],
            }
        assert args[4] == "chat" and profile["actor_id"] == "admin-operator"
        if self.error == "offline":
            raise OSError()
        group = profile["group_id"]
        cmd = args[5]
        if cmd == "members":
            return {"members": []}
        if cmd == "send":
            recipients = [args[i + 1] for i, v in enumerate(args) if v == "--to"]
            assert body and body not in args
            op = args[args.index("--operation-id") + 1]
            event = {
                "id": "sent" + str(len(self.sends)),
                "operation": op,
                "group_id": group,
                "by": "admin-operator",
                "ts": "now",
                "data": {"to": recipients, "text": body},
            }
            self.sends.append(event)
            self.history.append(event)
            if self.error == "lost-send":
                raise TimeoutError
            return {"status": "stored", "handle": event["id"], "operation_id": op}
        if cmd == "reconcile":
            event = next(
                e
                for e in self.sends
                if e["group_id"] == group and e["operation"] == args[6]
            )
            return {
                "status": "stored",
                "handle": event["id"],
                "operation_id": event["operation"],
            }

        def preview(e: Json) -> Json:
            text = e["data"]["text"]
            return {
                "handle": e["id"],
                "sender": e["by"],
                "timestamp": e["ts"],
                "preview": text[:50],
                "preview_truncated": len(text) > 50,
                "body_md5": md5(text.encode(), usedforsecurity=False).hexdigest(),
            }

        if cmd == "inbox":
            return {
                "messages": [
                    preview(e)
                    for e in self.history
                    if e["group_id"] == group and "admin-operator" in e["data"]["to"]
                ],
                "next_cursor": None,
            }
        event = next(
            e for e in self.history if e["group_id"] == group and e["id"] == args[6]
        )
        if cmd == "preview":
            if self.error == "stale":
                self.error = ""
                raise Blocked("cccc_stale_handle")
            return preview(event)
        if cmd == "get-body":
            return {"body": event["data"]["text"]}
        assert cmd == "progress"
        actors = event["data"]["to"]
        if self.error == "foreman":
            actors = actors[:1]
        rows = [
            {
                "actor_id": a,
                "actor_generation": "generation-" + a,
                "inbox_state": "available_read"
                if self.error == "available_read"
                else "available_unread",
            }
            for a in actors
        ]
        if self.delivery_records and isinstance(
            self.delivery_records[0].get("retrieved"), bool
        ):
            for item in rows:
                item["retrieved"] = self.delivery_records[0]["retrieved"]
        copies = [
            {**row, "event_id": event["id"], **extra}
            for row in rows
            for extra in self.delivery_records or [{}]
        ]
        if self.error == "pending":
            copies = []
        offset = int(args[-1]) if "--cursor" in args else 0
        end = offset + self.page_size
        return {
            "handle": event["id"],
            "progress": {
                "recipient_count": len(rows),
                "coverage": {"vendor": "complete"},
                "recipients": rows[offset:end],
                "next_cursor": str(end) if end < len(rows) else None,
            },
            "deliveries": copies,
            "has_more": self.delivery_truncated,
        }
