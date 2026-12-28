"""Small scoped transport for the host resource authority."""

import json
from pathlib import Path
from typing import Any
from uuid import uuid4

from heming.host_resources import ResourceClient, ResourceError
from heming.mgr.client import UnixHTTPConnection

from .contracts import (
    Document,
    PoolOperation,
    PoolReceipt,
    PoolRequest,
    Receipt,
    Request,
    parse_contract,
)


class HostError(ValueError):
    """Definitive host refusal, separate from uncertain transport failures."""

    def __init__(self, code: str, status: int) -> None:
        super().__init__(code)
        self.code = code
        self.status = status


def _post(path: Path, timeout: float, route: str, body: bytes) -> Document:
    conn = UnixHTTPConnection(str(path), timeout=timeout)
    try:
        conn.request("POST", route, body, {"Content-Type": "application/json"})
        reply = conn.getresponse()
        data: Document = json.loads(reply.read())
        if reply.status != 200:
            raise HostError(data.get("error", "host request rejected"), reply.status)
        return data
    finally:
        conn.close()


class PoolClient:
    """Manage physical membership independently of any registered run."""

    def __init__(self, socket_path: Path, *, timeout: float = 120) -> None:
        self.path = socket_path
        self.timeout = timeout

    def call(
        self, operation: PoolOperation, *, request_id: str | None = None, **payload: Any
    ) -> Document:
        """Send an exact pool request and check its matching administration receipt."""
        try:
            req = PoolRequest(
                version="v1",
                operation=operation,
                request_id=uuid4().hex if request_id is None else request_id,
                payload=payload,
            )
        except ValueError:
            raise HostError("invalid_or_conflicting_request", 409) from None
        data = _post(
            self.path, self.timeout, "/v1/pool", req.model_dump_json().encode()
        )
        return parse_contract(PoolReceipt, data).check(req)


class HostClient:
    """Connect to one scoped socket or the private operator endpoint."""

    def __init__(
        self,
        socket_path: Path,
        registration: str,
        generation: int,
        *,
        timeout: float = 30,
        role: str = "agent",
        purpose: str | None = None,
    ) -> None:
        self.path = socket_path
        self.registration = registration
        self.generation = generation
        self.role = role
        self.purpose = purpose
        self.timeout = timeout

    def call(
        self, operation: str, *, request_id: str | None = None, **payload: Any
    ) -> Document:
        """Call a single host operation and validate the echoed request identity."""
        req = Request(
            version="v1",
            registration=self.registration,
            generation=self.generation,
            operation=operation,
            request_id=uuid4().hex if request_id is None else request_id,
            payload=payload,
        )
        if self.purpose:
            client = ResourceClient(
                self.path, self.registration, self.role, self.generation
            )
            try:
                result = client.provider(self.purpose, req.model_dump(mode="json"))
            except ResourceError as exc:
                raise HostError(
                    str(exc),
                    {"denied": 403, "conflict": 409, "not_found": 404}.get(
                        str(exc), 503
                    ),
                ) from None
            if "error" in result:
                raise HostError(result["error"], result["status"])
            return result["result"]
        data = _post(
            self.path, self.timeout, "/v1/request", req.model_dump_json().encode()
        )
        return parse_contract(Receipt, data).check(req)
