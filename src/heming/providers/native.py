"""Private HTTP operations for the native providers."""

from __future__ import annotations

import base64
import json
import ssl
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

from heming.service_bindings import checked_endpoint
from heming.support import resolve_service_plugin, support_ports
from heming.support_installation import ADMIN

from .session import Blocked, Json, Session, require, sha


def identity(session: Session, resource: str) -> str:
    """Build a deterministic provider-safe run name.

    Parameters
    ----------
    session
        Run session supplying registration identity.
    resource
        Logical resource key.

    Returns
    -------
    str
        Opaque name scoped to the fleet, run, and registration.
    """
    r = session.request
    return (
        "heming"
        + sha(f"{r.fleet_id}/{r.run_id}/{r.registration_id}/{resource}".encode())[:24]
    )


def origin(session: Session, name: str) -> str:
    """Return the private provider origin.

    Parameters
    ----------
    session
        Run context.
    name
        Selected provider name.

    Returns
    -------
    str
        Container loopback or the explicit attachment management route.
    """
    spec = session.request.services[name]
    require(spec.provisioning == "managed", "external_ownership")
    if spec.mode == "attach":
        require(spec.admin_endpoint, "missing_admin_endpoint")
        require(
            urlsplit(str(spec.admin_endpoint)).scheme == "https",
            "insecure_administration",
        )
        return str(spec.admin_endpoint).rstrip("/")
    ports = support_ports()
    require(name in ports, "unknown_provider")
    return f"http://127.0.0.1:{ports[name]}"


def consumer(session: Session, name: str) -> str:
    """Return the protected operator's consumer URL for an attached provider.

    Parameters
    ----------
    session
        Selected provider session.
    name
        Logical service key.

    Returns
    -------
    str
        Explicit operator view or effective consumer endpoint.
    """
    spec = session.request.services[name]
    data = session.inputs(name) if spec.credential_ref else {}
    url = data.get("consumer_endpoint", spec.relay_upstream or spec.endpoint)
    if spec.relay_upstream:
        require(url == spec.relay_upstream, "relay_upstream_conflict")
    plugin = resolve_service_plugin(name, spec.kind)
    kind = (
        plugin.kind
        if plugin is not None
        else {
            "git": "git",
            "forgejo": "git",
            "cccc": "cccc",
            "stalwart": "jmap",
            "observer": "observer",
            "postgres": "postgresql",
        }.get(name, "observer")
    )
    checked_endpoint(url, kind)
    require(
        urlsplit(url).scheme in {"https", "ssh", "postgresql"}
        or spec.mode == "provision"
        or bool(spec.installation_id)
        or bool(spec.relay_upstream),
        "insecure_consumer",
    )
    return str(url)


def private_token(s: Session, name: str) -> str:
    """Load the separate bearer credential for authenticated management requests.

    Parameters
    ----------
    s
        Active session.
    name
        Logical service key.

    Returns
    -------
    str
        HTTP ``Authorization`` header value.
    """
    token = s.inputs(name).get("admin", {}).get("token")
    require(isinstance(token, str) and token, "admin_credential")
    return "Bearer " + str(token)


def administrator(session: Session, name: str) -> tuple[str, str]:
    """Load one selected provider credential.

    Parameters
    ----------
    session
        Run context.
    name
        Selected provider key.

    Returns
    -------
    tuple of (str, str)
        Private administrator username and password.
    """
    spec = session.request.services[name]
    require(spec.provisioning == "managed", "external_ownership")
    path = ADMIN / f"{name}.json"
    if spec.mode == "attach":
        data = session.inputs(name).get("admin", {})
    else:
        require(
            not path.is_symlink() and path.stat().st_mode & 0o077 == 0,
            "admin_permissions",
        )
        data = json.loads(path.read_text())
    require(
        all(
            isinstance(data.get(field), str) and data[field]
            for field in ("username", "password")
        ),
        "admin_credential",
    )
    return str(data["username"]), data["password"]


def basic(credentials: tuple[str, str]) -> str:
    """Encode HTTP Basic authentication.

    Parameters
    ----------
    credentials
        Username and password pair.

    Returns
    -------
    str
        Private ``Authorization`` header value.
    """
    return "Basic " + base64.b64encode(":".join(credentials).encode()).decode()


def http(
    url: str,
    path: str,
    *,
    method: str = "GET",
    auth: str | None = None,
    body: Json | None = None,
    absent: tuple[int, ...] = (),
    trust: Path | None = None,
    discovery: bool = False,
) -> Any:
    """Issue a bounded direct request, allowing one same-origin JMAP discovery redirect.

    Parameters
    ----------
    url
        Trusted service origin.
    path
        Request path appended to ``url``.
    method
        HTTP verb.
    auth
        Optional ``Authorization`` header value.
    body
        Optional JSON request body.
    absent
        HTTP status codes treated as absence (returning ``None``).
    trust
        Optional CA certificate bundle for TLS verification.
    discovery
        Whether to follow a single same-origin JMAP discovery redirect.

    Returns
    -------
    Any
        Decoded native JSON response or ``None`` on an allowed absence.
    """
    parts = urlsplit(url)
    require(
        parts.hostname and not parts.username and parts.scheme in {"https", "http"},
        "invalid_endpoint",
    )
    root = f"{parts.scheme}://{parts.netloc}"
    target = (parts.path.rstrip("/") + path if path else parts.path) or "/"
    require(
        target.startswith("/") and not target.startswith("//"), "invalid_request_path"
    )
    client: HTTPConnection
    if parts.scheme == "https":
        try:
            context = ssl.create_default_context(cafile=trust)
        except (OSError, ValueError):
            raise Blocked("provider_trust") from None
        client = HTTPSConnection(
            str(parts.hostname),
            parts.port,
            timeout=15,
            context=context,
        )
    else:
        client = HTTPConnection(str(parts.hostname), parts.port, timeout=15)
    try:
        headers = {
            "Origin": root,
            "Referer": root + "/",
            "Content-Type": "application/json",
        }
        if auth:
            headers["Authorization"] = auth
        client.request(
            method,
            target,
            body=json.dumps(body).encode() if body is not None else None,
            headers=headers,
        )
        response = client.getresponse()
        if (
            method == "GET"
            and discovery
            and response.status in {301, 302, 303, 307, 308}
        ):
            location = response.getheader("Location")
            require(location, "jmap_redirect")
            follow = checked_endpoint(urljoin(root + target, str(location)), "jmap")
            require(urlsplit(follow)[:2] == parts[:2], "jmap_redirect")
            return http(follow, "", auth=auth, absent=absent, trust=trust)
        if response.status in absent:
            return None
        if not 200 <= response.status < 300:
            raise Blocked(
                f"http_{response.status}",
                retryable=response.status >= 500 or response.status == 429,
            )
        data = response.read(16 * 1024 * 1024 + 1)
        require(len(data) <= 16 * 1024 * 1024, "response_too_large")
        try:
            return json.loads(data) if data else {}
        except ValueError:
            raise Blocked("invalid_provider_response") from None
    except ssl.SSLError:
        raise Blocked("provider_trust") from None
    except HTTPException:
        raise Blocked("invalid_provider_response") from None
    except OSError:
        raise Blocked("provider_unreachable", retryable=True) from None
    finally:
        client.close()
