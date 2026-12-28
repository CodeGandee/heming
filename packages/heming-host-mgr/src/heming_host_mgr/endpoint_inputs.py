"""Resolve public service selections against private operator inputs."""

from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import urlsplit

from heming.plugins import get_registry
from heming.service_bindings import ServiceBindings
from heming.support import support_client_ports
from heming.support_installation import installation_alias

from .support_inputs import Object, _slug, checked_path, document, require

NAMES: dict[str, str] = {
    "git": "git",
    "chat": "cccc",
    "email": "stalwart",
    "model_observer": "observer",
    "database": "postgres",
}


def _lookup(settings: Object, name: str, *, trust: bool = False) -> Path:
    key = "trust" if trust else "credentials"
    value = settings.get(key, {}).get(_slug(name))
    require(isinstance(value, str), f"missing {key} reference {name}")
    path = checked_path(value)
    require(
        path.is_file()
        and path.stat().st_uid == os.geteuid()
        and not path.stat().st_mode & (0o022 if trust else 0o077),
        f"unsafe {key} reference {name}",
    )
    return path


def _service_name_for(key: str, provider_kind: str) -> str:
    if key in NAMES:
        return NAMES[key]
    plugin = get_registry().get_service_provider(provider_kind)
    if plugin is not None and plugin.spec.support_service_name:
        return plugin.spec.support_service_name
    return key


def project_services(
    bindings: ServiceBindings, runtime: Object
) -> tuple[Object, dict[str, Path]]:
    """Project only selected services into the private deployment request.

    Parameters
    ----------
    bindings, runtime
        Validated public documents and protected operator selections.

    Returns
    -------
    tuple of (Object, dict of str to Path)
        Projected support service mappings and referenced credential/trust files.
    """
    settings = runtime["support"]
    locations = settings.get("providers", {})
    client_ports = support_client_ports()
    services: Object = {}
    files: dict[str, Path] = {}
    for key, selected in bindings.services.items():
        provider = bindings.provider(key)
        location = locations.get(selected.provider, {})
        require(
            not set(location).difference(
                {
                    "installation_id",
                    "admin_endpoint",
                    "service_id",
                    "service_public_key",
                    "gateway_admin_endpoint",
                    "gateway_admin_ref",
                    "admin_ref",
                    "reference_endpoint",
                    "native_id",
                    "owner",
                    "upstream_url",
                    "request_limit",
                }
            ),
            f"{key} placement fields",
        )
        local = location.get("installation_id")
        name = _service_name_for(key, provider.kind)
        endpoint = provider.socket_dir or bindings.effective_endpoint(key)
        if local:
            require(
                _slug(local) in settings.get("installations", {}), f"{key} installation"
            )
            if name == "git" and selected.provisioning == "managed":
                name = "forgejo"
            if name == "postgres":
                directory = settings["installations"][local]["installation"]
                require(
                    provider.socket_dir
                    == str(checked_path(directory) / "support/postgres-route"),
                    "bundled database socket",
                )
            elif provider.endpoint:
                port_key = "forgejo" if name == "git" else name
                if port_key in client_ports:
                    port = client_ports[port_key]
                    origin = urlsplit(provider.endpoint)
                    require(
                        origin.scheme == ("https" if name == "cccc" else "http")
                        and origin.hostname == installation_alias(local)
                        and origin.port == port,
                        f"{key} installation origin",
                    )
        elif provider.endpoint:
            require(
                urlsplit(provider.endpoint).scheme != "http"
                or provider.relay is not None,
                f"{key} requires trusted transport",
            )
        managed = selected.provisioning == "managed"
        bundled = bool(local) and managed and name != "postgres"
        item: Object = {
            "mode": "provision" if bundled else "attach",
            "provisioning": selected.provisioning,
            "endpoint": endpoint,
            "owner": "run" if bundled else location.get("owner", "external"),
            "installation_id": local,
        }
        if key not in NAMES:
            item["kind"] = provider.kind
        pins = {
            k: location[k]
            for k in ("service_id", "service_public_key")
            if k in location
        }
        gateway = location.get("gateway_admin_endpoint")
        signer = location.get("gateway_admin_ref")
        if name == "cccc":
            require(
                (local and not pins)
                or (
                    len(pins) == 2
                    and all(v.strip() and v.strip() == v for v in pins.values())
                ),
                "chat service identity pin",
            )
            item.update(pins)
            if managed and not local:
                require(
                    gateway and signer and signer != location.get("admin_ref"),
                    "chat gateway administration",
                )
                item["gateway_admin_endpoint"] = gateway
                item["gateway_admin_ref"] = "/etc/heming/secrets/" + signer
                files[signer] = _lookup(settings, signer)
            else:
                require(not (gateway or signer), "unexpected chat administration")
            if local:
                require(
                    provider.trust_ref is None, "bundled chat uses installation trust"
                )
                item["trust_ref"] = "cccc-ca.pem"
        else:
            require(not (pins or gateway or signer), "unexpected chat settings")
        if selected.anonymous_read:
            item["anonymous_read"] = True
        if not bundled:
            item["native_id"] = location.get("native_id", selected.provider)
        if provider.socket_dir:
            item["socket_dir"] = provider.socket_dir
        if provider.relay:
            item["relay_upstream"] = provider.endpoint
        for field in ("repository", "database"):
            if value := getattr(selected, field):
                item[field] = value
        if selected.groups:
            item["groups"] = {
                group: x.native_id for group, x in selected.groups.items()
            }
        secret = selected.credential_ref or selected.grants_ref
        if managed:
            if not local:
                admin = location.get("admin_endpoint")
                require(
                    admin
                    and urlsplit(admin).scheme
                    in ({"postgresql"} if name == "postgres" else {"https"}),
                    f"{key} requires authenticated management endpoint",
                )
                item["admin_endpoint"] = admin
                require(
                    location.get("admin_ref") or secret, f"{key} management credential"
                )
            if location.get("admin_ref"):
                require(
                    not secret or secret == location["admin_ref"],
                    f"ambiguous {key} credential",
                )
                secret = location["admin_ref"]
        else:
            require(
                not ({"admin_endpoint", "admin_ref"} & location.keys()),
                f"existing {key} cannot manage",
            )
        for field in ("upstream_url", "request_limit", "reference_endpoint"):
            if field in location:
                item[field] = location[field]
        if secret:
            path = _lookup(settings, secret)
            require(
                files.setdefault(secret, path) == path, "conflicting protected inputs"
            )
            item["credential_ref"] = "/etc/heming/secrets/" + secret
        if ref := provider.trust_ref:
            require(ref != "cccc-ca.pem", "reserved installation trust name")
            path = _lookup(settings, ref, trust=True)
            require(
                ref not in settings.get("credentials", {})
                and files.setdefault(ref, path) == path,
                "conflicting trust reference",
            )
            item["trust_ref"] = ref
        require(name not in services, "conflicting provider service name")
        runtime.setdefault("provider_routes", {})[key] = name
        services[name] = item
    if runtime.get("instantiation"):
        cfg = document(
            checked_path(runtime["instantiation"]) / "run-service/config.yaml"
        )
        for key in ("fleet_id", "run_id"):
            require(cfg.get(key) == runtime[key], "foreign prepared " + key)
    return services, files
