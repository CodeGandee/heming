"""Authenticated, synchronous web operations owned by one run manager."""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl
from uuid import uuid4

from . import web_providers
from .config import ServeConfig
from .storage import ManagerStore
from .web_blacklist import BlacklistStore, Snapshot
from .web_filter import filter_response
from .web_policy import (
    ADMIN_ENDPOINTS,
    ENDPOINTS,
    OPERATIONS,
    PENALTY_WARNING,
    WebError,
    WebKeys,
    throttle,
)
from .web_proxy import Proxy
from .web_results import Result, ResultBuffer, View

type Row = dict[str, Any]


def _invalid() -> WebError:
    return WebError(400, "invalid_request", "Unsupported websearch parameters")


def _unavailable() -> WebError:
    return WebError(
        503, "websearch_policy_unavailable", "Cannot verify websearch rules"
    )


def _verify_publication(expected: int, current: int) -> None:
    if expected != current:
        raise WebError(
            409,
            "websearch_policy_changed",
            "URL rules changed before the result could be published",
        )


def _bind(config: ServeConfig, run_dir: Path, store: ManagerStore) -> BlacklistStore:
    path = (
        Path(config.websearch_state_dir)
        if config.websearch_state_dir is not None
        else run_dir / "manager-state" / "websearch"
    )
    # A managed launch pins the instance in its protected startup configuration.
    if config.host_binding and config.websearch_instance_id:
        return BlacklistStore(
            path, instance_id=config.websearch_instance_id, service_uid=os.geteuid()
        )
    # Standalone managers pin only the binding. No mutable rules or revisions
    # enter the run fingerprint or become recoverable from an SQL backup.
    binding = store.documents("service_bindings").get("websearch")
    expected = binding["instance_id"] if binding else config.websearch_instance_id
    rules = BlacklistStore(path, instance_id=expected)
    info = path.stat(follow_symlinks=False)
    current = {"instance_id": rules.instance_id, "dev": info.st_dev, "ino": info.st_ino}
    if binding is None:
        store.put_documents(
            {("service_bindings", "websearch"): current},
            "service_bound",
            service="websearch",
        )
    elif current != binding:
        raise _unavailable()
    return rules


def _query(raw: str) -> dict[str, str]:
    try:
        pairs = parse_qsl(
            raw, keep_blank_values=True, strict_parsing=True, max_num_fields=16
        )
    except ValueError:
        raise _invalid() from None
    if len(dict(pairs)) != len(pairs):
        raise _invalid()
    return dict(pairs)


class WebSearch:
    """Dispatch provider requests and serve local views.

    Parameters
    ----------
    config, run_dir, store
        Trusted startup settings, private run directory and exclusive SQL writer.
    authorize
        Verify the current worker and return its generation at admission.
    """

    def __init__(
        self,
        config: ServeConfig,
        run_dir: Path,
        store: ManagerStore,
        authorize: Callable[[str, bool], str | None],
    ):
        self.policy = policy = config.websearch
        self._blacklist: BlacklistStore | None = None
        if policy.enabled:
            try:
                self._blacklist = _bind(config, run_dir, store)
            except (WebError, OSError):
                # Restore the original directory and restart. Unrelated run
                # controls must remain available during policy recovery.
                pass
        self.keys = WebKeys(policy)
        self._routes = policy.proxy_routes()
        self.results = ResultBuffer(policy)
        self.store = store
        self._authorize = authorize
        self._lock = threading.Lock()
        self._local: dict[str, list[float]] = {}
        self._outbound = threading.BoundedSemaphore(policy.max_concurrent_requests)
        self.clock: Callable[[], float] = time.time

    @property
    def blacklist(self) -> BlacklistStore:
        """Require the verified service binding for all policy decisions."""
        if self._blacklist is None:
            raise _unavailable()
        return self._blacklist

    def available(self) -> bool:
        """Check local policy availability without revealing rules or reserving a call."""
        try:
            self.blacklist.snapshot()
        except (OSError, WebError):
            return False
        return True

    def _local_call(self, route: str) -> None:
        with self._lock:
            throttle(self.policy, self._local, {route}, time.monotonic())

    def _admin(self, route: str, method: str, parts: list[str], body: Row) -> Row:
        with self._lock:
            throttle(self.policy, self._local, {route}, time.monotonic())
            if parts[-1] != "proxy":
                return self.keys.admin(parts[0], method, body)
            scope = parts[0] if len(parts) == 2 else None
            if method == "DELETE" and not body:
                self._routes.clear(scope)
            elif method == "PUT" and body.keys() == {"proxy"}:
                try:
                    self._routes.set(scope, body["proxy"])
                except ValueError:
                    raise _invalid() from None
            else:
                raise _invalid()
            return {"ok": True}

    def _snapshot(self, selected: object) -> tuple[str, str, Proxy | None]:
        # Capture the key and route together. A concurrent edit applies only
        # to future requests, even if this one is still waiting on a tunnel.
        with self._lock:
            provider, key = self.keys.resolve(selected)
            try:
                proxy = self._routes.resolve(
                    provider, web_providers.provider_host(provider)
                )
            except ValueError:
                raise WebError(
                    503,
                    "proxy_configuration_error",
                    "Invalid websearch proxy configuration",
                    provider=provider,
                ) from None
            return provider, key, proxy

    def _reserve(
        self, route: str, provider: str, native: str, caller: str, revision: int
    ) -> Row:
        # Only this manager owns the store. Serialize reads and reservations,
        # committing all windows, total and audit intent as one SQL write.
        with self._lock:
            generation = self._authorize(caller, True)
            usage = self.store.documents("websearch").get(
                "usage", {"count": 0, "windows": {}}
            )
            if (
                self.policy.request_limit is not None
                and usage["count"] >= self.policy.request_limit
            ):
                raise WebError(
                    429, "request_limit_reached", "Run websearch allowance exhausted"
                )
            now = self.clock()
            throttle(
                self.policy,
                usage["windows"],
                {route, provider, f"POST /{provider}/{native}"},
                now,
            )
            usage["count"] += 1
            ticket = {
                "request_id": str(uuid4()),
                "agent_id": caller,
                "generation": generation,
                "provider": provider,
                "operation": route.split("/")[-1],
            }
            self.store.put_documents(
                {("websearch", "usage"): usage},
                "websearch_dispatch",
                **ticket,
                route=route,
                native=native,
                policy_revision=revision,
                dispatched_at=now,
            )
            return {"run_id": self.store.run_id, **ticket}

    def capabilities(self, scope: str = "", requested: str | None = None) -> Row:
        """Describe local eligibility, selected translations and RPM settings."""
        filtered = self.blacklist.snapshot().matcher.has_urls
        statuses = self.keys.status()
        default = next((p for p, reason in statuses.items() if reason is None), None)
        rates = {
            "default_rpm": self.policy.default_rpm,
            "endpoints": {
                r: self.policy.limit(r) for r in sorted(ENDPOINTS - ADMIN_ENDPOINTS)
            },
            "providers": {p: self.policy.limit(p) for p in statuses},
        }

        def info(p: str, generic: bool) -> Row:
            operations = web_providers.capabilities(
                p, generic=generic, filtered=filtered
            )
            if generic:
                for name, op in operations.items():
                    op["parameters"].update(
                        provider={"type": "string", "enum": sorted(statuses)},
                        output=View.schema(document=name == "fetch"),
                    )
                    op["fields"] = list(op["parameters"])
            return {
                "provider": p,
                "available": statuses[p] is None,
                "reason": statuses[p],
                "operations": operations,
            }

        common: Row = {
            "default_provider": default,
            "rate_limits": rates,
            "upstream_verified": False,
        }
        if not scope:
            return {
                **common,
                "available": default is not None,
                "preferred_providers": list(statuses),
                "providers": {p: info(p, False) for p in statuses},
            }
        chosen = (
            (requested if requested is not None else default)
            if scope == "generic"
            else scope
        )
        if chosen is None:
            return {
                **common,
                "provider": None,
                "available": False,
                "reason": "no_eligible_provider",
                "operations": {},
            }
        if chosen not in statuses:
            raise _invalid()
        return {**common, **info(chosen, scope == "generic")}

    @contextmanager
    def _admit(
        self, route: str, provider: str, native: str, caller: str, args: Row
    ) -> Iterator[tuple[Snapshot, Row]]:
        acquired = False
        try:
            # Check caller fields, without the provider's generated site/date
            # operators. An edit cannot slip between this check and reservation.
            with self.blacklist.locked() as admission:
                try:
                    admission.matcher.check_request(args)
                except WebError as exc:
                    if exc.code == "websearch_blocked":
                        self.store.put_documents(
                            {},
                            "websearch_denied",
                            agent_id=caller,
                            route=route,
                            policy_revision=admission.revision,
                            outcome=exc.code,
                        )
                    raise
                acquired = self._outbound.acquire(blocking=False)
                if not acquired:
                    raise WebError(503, "websearch_busy", "Websearch capacity is busy")
                metadata = self._reserve(
                    route, provider, native, caller, admission.revision
                )
            yield admission, metadata
        finally:
            if acquired:
                self._outbound.release()

    def _execute(self, caller: str, scope: str, operation: str, body: Row) -> Row:
        generic = scope == "generic"
        if "provider" in body and (
            not generic or not isinstance(body["provider"], str)
        ):
            raise _invalid()
        provider, key, proxy = self._snapshot(
            body.get("provider") if generic else scope
        )
        args = body.copy()
        args.pop("provider", None)
        view = (
            View.parse(args.pop("output", {}), document=operation == "fetch")
            if generic
            else None
        )
        native, params = web_providers.prepare(
            provider, operation, args, generic=generic
        )
        route = f"POST /{scope}/{operation}"
        with self._admit(route, provider, native, caller, args) as (
            admission,
            metadata,
        ):
            receipt: Row = {
                "request_id": metadata["request_id"],
                "policy_revision": admission.revision,
                "outcome": "unknown",
            }
            try:
                data = web_providers.send(provider, native, params, key, proxy)
                # Inspect attributed failures for blocked destinations before
                # enforcing the stricter generic single-page success contract.
                web_providers.validate_response(provider, native, data, generic=False)
                if isinstance(data.get("usage"), dict):
                    credits = data["usage"].get("credits")
                    if type(credits) in (int, float):
                        receipt["credits"] = credits
                try:
                    permitted, filtered = filter_response(
                        admission.matcher, provider, native, params, data
                    )
                except WebError:
                    _verify_publication(
                        admission.url_revision, self.blacklist.snapshot().url_revision
                    )
                    raise
                if generic and native == "extract":
                    web_providers.validate_response(
                        provider, native, data, generic=True
                    )
                entry = Result(metadata, args, permitted, admission.url_revision)
                # Filtering and projection can process arbitrarily large pages.
                # Only the final commit and insertion need to exclude edits.
                reply: Row = entry.project(view) if view else {"data": permitted}
                if filtered:
                    reply["warning"] = PENALTY_WARNING
                with self.blacklist.locked() as current:
                    _verify_publication(admission.url_revision, current.url_revision)
                    receipt.update(outcome="success", filtered=filtered)
                    self.store.put_documents({}, "websearch_outcome", **receipt)
                    published = self.results.put(entry)
                    return {**reply, **published.metadata}
            except WebError as exc:
                receipt["outcome"] = exc.code
                raise
            finally:
                if receipt["outcome"] != "success":
                    self.store.put_documents({}, "websearch_outcome", **receipt)

    def _read(
        self,
        request_id: str,
        options: dict[str, str],
        index: int | None,
        download: bool,
    ) -> Row:
        entry = self.results.get(request_id, self.blacklist.snapshot().url_revision)
        reply = (
            entry.native
            if download
            else entry.project(
                View.parse(
                    options, query=True, document=entry.metadata["operation"] == "fetch"
                ),
                index,
            )
        )
        entry.verify(self.blacklist.snapshot().url_revision)
        return reply

    def handle(
        self,
        method: str,
        parts: list[str],
        query: str,
        body: Row,
        caller: str,
        admin: bool,
    ) -> Row:
        """Route a validated manager socket request to a web operation."""
        if not self.policy.enabled:
            raise WebError(403, "disabled", "Websearch is disabled")
        if any(not p or "/" in p or "{" in p or "}" in p for p in parts):
            raise _invalid()
        route = method + " /" + "/".join(parts)
        if parts[:1] == ["blacklist"]:
            if not admin:
                raise WebError(
                    403, "forbidden", "Private websearch administration only"
                )
            rule_id = parts[1] if len(parts) == 2 else None
            template = method + (" /blacklist/{id}" if rule_id else " /blacklist")
            if query or len(parts) > 2 or template not in ADMIN_ENDPOINTS:
                raise _invalid()
            self._local_call(template)
            result = self.blacklist.admin(method, rule_id, body)
            if method != "GET":
                self.store.put_documents(
                    {},
                    "websearch_policy_edit",
                    method=method,
                    policy_revision=result["revision"],
                    changed=result["revision"] != body["expected_revision"],
                )
            return result
        if admin or parts[:1] == ["proxy"] or parts[1:2] in (["key"], ["proxy"]):
            if not admin or route not in ADMIN_ENDPOINTS or query:
                raise WebError(
                    403, "forbidden", "Private websearch administration only"
                )
            return self._admin(route, method, parts, body)
        self._authorize(caller, False)
        if method == "GET" and not body:
            options = _query(query)
            if parts[:2] == ["generic", "results"] and len(parts) >= 3:
                template = "GET /generic/results/{uuid}"
                index = None
                if (
                    parts[3:4] == ["items"]
                    and len(parts) == 5
                    and parts[4].isascii()
                    and parts[4].isdecimal()
                    and len(parts[4]) <= 18
                ):
                    index = int(parts[4])
                    template += "/items/{index}"
                elif parts[3:] == ["download"] and not options:
                    self._local_call(template + "/download")
                    return self._read(parts[2], options, None, True)
                elif len(parts) != 3:
                    raise _invalid()
                self._local_call(template)
                return self._read(parts[2], options, index, False)
            if route in ENDPOINTS and parts[-1] == "capabilities":
                if options and (
                    parts[0] != "generic" or options.keys() != {"provider"}
                ):
                    raise _invalid()
                self._local_call(route)
                return self.capabilities(
                    parts[0] if len(parts) == 2 else "", options.get("provider")
                )
        if (
            method == "POST"
            and not query
            and len(parts) == 2
            and parts[1] in OPERATIONS.get(parts[0], ())
        ):
            return self._execute(caller, parts[0], parts[1], body)
        raise _invalid()
