"""Check or install private websearch blacklist rules pinned by a Heming fleet."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import time
from collections.abc import Sequence
from pathlib import Path

from heming._run_credentials import bound_admin_token
from heming.fleet.deployment import FleetDeployment, resolve_deployment
from heming.mgr.client import HemingMgrClient, HemingMgrError
from heming.mgr.web_rules import Rule, RuleSet

_ROUTE = "/v1/websearch/blacklist"
_PIN = "websearch_blacklist_sha256"
type Entry = tuple[str, str]


def _entries(raw: object) -> list[Entry]:
    if not isinstance(raw, list):
        raise TypeError("Expected a rule list")
    entries: list[Entry] = []
    for row in raw:
        if not isinstance(row, dict) or row.keys() - {"kind", "value", "id"}:
            raise ValueError("Invalid rule record")
        entries.append((row["kind"], row["value"]))
    # Validate equivalent URLs, case folding, and duplicate rules locally first.
    RuleSet(tuple(Rule(str(i), *entry) for i, entry in enumerate(entries)))
    return entries


def _read(client: HemingMgrClient) -> tuple[int, set[Entry]]:
    _, result = client.request("GET", _ROUTE, require_object=True)
    revision = result["revision"]
    if type(revision) is not int or revision < 0:
        raise ValueError("Invalid blacklist revision")
    return revision, set(_entries(result["rules"]))


def _reconcile(client: HemingMgrClient, rules: list[Entry], *, apply: bool) -> int:
    revision, current = _read(client)
    expected = set(rules)
    if current - expected:
        raise ValueError(
            "Unexpected rules present. Review the private list before proceeding"
        )
    if apply:
        for kind, value in rules:
            if (kind, value) in current:
                continue
            body = {"expected_revision": revision, "kind": kind, "value": value}
            try:
                _, result = client.request(
                    "POST", _ROUTE, body=body, require_object=True
                )
            except HemingMgrError as exc:
                if exc.status_code == 429 and exc.retry_after_seconds:
                    # A rate-limited edit did not commit. Respect the manager's window.
                    time.sleep(exc.retry_after_seconds)
                    _, result = client.request(
                        "POST", _ROUTE, body=body, require_object=True
                    )
                elif exc.status_code in (None, 409, 503):
                    # A reply can be lost after commit. Never replay an uncertain write.
                    revision, current = _read(client)
                    if (kind, value) not in current or current - expected:
                        raise ValueError(
                            "Unconfirmed edit. Recheck the private list"
                        ) from None
                    continue
                else:
                    raise
            if result["revision"] != revision + 1:
                raise ValueError("Unexpected revision after rule creation")
            revision += 1
        revision, current = _read(client)
    if current != expected:
        raise ValueError("Incomplete blacklist. Keep research closed")
    return revision


def check_policy(
    fleet: FleetDeployment,
    client: HemingMgrClient,
    policy: Path,
    *,
    apply: bool = False,
) -> dict[str, str | int]:
    """Verify the exact rule set, optionally adding missing rules through admin.sock.

    Parameters
    ----------
    fleet
        Verified specialization and effective bindings for the selected registration.
    client
        Run administrator client for that registration.
    policy
        Operator-owned JSON file matching both fleet digests.
    apply
        Permit additions only. Existing rules are never replaced or deleted.

    Returns
    -------
    dict of str to str or int
        Registration, digest, counts, and verified revision without rule values.
    """
    config = fleet.docs["config"]
    raw = policy.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if any(doc.get("extra", {}).get(_PIN) != digest for doc in (fleet.fleet, config)):
        raise ValueError("Rules do not match the frozen and bound fleet policy")
    rules = _entries(json.loads(raw))
    if not rules or not config.get("websearch", {}).get("enabled"):
        raise ValueError("A nonempty policy and enabled web search are required")
    _, health = client.request("GET", "/v1/health", require_object=True)
    if health.get("run_id") != config["run_id"]:
        raise ValueError("Unexpected manager identity")
    revision = _reconcile(client, rules, apply=apply)
    return {
        "registration": config["registration"],
        "run_id": config["run_id"],
        "sha256": digest,
        "revision": revision,
        "keywords": sum(kind == "keyword" for kind, _ in rules),
        "urls": sum(kind == "url" for kind, _ in rules),
    }


def _resolve_admin_socket(run_dir: Path) -> Path:
    manifest_path = run_dir / "run-manifest.json"
    data = json.loads(manifest_path.read_bytes())
    raw_sock = data["sockets"]["resource_admin"]["host_path"]
    if not isinstance(raw_sock, str) or not raw_sock:
        raise ValueError("Missing resource_admin socket in run-manifest.json")
    return Path(raw_sock)


def _resolve_registration_id(run_dir: Path, explicit: str | None) -> str | None:
    if explicit is not None:
        return explicit
    request_path = run_dir / "support" / "request.json"
    if request_path.is_file():
        data = json.loads(request_path.read_bytes())
        reg = data.get("registration_id")
        if isinstance(reg, str) and reg:
            return reg
    return None


def main(argv: Sequence[str] | None = None) -> None:
    """Verify one registered Heming run using its protected host deployment."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--run-dir",
        type=Path,
        default=(
            Path(os.environ["HEMING_RUN_DIR"])
            if os.environ.get("HEMING_RUN_DIR")
            else None
        ),
        required=not bool(os.environ.get("HEMING_RUN_DIR")),
        help="Host run directory containing instantiation/, run-manifest.json, and support/.",
    )
    parser.add_argument("--rules", type=Path, required=True)
    parser.add_argument(
        "--registration",
        default=None,
        help="Optional expected registration ID (defaults to support/request.json if present).",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Add missing rules before verification",
    )
    args = parser.parse_args(argv)
    try:
        run_dir = args.run_dir.absolute()
        expected_reg = _resolve_registration_id(run_dir, args.registration)
        fleet = resolve_deployment(
            run_dir / "instantiation", expected_registration=expected_reg
        )
        admin_socket = _resolve_admin_socket(run_dir)
        token = bound_admin_token(run_dir, admin_socket)
        client = HemingMgrClient(admin_socket, token=token, max_retries=0)
        receipt = check_policy(fleet, client, args.rules, apply=args.apply)
    except HemingMgrError as exc:
        parser.error(
            f"Manager request failed ({exc.status_code}). Recheck before kickoff"
        )
    except (KeyError, OSError, TypeError, ValueError) as exc:
        parser.error(
            f"Policy verification failed ({type(exc).__name__}). "
            "Check deployment, digest and private rules"
        )
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    main()
