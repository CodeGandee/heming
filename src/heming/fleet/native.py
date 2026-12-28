"""Prepare and inspect a run-local Houmao project via the installed public CLI."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from dataclasses import dataclass, field
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from heming.service_bindings import ServiceBindings

from .binding import validate_bindings
from .common import inventory, parse_yaml, read_yaml, write_yaml
from .selection import effective, validate_fleet_guide
from .system_skills import read_bundle

_Row = dict[str, Any]
_EFFORTS = ("off", "low", "medium", "high", "xhigh")
_PROVIDER = {
    "adapter": "pi-ai",
    "protocol": "openai-completions",
    "route": "houmao-compatible",
    "base_url_env": "OPENAI_BASE_URL",
    "api_key_env": "OPENAI_API_KEY",
}


def _require(condition: object, error: str) -> None:
    if not condition:
        raise ValueError(error)


def _digest(row: _Row) -> str:
    return hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()


@dataclass(frozen=True)
class _Project:
    directory: Path
    registry: Path

    def _invoke(self, label: str, *args: str) -> _Row:
        try:
            result = subprocess.run(
                ["houmao-mgr", "--print-json", *args],
                env={
                    **{
                        k: os.environ[k]
                        for k in ("HOME", "LANG", "PATH", "USER", "LC_ALL")
                        if k in os.environ
                    },
                    "HOUMAO_GLOBAL_REGISTRY_DIR": str(self.registry),
                },
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=60,
                check=True,
            )
            data = json.loads(result.stdout)
        except (subprocess.SubprocessError, OSError, ValueError):
            raise ValueError(
                f"Houmao {label} failed or returned invalid JSON"
            ) from None
        _require(isinstance(data, dict), f"invalid Houmao {label} response")
        return data

    def run(self, *args: str) -> _Row:
        label = " ".join(args[:2])
        data = self._invoke(
            f"project {label}", "project", "--project-dir", str(self.directory), *args
        )
        if (
            "project_root" not in data
            and args[0] in ("skills", "profile")
            and args[1] in ("add", "create", "remove")
        ):
            _require(data.get("name") == args[3], "invalid native registration")
            return data
        if data.get("project_root") != str(self.directory):
            raise ValueError(f"Houmao project {label} returned the wrong project")
        return data

    def check_registry(self) -> None:
        _require(
            self._invoke(
                "agent registry", "agents", "global", "list", "--state", "all"
            ).get("agents")
            == [],
            "the selected run registry must have zero agents",
        )

    def check_idle(self) -> None:
        self.check_registry()
        _require(
            self.run("agents", "list").get("instances") == [],
            "expected zero Houmao agents in the pre-launch project",
        )

    def objects(self, category: str) -> dict[str, _Row]:
        key = category if category == "skills" else category + "s"
        rows = self.run(category, "list").get(key)
        _require(isinstance(rows, list), f"missing native {key} inventory")
        objects: dict[str, _Row] = {}
        for row in rows or []:
            if (
                not isinstance(row, dict)
                or not isinstance(name := row.get("name"), str)
                or name in objects
            ):
                raise ValueError(f"invalid native {key} inventory")
            objects[name] = row
        return objects

    def check_credential(self, name: str, endpoint: str | None = None) -> None:
        record = self.run("credentials", "dsh", "get", "--name", name)
        _require(
            record.get("name") == name
            and record.get("tool") == "dsh"
            and record.get("roles")
            == {"api_key_env": "OPENAI_API_KEY", "base_url_env": "OPENAI_BASE_URL"},
            "missing or incompatible native credential reference",
        )
        url = record.get("env", {}).get("OPENAI_BASE_URL", {}).get("value")
        _require(
            url and (endpoint is None or endpoint == url),
            "missing or mismatched native credential endpoint",
        )


@dataclass
class _Plan:
    project: _Project
    run_id: str
    fleet_id: str
    profiles: dict[str, _Row] = field(default_factory=dict)
    specialists: dict[str, _Row] = field(default_factory=dict)
    credentials: dict[str, str] = field(default_factory=dict)
    skills: dict[str, Path] = field(default_factory=dict)
    required: dict[str, list[str]] = field(default_factory=dict)
    revisions: dict[str, str] = field(default_factory=dict)

    def ownership(self) -> dict[str, list[str]]:
        return {
            "profile": sorted(self.profiles),
            "specialist": sorted(self.specialists),
            "skills": sorted(self.skills),
        }


def _local(path: Path, label: str, *, directory: bool = False) -> Path:
    _require(
        path.resolve() == path and (path.is_dir() if directory else path.is_file()),
        f"missing or redirected target {label}",
    )
    return path


def _check_chat(
    path: Path, name: str, config: _Row, services: ServiceBindings, run: Path
) -> None:
    selection = read_yaml(_local(path, f"{name} plugins_config"))
    try:
        (plugin,) = selection["gateway"]["plugins"].values()
        target = plugin["config"]
        expected = services.services["chat"].groups
        provider = services.provider("chat")
        trust = provider.trust_ref
        ca = (
            "/opt/heming/config/trust/" + trust
            if trust and not provider.relay
            else None
        )
        allowed_ca = {ca}
        if not trust and not provider.relay:
            allowed_ca.add("/opt/heming/config/trust/cccc-ca.pem")
        consistent = (
            plugin["implementation"] == "cccc"
            and target["endpoint"] == services.effective_endpoint("chat")
            and target["actor_id"] == name
            and all(
                isinstance(target[k], str) and target[k].strip()
                for k in (
                    "binding_id",
                    "service_id",
                    "group_generation",
                    "actor_generation",
                )
            )
            and plugin["credential_ref"]
            == {"file": str(run / "worker-runtime/cccc" / f"{name}.json")}
            and target.get("ca_bundle_path") in allowed_ca
            and bool(target["group_id"])
            and (
                not expected
                or target["group_id"]
                in {
                    group.native_id
                    for key, group in expected.items()
                    if name in config["chat"]["groups"][key]["members"]
                }
            )
        )
    except (AttributeError, KeyError, TypeError, ValueError):
        consistent = False
    _require(consistent, f"{name}: mismatched CCCC plugin route")


def _profile(
    plan: _Plan, data: _Row, name: str, services: ServiceBindings, root: Path
) -> None:
    config, resources = data["config"], data["resources"]
    row = data["agents"][name]
    opts = data["launch"]["profiles"][name]
    validate_fleet_guide(
        _local(root / "instructions" / name / "AGENTS.md", f"{name} guide").read_text()
    )
    workdir = Path(config["workspace_root"]) / row["workdir"]
    _require(
        workdir == Path(config["workspace_root"]) / "agents" / name,
        f"{name}: wrong instance workdir",
    )
    _local(workdir, f"{name} workdir", directory=True)
    plugins = opts.get("plugins_config")
    enabled = any(
        name in group["members"]
        for group in config.get("chat", {}).get("groups", {}).values()
    )
    _require(bool(plugins) == enabled, f"{name}: mismatched CCCC activation")
    if plugins:
        _require(
            Path(plugins) == workdir / ".heming/cccc-plugins.json",
            f"{name}: foreign CCCC selection",
        )
        _check_chat(Path(plugins), name, config, services, root.parent)
    cls = row["class"]
    source = root.parent / "inputs" / "agents" / f"{cls}.yaml"
    agent = read_yaml(source)
    _require(not agent.get("mcp_servers"), f"{name}: unsupported native MCP selection")
    options = resources["execution_profiles"][row["execution"]]
    model = resources["models"][options["model"]]
    provider = resources["model_providers"][model["provider"]]
    effort = options["reasoning_effort"]
    _require(
        (options["tool"], options["mode"], provider["protocol"])
        == ("dsh", "web", "openai-compatible")
        and effort in _EFFORTS,
        f"{name}: unsupported native tool, mode, protocol or reasoning effort",
    )
    ref = provider["credential_ref"]
    _require(
        plan.credentials.setdefault(ref, provider["base_url"]) == provider["base_url"],
        f"{name}: credential reference reused across different endpoints",
    )
    shared: list[str] = []
    private: list[str] = []
    rendered = root / "instructions" / name / "skills"
    system = effective(data["system_skills"], agent.get("system_skills", []))
    for skill in agent["skills"] + [f"../skills/system/{s}" for s in system]:
        path = (source.parent / skill).resolve()
        _require(
            path.is_relative_to(root.parent / "inputs" / "skills"),
            f"{name}: invalid skill reference",
        )
        if any(path.rglob("*.j2")):
            path = rendered / path.name
            _local(path / "SKILL.md", f"{name} rendered skill")
            private.append(str(path))
        else:
            _local(path / "SKILL.md", f"{name} skill")
            _require(
                plan.skills.setdefault(path.name, path) == path,
                f"{name}: conflicting registered skill",
            )
            shared.append(path.name)
    spec = {
        "class": cls,
        "credential_ref": ref,
        "model": model["model_id"],
        "context_window": model["context_window"],
        "max_output_tokens": options["max_output_tokens"],
        "skills": sorted(shared),
        "prompt": agent.get("system_prompt"),
    }
    specialist = next(
        (key for key, item in plan.specialists.items() if item == spec), None
    )
    if specialist is None:
        specialist = cls if cls not in plan.specialists else f"{cls}-{row['execution']}"
        _require(
            specialist not in plan.specialists, f"{name}: specialist name collision"
        )
        plan.specialists[specialist] = spec
    email = config.get("email") or {}
    actor_env = {
        "HEMING_MGR_CONFIG": str(workdir / ".heming/heming-run-mgr.yaml"),
        "HEMING_OPERATOR_CONTACT": str(
            root.parent / "worker-control" / f"operator-{name}.json"
        ),
        "HEMING_RUN_CONTEXT": str(workdir / ".heming/run-context.json"),
        # The image has immutable addons and a noexec temporary filesystem.
        "NARB_DISABLE_NATIVE_CACHE": "1",
        "NODE_PATH": "/opt/node-tools/lib/node_modules/@deepseek-ai/dsh/node_modules",
        "PATH": "/opt/node-tools/bin:/opt/node/bin:/usr/local/bin:/usr/bin:/bin",
        "OMP_NUM_THREADS": "1",
        "PYTHONNOUSERSITE": "1",
    }
    profile = row["houmao_profile"]
    _require(profile not in plan.profiles, f"{name}: duplicate native profile")
    plan.required[profile] = system
    plan.revisions[profile] = _digest(row)
    plan.profiles[profile] = {
        "agent_name": name,
        "workdir": str(workdir),
        "specialist": specialist,
        "web_port": opts["web_port"],
        "gateway_port": opts["gateway_port"],
        "mail": {},
        "env": actor_env,
        "deferred_mail": name in email.get("addresses", {}),
        "plugins_config": plugins,
        "overlay": opts.get("prompt_overlay"),
        "reasoning_effort": effort,
        "private": private,
    }


def _plan(root: Path, member: str | None = None) -> _Plan:
    data = validate_bindings(root, public_only=True)
    data["system_skills"] = read_yaml(root.parent / "inputs/fleet-spec.yaml")[
        "system_skills"
    ]
    launch, config = data["launch"], data["config"]
    _require(root.parent.name == config["run_id"], "wrong run identity")
    project = _Project(Path(launch["project"]), Path(launch["registry"]))
    _require(
        project.directory == root / "houmao"
        and project.registry == root.parent / "houmao-registry",
        "project and registry must belong to the selected run",
    )
    if member is not None:
        _require(
            member in launch["launch_order"]
            and Path(member).name == member
            and member not in {".", ".."},
            "foreign native member",
        )
        private = root.parent / "worker-runtime" / member
        project = _Project(private / "houmao", private / "houmao-registry")
        _require(
            str(project.registry) == os.environ.get("HOUMAO_GLOBAL_REGISTRY_DIR"),
            "unexpected member registry",
        )
    for folder in (project.directory, project.registry):
        _require(
            folder.resolve() == folder and (not folder.exists() or folder.is_dir()),
            "invalid or redirected native target",
        )
    _local(root / "provenance" / "manifest.yaml", "generation record")
    if member is None:
        for key, obj in data["resources"]["python_projects"].items():
            _local(Path(obj["manifest"]), f"python_projects.{key}.manifest")
    plan = _Plan(project, config["run_id"], config["fleet_id"])
    services = ServiceBindings.from_documents(data["resources"], config)
    for name in launch["launch_order"] if member is None else [member]:
        _profile(plan, data, name, services, root)
    return plan


def _install(plan: _Plan, directory: Path, relay_refs: set[str]) -> None:
    project = plan.project
    project.directory.mkdir(exist_ok=True)
    project.run("init")
    project.check_idle()
    known = project.run("credentials", "dsh", "list")["credentials"]
    _require(isinstance(known, list), "missing native credential inventory")
    for ref, url in plan.credentials.items():
        if ref not in known:
            project.run(
                "credentials",
                "dsh",
                "add",
                "--name",
                ref,
                "--adapter",
                "pi-ai",
                "--base-url",
                url,
                *(
                    ["--api-key", "unused-local-route"]
                    if ref in relay_refs
                    else ["--api-key-env", "OPENAI_API_KEY"]
                ),
            )
    for name, src in plan.skills.items():
        project.run(
            "skills", "add", "--name", name, "--source", str(src), "--mode", "copy"
        )
    prompt = directory / "prompt.md"
    for name, spec in plan.specialists.items():
        prompt_args: list[str] = []
        if spec["prompt"] is not None:
            prompt.write_text(spec["prompt"], encoding="utf-8")
            prompt_args = ["--system-prompt-file", str(prompt)]
        model = {
            "id": spec["model"],
            "context_window": spec["context_window"],
            "max_output_tokens": spec["max_output_tokens"],
            "reasoning_efforts": {e: e for e in _EFFORTS},
            "compat": {"supports_reasoning_effort": True},
        }
        project.run(
            "specialist",
            "create",
            "--name",
            name,
            "--tool",
            "dsh",
            "--setup",
            "openai-compatible",
            "--credential",
            spec["credential_ref"],
            *prompt_args,
            "--model",
            spec["model"],
            *[arg for skill in spec["skills"] for arg in ("--skill", skill)],
            "--tool-params",
            json.dumps({"provider": _PROVIDER, "models": [model]}),
        )
    for name, row in plan.profiles.items():
        args: list[str] = []
        if row["overlay"]:
            prompt.write_text(row["overlay"], encoding="utf-8")
            args.extend(
                [
                    "--prompt-overlay-mode",
                    "append",
                    "--prompt-overlay-file",
                    str(prompt),
                ]
            )
        args.append("--no-system-skills")
        for key, value in row["env"].items():
            args.extend(["--env-set", f"{key}={value}"])
        for path in row["private"]:
            args.extend(["--add-private-skill", path])
        project.run(
            "profile",
            "create",
            "--name",
            name,
            "--specialist",
            row["specialist"],
            "--agent-name",
            row["agent_name"],
            "--workdir",
            row["workdir"],
            "--mode",
            "web",
            "--gateway-port",
            str(row["gateway_port"]),
            "--model",
            plan.specialists[row["specialist"]]["model"],
            "--reasoning-level",
            str(_EFFORTS.index(row["reasoning_effort"])),
            "--tool-params",
            json.dumps({"native_web_port": row["web_port"]}),
            *args,
        )


def _read_profile(name: str, expected: _Row, profile: _Row, specialist: _Row) -> _Row:
    defaults = profile["defaults"]
    source = profile["source"]
    _require(
        defaults.get("agent_name") == expected["agent_name"]
        and not defaults.get("agent_id")
        and defaults.get("workdir") == expected["workdir"],
        f"{name}: profile identity or workdir mismatch",
    )
    _require(
        source.get("exists") is True
        and source.get("kind") == "specialist"
        and source.get("name") == specialist["name"]
        and profile.get("tool") == "dsh"
        and specialist.get("tool") == "dsh"
        and specialist.get("setup") == "openai-compatible",
        f"{name}: missing or incompatible specialist",
    )
    params = {**specialist["tool_params"], **profile.get("tool_params", {})}
    model = defaults.get("model") or specialist["launch"]["model"]
    selected = [m for m in params["models"] if m["id"] == model["name"]]
    _require(
        len(selected) == 1 and params["provider"] == _PROVIDER,
        f"{name}: unsupported provider or missing model",
    )
    options = selected[0]
    level = model["reasoning"]["level"]
    context = options["context_window"]
    budget = options["max_output_tokens"]
    _require(
        type(level) is int
        and 0 <= level < len(_EFFORTS)
        and options["reasoning_efforts"] == {e: e for e in _EFFORTS}
        and options["compat"]["supports_reasoning_effort"] is True,
        f"{name}: invalid native reasoning configuration",
    )
    _require(
        type(context) is int and type(budget) is int and 0 < budget <= context,
        f"{name}: invalid native token limits",
    )
    posture = defaults["posture"]
    _require(
        posture["mode"] == "web" and posture["gateway_auto_attach"] is True,
        f"{name}: unsupported launch posture",
    )
    _require(
        defaults.get("system_skills", {}).get("mode") == "none"
        and all(defaults.get("env", {}).get(k) == v for k, v in expected["env"].items())
        and not defaults.get("mailboxes"),
        f"{name}: missing launch environment, undeclared skills or unexpected mailbox",
    )
    private = defaults.get("skills", {}).get("private", [])
    mail = defaults.get("mailboxes", {}).get("online") or {}
    overlay = defaults.get("prompt_overlay") or {}
    return {
        "agent_name": defaults["agent_name"],
        "workdir": defaults["workdir"],
        "specialist": specialist["name"],
        "credential_ref": defaults.get("auth") or specialist["credential"],
        "model": model["name"],
        "context_window": context,
        "max_output_tokens": budget,
        "reasoning_effort": _EFFORTS[level],
        "mode": "web",
        "tool": "dsh",
        "web_port": params["native_web_port"],
        "gateway_port": posture["gateway_port"],
        "skills": sorted(
            specialist.get("skills", [])
            + defaults.get("skills", {}).get("registered", [])
        ),
        "private": [p["resolved_path"] for p in private],
        "mail": mail,
        "overlay": overlay.get("mode") if overlay.get("present") else None,
    }


def _check_skills(plan: _Plan, name: str, observed: _Row, skills: _Row) -> _Row:
    required = plan.required[name]
    result: _Row = {}
    for skill in required:
        message = f"{name}: missing, duplicate or substituted {skill}"
        _require(observed["skills"].count(skill) == 1 and skill in skills, message)
        row = skills[skill]
        canonical = Path(row.get("canonical_path", ""))
        projection = Path(row.get("projection_path", ""))
        _require(
            row.get("mode") == "copy"
            and row.get("source_path") == str(plan.skills[skill])
            and canonical.name == projection.name == skill
            and canonical.is_relative_to(plan.project.directory)
            and projection.is_relative_to(plan.project.directory)
            and projection.resolve() == canonical,
            message,
        )
        try:
            bundle = read_bundle(canonical)
        except (OSError, ValueError) as exc:
            raise ValueError(f"{name}: unreadable or invalid {skill}") from exc
        _require(bundle.digest == read_bundle(plan.skills[skill]).digest, message)
        result[skill] = {"version": bundle.version, "digest": bundle.digest}
    other = [Path(path) for path in observed["private"]]
    for skill in observed["skills"]:
        _require(skill in skills, f"{name}: missing registered skill")
        if skill not in required:
            _require(
                not skill.startswith("heming-"),
                f"{name}: invalid extra system skill {skill}",
            )
            path = Path(skills[skill]["canonical_path"])
            _require(
                path.is_relative_to(plan.project.directory),
                f"{name}: invalid shared skill",
            )
            other.append(path)
    for path in other:
        entry = path / "SKILL.md"
        _local(entry, f"{name} skill")
        header = entry.read_text().splitlines()
        ids = [entry.parent.name]
        if header and header[0] == "---" and "---" in header[1:]:
            ids.append(
                parse_yaml("\n".join(header[1 : header.index("---", 1)])).get(
                    "name", ""
                )
            )
        _require(
            not any(k in required for k in ids),
            f"{name}: shadowed system skill",
        )
    return result


def _readback(plan: _Plan, *, fresh: bool) -> _Row:
    project = plan.project
    project.check_idle()
    profiles = project.objects("profile")
    specialists = project.objects("specialist")
    skills = project.objects("skills")
    _require(profiles.keys() == plan.profiles.keys(), "native profile roster mismatch")
    checked: set[str] = set()
    result: _Row = {}
    ports: set[int] = set()
    for name, requested in plan.profiles.items():
        profile = profiles[name]
        observed = _read_profile(
            name, requested, profile, specialists[profile["specialist"]]
        )
        for port in (observed["gateway_port"], observed["web_port"]):
            _require(
                type(port) is int and 0 < port <= 65535 and port not in ports,
                f"{name}: invalid or conflicting profile port",
            )
            ports.add(port)
        verified_skills = _check_skills(plan, name, observed, skills)
        spec = plan.specialists[requested["specialist"]]
        _require(
            observed["mail"] == requested["mail"], f"{name}: native mail route mismatch"
        )
        if fresh:
            expected = {
                **requested,
                **spec,
                "mode": "web",
                "tool": "dsh",
                "overlay": "append" if requested["overlay"] else None,
            }
            for key, value in observed.items():
                _require(value == expected[key], f"{name}: fresh native {key} mismatch")
        ref = observed["credential_ref"]
        if ref not in checked:
            project.check_credential(ref, plan.credentials[ref] if fresh else None)
            checked.add(ref)
        observed["mail"] = requested["deferred_mail"]
        observed["mail_attachment"] = (
            "deferred" if requested["deferred_mail"] else "none"
        )
        observed["plugins_config"] = requested["plugins_config"]
        observed["private"] = sorted(Path(p).name for p in observed["private"])
        observed["class"] = spec["class"]
        observed["system_skills"] = verified_skills
        observed["assignment_digest"] = plan.revisions[name]
        result[name] = observed
    return {"profiles": result, "specialists": sorted(specialists), "active_agents": 0}


def _verified(plan: _Plan, *, fresh: bool) -> _Row:
    try:
        return _readback(plan, fresh=fresh)
    except (AttributeError, KeyError, IndexError, TypeError):
        raise ValueError("invalid or incomplete native dependency readback") from None


def _replace(plan: _Plan, record: _Row, manifest: _Row) -> None:
    project = plan.project
    project.check_idle()
    current = {
        kind: project.objects(kind) for kind in ("profile", "specialist", "skills")
    }
    for kind, objects in current.items():
        _require(
            objects.keys() <= set(record["owned"][kind]),
            f"refusing to replace unowned Houmao {kind} objects",
        )
    known = project.run("credentials", "dsh", "list")["credentials"]
    for ref, endpoint in plan.credentials.items():
        if ref in known:
            project.check_credential(ref, endpoint)
    record["state"] = "incomplete"
    write_yaml(project.directory.parent / "provenance/manifest.yaml", manifest)
    for kind, objects in current.items():
        for name in objects:
            project.run(kind, "remove", "--name", name)


def _fingerprints(public: _Row) -> dict[str, str]:
    return {name: _digest(row) for name, row in public["profiles"].items()}


def _generation(plan: _Plan, manifest: _Row) -> _Row:
    record = manifest.get("prepare") or {}
    _require(
        record.get("run_id") == plan.run_id
        and record.get("fleet_id") == plan.fleet_id
        and record.get("project") == str(plan.project.directory),
        "missing or foreign native preparation record",
    )
    return record


def prepare(
    root: Path,
    *,
    force: bool = False,
    dry_run: bool = False,
    relay_refs: frozenset[str] = frozenset(),
    member: str | None = None,
) -> _Row:
    """Prepare the native project using only bound inputs visible in this run.

    Parameters
    ----------
    root : Path
        Mounted instantiation directory.
    force : bool, optional
        Replace the selected unlaunched project's registered objects.
    dry_run : bool, optional
        Check local materials without writing files or running native commands.
    relay_refs : frozenset of str, optional
        Explicit model credential names whose proxy holds the upstream secret.

    Returns
    -------
    dict of str to Any
        Verified public profiles and specialist names, or a dry-run plan.
    """
    root = root.absolute()
    plan = _plan(root, member)
    if member is not None:
        relay_refs = relay_refs.intersection(plan.credentials)
    _require(relay_refs <= plan.credentials.keys(), "unknown model relay credential")
    record_file = plan.project.directory.parent / "provenance" / "manifest.yaml"
    manifest = read_yaml(
        record_file if record_file.exists() else root / "provenance/manifest.yaml"
    )
    project = plan.project.directory
    exists = project.exists() and any(project.iterdir())
    previous: _Row = {}
    if exists or "prepare" in manifest:
        _require(force, "native preparation exists, use --force only before launch")
        previous = _generation(plan, manifest)
    if dry_run:
        return {
            "stage": "prepare",
            "dry_run": True,
            "planned": plan.ownership(),
            "deferred": ["native inventory", "profile readback", "zero-agent check"],
        }
    sources = inventory(root)
    if exists or (previous and project.exists()):
        _replace(plan, previous, manifest)
    else:
        plan.project.check_registry()
    record = {
        "run_id": plan.run_id,
        "fleet_id": plan.fleet_id,
        "project": str(project),
        "source": str(root),
        "sources": sources,
        "arguments": {"force": force},
        "tool_version": version("heming"),
        "timestamp": datetime.now(UTC).isoformat(),
        "owned": plan.ownership(),
        "state": "incomplete",
    }
    manifest["prepare"] = record
    write_yaml(record_file, manifest)
    with TemporaryDirectory(dir=record_file.parent) as temp:
        _install(plan, Path(temp), set(relay_refs))
    public = _verified(plan, fresh=True)
    record.update(
        {
            "state": "ready",
            "generation": _digest(
                {
                    "run": plan.run_id,
                    "timestamp": record["timestamp"],
                    "sources": sources,
                }
            ),
            "outputs": _fingerprints(public),
            "profiles": public["profiles"],
        }
    )
    write_yaml(record_file, manifest)
    return {
        "stage": "prepare",
        "dry_run": False,
        "generation": record["generation"],
        **public,
    }


def inspect_project(root: Path, *, member: str | None = None) -> _Row:
    """Inspect a prepared run without reconciling earlier resource choices.

    Parameters
    ----------
    root : Path
        Mounted instantiation directory.

    Returns
    -------
    dict of str to Any
        Current public profile projections and informational changes.
    """
    root = root.absolute()
    plan = _plan(root, member)
    record = _generation(
        plan, read_yaml(plan.project.directory.parent / "provenance" / "manifest.yaml")
    )
    _require(
        record.get("state") == "ready" and plan.project.directory.is_dir(),
        "missing or incomplete native preparation",
    )
    for profile in plan.profiles.values():
        name = profile["agent_name"]
        key = f"instructions/{name}/AGENTS.md"
        _require(
            record["sources"].get(key)
            == hashlib.sha256((root / key).read_bytes()).hexdigest(),
            f"{name}: guide changed after preparation. Restage before launch",
        )
    public = _verified(plan, fresh=False)
    original = record["outputs"]
    drift = sorted(k for k, v in _fingerprints(public).items() if original.get(k) != v)
    return {
        "stage": "prepared",
        "generation": record["generation"],
        **public,
        "drift": drift,
    }
