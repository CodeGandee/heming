"""Resolve Heming fleet authoring documents into portable, independent stages."""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping
from importlib.metadata import version
from pathlib import Path
from typing import Any, Literal

from jinja2 import Environment, TemplateSyntaxError
from jsonschema import Draft202012Validator, SchemaError
from pydantic import BaseModel, ValidationError

from heming.personas import validate_persona
from heming.plugins import PluginError, get_registry
from heming.worker_guidance import GuidanceDocument, parse_guidance

from .common import (
    parse_yaml,
    publish,
    render,
    verify_inventory,
    yaml_bytes,
)
from .guidance_catalog import (
    FrozenCatalog,
    protect_guidance,
    read_protected_guidance,
    separate_guidance,
)
from .guidance_composition import guidance_path, parse_base, parse_layer, read_source
from .material_models import (
    AgentClass,
    AgentTemplate,
    FleetSpec,
    FrozenFleetSpec,
    SpecializationArgs,
    Team,
    TeamTemplate,
)
from .migration import check_migration
from .selection import compatible, effective, select, validate_fleet_guide
from .system_skills import HARNESS, Bundle

_Row = dict[str, Any]
_SPEC = "fleet-spec.yaml"


def _validate[Model: BaseModel](kind: type[Model], row: _Row, location: str) -> Model:
    try:
        return kind.model_validate(row)
    except ValidationError as exc:
        error = exc.errors(include_input=False)[0]
        if error["loc"][:1] == ("agent_guides",):
            raise ValueError(
                f"{location} agent_guides: invalid guide selection"
            ) from None
        field = ".".join(map(str, error["loc"]))
        raise ValueError(f"{location} {field}: {error['msg']}") from None


def _dump(model: BaseModel) -> _Row:
    return model.model_dump(by_alias=True, exclude_unset=True)


def _syntax(text: str, location: str) -> None:
    try:
        Environment().parse(text)
    except TemplateSyntaxError as exc:
        raise ValueError(f"{location} line {exc.lineno}: {exc.message}") from None


def _schema_refs(value: Any) -> Iterator[str]:
    if isinstance(value, list):
        for item in value:
            yield from _schema_refs(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            if key in {"$ref", "$dynamicRef"} and isinstance(item, str):
                target = item.partition("#")[0]
                if target:
                    yield target
            elif key not in {"examples", "default", "enum", "const"}:
                yield from _schema_refs(item)


def _reference(document: str, reference: str, folder: str) -> str:
    """Normalize a document-relative reference before accessing the filesystem."""
    error = f"{document}: invalid {folder} reference {reference!r}"
    target = Path(reference)
    if target.is_absolute() or "\\" in reference or "\x00" in reference:
        raise ValueError(error)
    components = list(Path(document).parent.parts)
    descending = False
    for part in target.parts:
        if part == "..":
            if descending or not components:
                raise ValueError(error)
            components.pop()
        elif part.startswith("."):
            raise ValueError(error)
        else:
            descending = True
            components.append(part)
    if len(components) < 2 or components[0] != folder:
        raise ValueError(error)
    return "/".join(components)


def _render_persona_values(value: Any, context: Mapping[str, Any]) -> Any:
    if isinstance(value, dict):
        return {k: _render_persona_values(v, context) for k, v in value.items()}
    if isinstance(value, list):
        return [_render_persona_values(v, context) for v in value]
    if isinstance(value, str):
        return render(value, context)
    return value


class _Tree:
    """Collect only the referenced portable files of a source tree."""

    def __init__(self, source: Path) -> None:
        if not source.is_dir() or source.is_symlink():
            raise ValueError("expected a material directory without redirection")
        self.root = source.resolve()
        self.files: dict[str, bytes] = {}
        self.skill_ids: dict[str, str] = {}
        self.skills: set[str] = set()
        self.schemas: set[str] = set()
        self.personas: set[str] = set()

    def _path(self, key: str) -> Path:
        path = self.root / key
        if not path.is_relative_to(self.root) or path.resolve() != path:
            raise ValueError(f"redirected material reference {key}")
        return path

    def _read(self, key: str) -> bytes:
        path = self._path(key)
        if not path.is_file():
            raise ValueError(f"missing material {key}")
        return path.read_bytes()

    def document[Model: BaseModel](
        self, key: str, kind: type[Model], *, include: bool = False
    ) -> Model:
        content = self._read(key)
        try:
            data = parse_yaml(content.decode())
        except ValueError as exc:
            raise ValueError(f"{key}: {exc}") from None
        if include:
            self.files[key] = content
        return _validate(kind, data, key)

    def persona(self, document: str, reference: str) -> str:
        """Validate and collect a reusable persona file under ``personas/``."""
        key = _reference(document, reference, "personas")
        if key in self.personas:
            return key
        content = self._read(key)
        try:
            decoded = parse_yaml(content.decode("utf-8"))
            validate_persona(decoded)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError(f"{document}: invalid persona {key}: {exc}") from None
        self.personas.add(key)
        self.files[key] = content
        return key

    def collect_persona_pool(self) -> dict[str, _Row]:
        """Validate and include all reusable persona documents under ``personas/``."""
        pool: dict[str, _Row] = {}
        folder = self.root / "personas"
        if not folder.exists():
            return pool
        if folder.is_symlink() or not folder.is_dir():
            raise ValueError("redirected or non-directory personas folder")
        for path in sorted(folder.rglob("*")):
            if path.is_dir():
                if path.is_symlink():
                    raise ValueError(
                        f"redirected persona directory {path.relative_to(self.root)}"
                    )
                continue
            if path.name.startswith("."):
                continue
            if path.suffix.lower() not in {".yaml", ".yml", ".json"}:
                continue
            rel = path.relative_to(self.root).as_posix()
            key = self.persona(_SPEC, rel)
            pool[Path(key).stem] = parse_yaml(self.files[key].decode("utf-8"))
        return pool

    def guide(self, reference: str) -> None:
        key = _reference(_SPEC, reference, "shared")
        content = self._read(key)
        if not key.endswith(".md"):
            raise ValueError(
                "Use a literal shared/AGENTS.md workspace guide. Run migrate"
            )
        validate_fleet_guide(content.decode())
        self.files[key] = content

    def guidance(
        self, reference: str, role: Literal["base", "layer", "template"]
    ) -> None:
        label = "agent_guides" if role == "layer" else "task.guidance"
        try:
            guidance_path(reference)
            if reference in self.files:
                raise ValueError("overlapping material roles")
            _, content = read_source(self.root / reference)
        except ValueError:
            raise ValueError(
                f"invalid, missing or redirected {label} reference"
            ) from None
        if role == "layer":
            parse_layer(content)
        else:
            try:
                parse_base(content)
            except ValueError:
                if role != "template":
                    raise
                parse_layer(content)
        self.files[reference] = content

    def schema(self, document: str, reference: str) -> None:
        key = _reference(document, reference, "message-schemas")
        if key in self.schemas:
            return
        content = self._read(key)
        try:
            schema = json.loads(content)
            Draft202012Validator.check_schema(schema)
        except (ValueError, SchemaError):
            raise ValueError(f"{document}: invalid JSON Schema {key}") from None
        self.schemas.add(key)
        self.files[key] = content
        for dependency in _schema_refs(schema):
            self.schema(key, dependency)

    def skill(self, document: str, reference: str) -> str:
        key = _reference(document, reference, "skills")
        if key == "skills/system" or key.startswith("skills/system/"):
            raise ValueError(
                f"{document}: reserved system path {key}, use system_skills"
            )
        if key in self.skills:
            return key
        path = self._path(key)
        if not path.is_dir():
            raise ValueError(f"{document}: missing skill {key}")
        entries = [
            name for name in ("SKILL.md", "SKILL.md.j2") if (path / name).is_file()
        ]
        if len(entries) != 1:
            raise ValueError(
                f"{document}: require one SKILL.md or SKILL.md.j2 at {key}"
            )
        targets: set[Path] = set()
        for item in sorted(path.rglob("*")):
            relative = item.relative_to(path)
            if any(
                part.startswith(".") or part == "__pycache__" for part in relative.parts
            ):
                continue
            if item.is_symlink():
                raise ValueError(f"redirected skill file {key}/{relative}")
            if item.is_dir():
                continue
            location = f"{key}/{relative}"
            if item.suffix.lower() in {".key", ".pem", ".p12"} or item.stem.lower() in {
                "credentials",
                "secrets",
                "private",
                "auth",
                "proxy",
            }:
                raise ValueError(f"private file in skill {key}")
            content = self._read(location)
            target = relative
            if item.suffix == ".j2":
                _syntax(content.decode(), location)
                target = relative.with_suffix("")
            if target in targets:
                raise ValueError(f"skill file collision {key}/{target}")
            targets.add(target)
            self.files[location] = content
        text = self.files[f"{key}/{entries[0]}"].decode()
        identity = path.name
        if text.startswith("---\n") and "\n---" in text[4:]:
            metadata = parse_yaml(text[4:].partition("\n---")[0])
            identity = metadata.get("name", identity)
            if not isinstance(identity, str) or not identity.strip():
                raise ValueError(f"{key}: invalid skill name")
        for name in (path.name, identity):
            if name.startswith("heming-"):
                raise ValueError(
                    f"{key}: skill identity collision with system name {name}"
                )
            previous = self.skill_ids.setdefault(name, key)
            if previous != key:
                raise ValueError(f"skill identity collision: {previous} and {key}")
        self.skills.add(key)
        return key

    def template(self, key: str) -> AgentTemplate:
        template = self.document(key, AgentTemplate)
        if template.system_prompt is not None:
            _syntax(template.system_prompt, f"{key} system_prompt")
        if template.persona is not None:
            self.persona(key, template.persona)
        for reference in template.inherent_skills:
            self.skill(key, reference)
        return template

    def team(self, key: str) -> TeamTemplate:
        team = self.document(key, TeamTemplate)
        for rule in team.handoffs:
            if rule.message_schema:
                self.schema(key, rule.message_schema)
        for role in team.roles.values():
            self.template(_reference(key, role.agent, "agents"))
            if role.persona is not None:
                self.persona(key, role.persona)
            for reference in role.additional_skills:
                self.skill(key, reference)
        return team


def validate_templates(source: Path) -> _Row:
    """Check reusable agent, team, and persona templates without resolving arguments.

    Parameters
    ----------
    source : Path
        Template tree containing any subset of authoring components.

    Returns
    -------
    dict of str to Any
        Template definitions keyed by component kind and name.
    """
    tree = _Tree(source)
    agents = {
        p.stem: _dump(tree.template(p.relative_to(source).as_posix()))
        for p in sorted((source / "agents").glob("*.yaml"))
    }
    teams = {
        p.parent.name: _dump(tree.team(p.relative_to(source).as_posix()))
        for p in sorted((source / "teams").glob("*/team.yaml"))
    }
    personas = tree.collect_persona_pool()
    for path in sorted((source / "message-schemas").rglob("*.json")):
        tree.schema(_SPEC, path.relative_to(source).as_posix())
    for path in sorted((source / "shared").rglob("AGENTS.md")):
        tree.guide(path.relative_to(source).as_posix())
    for path in [
        source / "guidance.yaml",
        *sorted((source / "guidance").rglob("*.yaml")),
    ]:
        if path.exists():
            tree.guidance(path.relative_to(source).as_posix(), "template")
    for pattern in ("SKILL.md", "SKILL.md.j2"):
        for path in sorted((source / "skills").rglob(pattern)):
            tree.skill(_SPEC, path.parent.relative_to(source).as_posix())
    return {"agents": agents, "teams": teams, "personas": personas}


def _validate_plugins(fleet: FleetSpec | FrozenFleetSpec) -> None:
    """Delegate task-kind and extra-service validation to registered plugins."""
    registry = get_registry()
    try:
        task_plugin = registry.require_task(fleet.task.kind)
    except PluginError as exc:
        raise ValueError(f"{_SPEC} task.kind: {exc}") from None
    task_plugin.validate_task(
        fleet.task.spec,
        services=fleet.services.model_dump(exclude_unset=True),
    )

    for svc_name, svc_cfg in fleet.services.extra_services.items():
        if not isinstance(svc_cfg, Mapping):
            raise TypeError(
                f"{_SPEC} services.extra_services.{svc_name}: expected a mapping"
            )
        provider_kind = svc_cfg.get("provider")
        plugin = (
            registry.get_service_provider(provider_kind)
            if isinstance(provider_kind, str)
            else None
        ) or registry.service_provider_for_name(svc_name)
        if plugin is None:
            raise ValueError(
                f"{_SPEC} services.extra_services.{svc_name}: no ServiceProviderPlugin registered for {provider_kind or svc_name!r}"
            )


def _check_fleet(
    tree: _Tree,
    fleet: FleetSpec | FrozenFleetSpec,
    teams: dict[str, Team],
    agents: dict[str, AgentClass],
) -> None:
    """Validate the same roster, communication, and plugin rules across stages."""
    tree.guide(fleet.instructions.workspace_guide)
    if isinstance(fleet, FleetSpec):
        tree.guidance(fleet.task.guidance, "base")
        paths = dict.fromkeys(
            path for guide in fleet.agent_guides.values() for path in guide.paths
        )
        for path in paths:
            tree.guidance(path, "layer")
    for rule in fleet.cross_team_handoffs:
        for endpoint in (rule.sender, rule.to):
            if (
                endpoint.team not in teams
                or endpoint.role not in teams[endpoint.team].roles
            ):
                raise ValueError(
                    f"{_SPEC}: unknown handoff endpoint {endpoint.team}.{endpoint.role}"
                )
        if rule.message_schema:
            tree.schema(_SPEC, rule.message_schema)
    for name, agent in agents.items():
        if agent.git.repository not in fleet.services.git.repositories:
            raise ValueError(
                f"agents/{name}.yaml: unknown git.repository {agent.git.repository}"
            )
    members = {
        role.agent_class for team in teams.values() for role in team.roles.values()
    }
    services = fleet.services
    selected: set[str] = set()
    for group in [
        *(services.chat.groups.values() if services.chat else []),
        services.email,
        services.model_observer,
    ]:
        if group and group.members != "all":
            selected.update(group.members.classes)
    if selected - members:
        raise ValueError(
            f"{_SPEC} services reference unknown classes {sorted(selected - members)}"
        )

    comm = fleet.communication
    if comm.cross_team is not None:
        for left, right in comm.cross_team.allowed_pairs:
            if left not in teams or right not in teams:
                raise ValueError(
                    f"{_SPEC} communication.cross_team.allowed_pairs references unknown team"
                )
        for endpoint in comm.cross_team.liaison_roles:
            if (
                endpoint.team not in teams
                or endpoint.role not in teams[endpoint.team].roles
            ):
                raise ValueError(
                    f"{_SPEC} communication.cross_team.liaison_roles references unknown endpoint {endpoint.team}.{endpoint.role}"
                )
    for group_name, group_spec in comm.channel_groups.items():
        if group_spec.members == "all":
            continue
        if unknown_teams := set(group_spec.members.teams) - set(teams):
            raise ValueError(
                f"{_SPEC} communication.channel_groups.{group_name} references unknown teams {sorted(unknown_teams)}"
            )
        if unknown_classes := set(group_spec.members.classes) - members:
            raise ValueError(
                f"{_SPEC} communication.channel_groups.{group_name} references unknown classes {sorted(unknown_classes)}"
            )
        for endpoint in group_spec.members.roles:
            if (
                endpoint.team not in teams
                or endpoint.role not in teams[endpoint.team].roles
            ):
                raise ValueError(
                    f"{_SPEC} communication.channel_groups.{group_name} references unknown role {endpoint.team}.{endpoint.role}"
                )

    _validate_plugins(fleet)


def _specialization(
    source: Path, *, all_classes: bool = False, frozen: bool = False
) -> tuple[_Row, dict[str, bytes], dict[str, dict[str, str]]]:
    tree = _Tree(source)
    check_migration(tree.root)
    try:
        fleet: FleetSpec | FrozenFleetSpec = (
            tree.document(_SPEC, FrozenFleetSpec, include=True)
            if frozen
            else tree.document(_SPEC, FleetSpec, include=True)
        )
    except ValueError as exc:
        raise ValueError(f"{exc}. Inspect or migrate the specialization") from None
    compatible(_SPEC, fleet.infrastructure_version)
    teams: dict[str, Team] = {}
    agents: dict[str, AgentClass] = {}
    for name, spec in fleet.teams.items():
        key = _reference(_SPEC, spec.definition, "teams")
        team = tree.document(key, Team, include=True)
        teams[name] = team
        for role in team.roles.values():
            if role.persona is not None:
                tree.persona(key, role.persona)
        for rule in team.handoffs:
            if rule.message_schema:
                tree.schema(key, rule.message_schema)
    names = {
        role.agent_class for team in teams.values() for role in team.roles.values()
    }
    if all_classes:
        names.update(p.stem for p in (source / "agents").glob("*.yaml"))
    for class_name in sorted(names):
        path = f"agents/{class_name}.yaml"
        agent = tree.document(path, AgentClass, include=True)
        agents[class_name] = agent
        if agent.persona is not None:
            tree.persona(path, agent.persona)
        for skill in agent.skills:
            tree.skill(path, skill)
    tree.collect_persona_pool()
    _check_fleet(tree, fleet, teams, agents)
    selected = effective(
        fleet.system_skills,
        [ident for agent in agents.values() for ident in agent.system_skills],
    )
    records = select(selected, tree.files, source=tree.root)
    return _dump(fleet), tree.files, records


def validate_specialization(source: Path) -> _Row:
    """Validate current fleet references and return the fleet document.

    Parameters
    ----------
    source : Path
        Editable specialization directory, including directly authored materials.

    Returns
    -------
    dict of str to Any
        The validated fleet specification, without resolving runtime fields.
    """
    return _specialization(source, all_classes=True)[0]


def frozen_catalog(inputs: Path) -> FrozenCatalog:
    """Load the original task, named guides and source bytes for binding.

    Parameters
    ----------
    inputs : Path
        Public snapshot paired with its operator-only guidance sibling.

    Returns
    -------
    FrozenCatalog
        Verified catalog usable without access to the original authoring tree.
    """
    verify_inventory(inputs)
    fleet = _Tree(inputs).document(_SPEC, FrozenFleetSpec)
    return FrozenCatalog.load(inputs, fleet)


def frozen_guidance(inputs: Path) -> GuidanceDocument:
    """Recover the protected version 1 seed for an uncomposed fleet.

    Parameters
    ----------
    inputs : Path
        Public snapshot whose selector names the original source by digest.

    Returns
    -------
    GuidanceDocument
        Parsed original after verifying file identity, mode and content.
    """
    verify_inventory(inputs)
    fleet = _Tree(inputs).document(_SPEC, FrozenFleetSpec)
    if fleet.guidance_catalog_sha256 is not None:
        raise ValueError("composed guidance requires a verified worker binding")
    return parse_guidance(read_protected_guidance(inputs, fleet.task.guidance_sha256))


def verify_snapshot(source: Path, *, public_only: bool = False) -> _Row:
    """Check a frozen inventory and return the validated fleet document.

    Parameters
    ----------
    source : Path
        A run's frozen inputs directory.
    public_only : bool, optional
        Verify the public inventory alone during native worker preparation.

    Returns
    -------
    dict of str to Any
        The verified fleet specification independent of all editable sources.
    """
    verify_inventory(source)
    spec, files, records = _specialization(source, all_classes=True, frozen=True)
    if not public_only:
        FrozenCatalog.load(source, FrozenFleetSpec.model_validate(spec))
    manifest = parse_yaml((source / "provenance/manifest.yaml").read_text())
    if files.keys() != manifest["freeze"]["outputs"].keys():
        raise ValueError("frozen inventory includes unselected materials")
    if manifest["freeze"].get("system_skills") != records:
        raise ValueError("frozen system skill inventory mismatch")
    return spec


def freeze(
    source: Path, output: Path, *, dry_run: bool = False, force: bool = False
) -> _Row:
    """Freeze one selected specialization and its portable references.

    Parameters
    ----------
    source, output
        Editable specialization and run-specific inputs directory.
    dry_run, force
        Preview the snapshot or request replacement. Existing frozen inputs
        remain immutable even with explicit replacement.

    Returns
    -------
    dict of str to Any
        Publication plan with the files selected for the run.
    """
    spec, files, records = _specialization(source)
    task_kind = spec["task"].get("kind", "general")
    try:
        task_plugin = get_registry().require_task(task_kind)
    except PluginError as exc:
        raise ValueError(f"{_SPEC} task.kind: {exc}") from None
    frozen_task_spec = task_plugin.freeze_task(
        spec["task"].get("spec", {}),
        source_root=source.resolve(),
        files=files,
    )
    if frozen_task_spec or "spec" in spec["task"]:
        spec["task"]["spec"] = frozen_task_spec
    objects = separate_guidance(spec, files)
    _validate(FrozenFleetSpec, spec, _SPEC)
    files[_SPEC] = yaml_bytes(spec)
    plan = publish(
        output, files, source=source, force=force, dry_run=True, stage="freeze"
    )
    private = output.absolute().parent / "guidance"
    if source.resolve().is_relative_to(private) or private.is_relative_to(
        source.resolve()
    ):
        raise ValueError("protected guidance and source overlap")
    for digest, content in objects.items():
        protect_guidance(output, digest, content, dry_run=dry_run)
    if dry_run:
        return plan
    return publish(
        output, files, source=source, force=force, stage="freeze", system_skills=records
    )


def _normalize_persona_ref(
    tree: _Tree, document: str, reference: str
) -> str:
    """Resolve either a relative path or bare persona filename into ``personas/``."""
    if "/" not in reference and not reference.startswith("."):
        for suffix in ("", ".yaml", ".yml", ".json"):
            candidate = f"personas/{reference}{suffix}"
            if (tree.root / candidate).is_file():
                return tree.persona(_SPEC, candidate)
        raise ValueError(f"{document}: unknown persona reference {reference!r}")
    return tree.persona(document, reference)


def _specialize_team_roles(
    tree: _Tree, args: SpecializationArgs, agents: dict[str, AgentTemplate]
) -> tuple[dict[str, Team], dict[str, list[str]]]:
    teams: dict[str, Team] = {}
    uses: dict[str, tuple[str, list[str]]] = {}
    base_skills = {}
    for name, variant in args.agents.items():
        location = f"agents/{variant.template}.yaml"
        base_skills[name] = [
            tree.skill(location, skill) for skill in agents[name].inherent_skills
        ] + [
            tree.skill(_SPEC, f"skills/{skill}") for skill in variant.additional_skills
        ]
    for team_name, choice in args.teams.items():
        document = f"teams/{choice.template}/team.yaml"
        template = tree.team(document)
        if (
            choice.roles.keys() != template.roles.keys()
            or not choice.role_counts.keys() <= template.roles.keys()
            or not choice.role_personas.keys() <= template.roles.keys()
        ):
            raise ValueError(
                f"teams.{team_name}: roles must match {document} {sorted(template.roles)}"
            )
        roles: dict[str, _Row] = {}
        for role_name, role in template.roles.items():
            name = choice.roles[role_name]
            here = f"teams.{team_name}.{role_name}"
            if name not in args.agents:
                raise ValueError(f"{here}: unknown class {name}")
            if (
                _reference(document, role.agent, "agents")
                != f"agents/{args.agents[name].template}.yaml"
            ):
                raise ValueError(
                    f"{here}: {name} requires an incompatible agent template"
                )
            additions = [tree.skill(document, ref) for ref in role.additional_skills]
            skills = list(dict.fromkeys(base_skills[name] + additions))
            previous, previous_skills = uses.setdefault(name, (here, skills))
            difference = set(previous_skills).symmetric_difference(skills)
            if difference:
                raise ValueError(
                    f"skill conflict for {name} between {previous} and {here}: {sorted(difference)}"
                )
            role_entry: _Row = {
                "class": name,
                "count": choice.role_counts.get(role_name, role.count),
            }
            chosen_persona = choice.role_personas.get(role_name)
            if chosen_persona is not None:
                persona_key = _normalize_persona_ref(tree, _SPEC, chosen_persona)
                role_entry["persona"] = f"../../{persona_key}"
            elif role.persona is not None:
                persona_key = tree.persona(document, role.persona)
                role_entry["persona"] = f"../../{persona_key}"
            roles[role_name] = role_entry
        definition = _dump(template) | {"roles": roles}
        if choice.charter is not None:
            definition["charter"] = (
                _dump(choice.charter)
                if isinstance(choice.charter, BaseModel)
                else choice.charter
            )
        if extra := template.extra | choice.extra:
            definition["extra"] = extra
        team = _validate(Team, definition, f"teams.{team_name}")
        teams[team_name] = team
        tree.files[f"teams/{team_name}/team.yaml"] = yaml_bytes(_dump(team))
    for name, (_, applied) in uses.items():
        base_skills[name] = applied
    return teams, base_skills


def _specialize_classes(
    tree: _Tree,
    args: SpecializationArgs,
    templates: dict[str, AgentTemplate],
    skills: dict[str, list[str]],
) -> dict[str, AgentClass]:
    classes: dict[str, AgentClass] = {}
    for name, variant in args.agents.items():
        template = templates[name]
        extra = template.extra | variant.extra
        context = (
            args.arguments
            | variant.arguments
            | {
                "agent": _dump(template) | {"extra": extra},
                "agent_class_name": name,
                "extra": extra,
            }
        )
        path = f"agents/{name}.yaml"
        prompt = None
        if template.system_prompt is not None:
            try:
                prompt = render(template.system_prompt, context)
            except ValueError as exc:
                raise ValueError(
                    f"agents/{variant.template}.yaml system_prompt for {name}: {exc}"
                ) from None
        persona_ref: str | None = None
        if variant.persona is not None:
            persona_key = _normalize_persona_ref(tree, _SPEC, variant.persona)
            if variant.persona_arguments:
                raw_doc = parse_yaml(tree.files[persona_key].decode("utf-8"))
                rendered_doc = validate_persona(
                    _render_persona_values(raw_doc, variant.persona_arguments)
                )
                target_key = f"personas/{name}.yaml"
                tree.files[target_key] = yaml_bytes(rendered_doc)
                persona_ref = f"../{target_key}"
            else:
                persona_ref = f"../{persona_key}"
        elif template.persona is not None:
            persona_key = tree.persona(f"agents/{variant.template}.yaml", template.persona)
            if variant.persona_arguments:
                raw_doc = parse_yaml(tree.files[persona_key].decode("utf-8"))
                rendered_doc = validate_persona(
                    _render_persona_values(raw_doc, variant.persona_arguments)
                )
                target_key = f"personas/{name}.yaml"
                tree.files[target_key] = yaml_bytes(rendered_doc)
                persona_ref = f"../{target_key}"
            else:
                persona_ref = f"../{persona_key}"

        repositories = args.services.git.repositories
        if len(repositories) != 1 and variant.repository is None:
            raise ValueError(
                f"agents.{name}.repository is required when multiple repositories are selected"
            )
        repository = variant.repository or next(iter(repositories))
        document: _Row = {
            "execution": None,
            **({"persona": persona_ref} if persona_ref is not None else {}),
            **({"system_prompt": prompt} if prompt is not None else {}),
            "skills": [f"../{key}" for key in dict.fromkeys(skills[name])],
            "mcp_servers": variant.mcp_servers,
            "git": {"repository": repository, "branch": None},
            "workspace": variant.workspace.model_dump()
            if variant.workspace
            else {
                "root": None,
                "project_dir": "project/",
                "notes_dir": "notes/",
                "scratch_dir": "scratch/",
            },
            "communication": _dump(variant.communication)
            if variant.communication
            else {
                "chat": bool(args.services.chat),
                "email": bool(args.services.email and args.services.email.enabled),
            },
        }
        if variant.system_skills:
            document["system_skills"] = effective([], variant.system_skills)
        if variant.required_capabilities:
            document["required_capabilities"] = variant.required_capabilities
        if extra:
            document["extra"] = extra
        classes[name] = _validate(AgentClass, document, path)
        tree.files[path] = yaml_bytes(document)
    return classes


def specialize(
    source: Path,
    output: Path,
    arguments: _Row,
    *,
    catalog: Mapping[str, Bundle],
    force: bool = False,
    dry_run: bool = False,
) -> _Row:
    """Generate an editable specialization without consulting earlier outputs.

    Parameters
    ----------
    source, output
        Template directory and destination specialization.
    catalog
        Installed system bundles provided by the fleet manager.
    arguments
        Single resolved selection of variants, teams, services, communication, and task.
    force, dry_run
        Replace the selected editable tree or only preview publication.

    Returns
    -------
    dict of str to Any
        Publication plan for the validated specialization.
    """
    args = _validate(SpecializationArgs, arguments, "specialization arguments")
    tree = _Tree(source)
    templates = {
        name: tree.template(f"agents/{item.template}.yaml")
        for name, item in args.agents.items()
    }
    teams, skills = _specialize_team_roles(tree, args, templates)
    classes = _specialize_classes(tree, args, templates, skills)
    tree.collect_persona_pool()
    fleet = args.model_dump(
        by_alias=True, exclude_unset=True, exclude={"arguments", "agents", "teams"}
    )
    fleet.update(
        kind="FleetSpec",
        version=1,
        infrastructure_version=version("heming"),
        system_skills=effective([HARNESS], args.system_skills),
        teams={
            name: {"definition": f"teams/{name}/team.yaml", "count": item.count}
            for name, item in args.teams.items()
        },
    )
    _check_fleet(tree, _validate(FleetSpec, fleet, _SPEC), teams, classes)
    selected = effective(
        fleet["system_skills"],
        [ident for agent in classes.values() for ident in agent.system_skills],
    )
    records = select(selected, tree.files, catalog=catalog)
    tree.files[_SPEC] = yaml_bytes(fleet)
    return publish(
        output,
        tree.files,
        source=source,
        force=force,
        dry_run=dry_run,
        stage="specialize",
        arguments=arguments,
        system_skills=records,
    )
