"""End-user exercises of the installed heming-fleet-mgr authoring commands."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import click
import pytest
from click.testing import CliRunner
from jsonschema import Draft202012Validator

from heming.fleet.common import parse_yaml, read_yaml, write_yaml
from heming.plugins import BaseCliPlugin, PluginRegistry, reset_registry, set_registry
from heming_fleet_mgr.cli import main, mount_plugins


@pytest.fixture(autouse=True)
def _directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.chdir(tmp_path)
    reset_registry()
    yield
    reset_registry()


def _invoke(*args: str, stdin: str = "", ok: bool = True) -> str:
    result = CliRunner().invoke(main, args, input=stdin)
    if ok:
        assert result.exit_code == 0, (result.output, result.exception)
        return result.stdout
    assert result.exit_code != 0 and not result.stdout, result.output
    assert "Traceback" not in result.stderr
    return result.stderr


def test_render() -> None:
    """Render one text source without interpreting the file syntax."""
    assert "heming-fleet-mgr" in _invoke("--version")
    assert "render" in _invoke("utils", "--help")
    cmd = ("utils", "render")
    assert _invoke(*cmd, "--string", "{{ name }}\n", "--set", "name=Alice") == "Alice\n"
    assert _invoke(*cmd, "--file", "-", stdin="raw $ENV {{ 2+2 }}\n") == "raw $ENV 4\n"
    Path("photo.yaml").write_text("# comment\nbody: {{ data }}\n")
    assert (
        _invoke(
            *cmd, "--file", "photo.yaml", "--context", "-", stdin='{"data":"{{ raw }}"}'
        )
        == "# comment\nbody: {{ raw }}\n"
    )
    _invoke(
        *cmd,
        "--file",
        "photo.yaml",
        "--context",
        "-",
        "--set",
        "data=ok",
        "--output",
        "out",
        stdin="data: ignored",
    )
    assert Path("out").read_text() == "# comment\nbody: ok\n"
    for bad in [
        ("--string", "a", "--file", "-"),
        ("--file", "-", "--context", "-"),
        ("--set", "noequal", "--string", "x"),
        ("--string", "{{ missing }}"),
    ]:
        assert "error" in json.loads(_invoke("--json", *cmd, *bad, ok=False))
    _invoke(*cmd, "--file", "photo.yaml", "--output", "absent", ok=False)
    assert not Path("absent").exists()


def test_composition() -> None:
    """Compose defaults and override a group and field before piping text."""
    Path("role").mkdir()
    for choice in ("viewer", "author"):
        Path(f"role/{choice}.yaml").write_text(f"name: {choice}\n")
    Path("base.yaml").write_text(
        "defaults: [ {role: viewer}, _self_ ]\nselected: $" + "{role.name}\n"
    )
    cmd = ("utils", "compose", "--config-dir", ".", "--config-name", "base")
    data = _invoke(
        *cmd, "--override", "role=author", "--override", "role.name=reviewer"
    )
    assert (
        _invoke(
            "utils",
            "render",
            "--context",
            "-",
            "--string",
            "{{ selected }}",
            stdin=data,
        )
        == "reviewer"
    )
    assert json.loads(_invoke("--json", *cmd))["selected"] == "viewer"
    for missing in ("$" + "{typo}", "???"):
        Path("base.yaml").write_text("name: " + missing)
        assert "name" in _invoke(*cmd, ok=False)
    Path("base.yaml").write_text("defaults: [missing]")
    _invoke(*cmd, ok=False)
    assert not Path("outputs").exists()


def test_scaffolds() -> None:
    """Exercise every starter and validate its exported JSON schema."""
    for kind, path in [
        ("specialization", "direct"),
        ("template", "source"),
        ("team", "teams/core"),
        ("agent", "researcher.yaml"),
        ("skill", "example-workflow"),
        ("persona", "me.yaml"),
        ("bindings", "binding.yaml"),
    ]:
        result = json.loads(_invoke("--json", "scaffold", kind, "--output", path))
        assert result["starter"] == kind and Path(path).exists()
        _invoke("scaffold", kind, "--output", path, ok=False)
    for stage, kind, path in [
        ("template", "agent", "researcher.yaml"),
        ("template", "team", "teams/core/team.yaml"),
        ("arguments", "bindings", "binding.yaml"),
        ("specialization", "fleet-spec", "direct/fleet-spec.yaml"),
    ]:
        options = ("--stage", stage, "--kind", kind)
        data = json.loads(_invoke("parse", *options, path))
        schema = json.loads(_invoke("schema", *options))
        Draft202012Validator(schema).validate(data)
    assert Path("example-workflow/SKILL.md").exists()
    _invoke("scaffold", "skill", "--output", "heming-reserved", ok=False)
    _invoke("validate", "--stage", "template", "source")
    _invoke("validate", "--stage", "specialization", "direct")
    _invoke("scaffold", "agent", "--stage", "specialization", "--output", "extra.yaml")
    _invoke("parse", "--stage", "specialization", "--kind", "agent", "extra.yaml")
    _invoke("parse", "--stage", "template", "--kind", "agent", "extra.yaml", ok=False)
    inspected = json.loads(
        _invoke("--json", "inspect", "--stage", "specialization", "direct")
    )
    assert "execution" in inspected["unassigned"]["researcher"]
    assert "researcher" in inspected["personas"]
    manifest = Path("direct/provenance/manifest.yaml")
    assert "heming-agent-harness" in manifest.read_text()
    manifest.unlink()
    _invoke("validate", "--stage", "specialization", "direct")
    _invoke("scaffold", "bindings", "--output", "absent/args.yaml", "--dry-run")
    assert not Path("absent").exists()


def test_private_endpoint_diagnostics() -> None:
    """Identify unsafe service fields without printing any part of a credential."""
    _invoke("scaffold", "bindings", "--output", "binding.yaml")
    cmd = (
        "--json",
        "parse",
        "--stage",
        "arguments",
        "--kind",
        "bindings",
        "binding.yaml",
    )
    data = json.loads(_invoke(*cmd))
    provider = data["resources"]["service_providers"]["project"]
    original = provider["endpoint"]
    provider["endpoint"] = "https://user:private-test-value@host.invalid/project.git"
    Path("binding.yaml").write_text(json.dumps(data))
    message = json.loads(_invoke(*cmd, ok=False))["error"]
    assert "service_providers.project" in message and "endpoint" in message
    assert "private-test-value" not in message and "host.invalid" not in message
    provider["endpoint"] = original
    data["services"]["git"].pop("grants_ref")
    Path("binding.yaml").write_text(json.dumps(data))
    assert "services.git.grants_ref" in _invoke(*cmd, ok=False)


def test_persona(tmp_path: Path) -> None:
    """The parser renders only string values and retains profile metadata."""
    cmd = ("parse", "--stage", "template", "--kind", "persona", "me.yaml")
    Path("me.yaml").write_text(
        'persona:\n  name: "{{ who }}"\n  summary: "{{ who }} leads reviews"\n'
        '  style: "{{ who }} investigates"\nextra: [true, 3, "{{ who }}"]\n'
    )
    result = json.loads(_invoke(*cmd, "--set", "who=Ada"))
    assert result["persona"]["style"] == "Ada investigates"
    assert result["persona"]["summary"] == "Ada leads reviews"
    assert result["extra"] == [True, 3, "Ada"]
    _invoke(*cmd, ok=False)
    _invoke(*cmd, "--set", "who= ", ok=False)
    assert len(list(tmp_path.iterdir())) == 1


def test_offline_pipeline() -> None:
    """Consume edits at each stage, preserving snapshots and original baselines."""
    _invoke("scaffold", "template", "--output", "templates")
    cmd = (
        "specialize",
        "--source",
        "templates",
        "--output",
        "specialization",
        "--config-dir",
        "templates",
        "--config-name",
        "specialization-args",
    )
    _invoke(*cmd, "--dry-run")
    assert not Path("specialization").exists()
    _invoke(*cmd)
    _invoke(*cmd, ok=False)
    edit = Path("specialization/agents/researcher.yaml")
    edit.write_text(edit.read_text().replace("collaborative engineering", "distributed consensus"))
    assert (
        "agents/researcher.yaml"
        in json.loads(_invoke("--json", "diff", "specialization"))["changed"]
    )
    _invoke(
        *cmd, "--override", "agents.researcher.template=missing", "--force", ok=False
    )
    assert "distributed consensus" in edit.read_text()
    run = Path("runs/example")
    freeze = ("freeze", "--source", "specialization", "--output", str(run / "inputs"))
    _invoke(*freeze)
    _invoke(*freeze, ok=False)
    assert "distributed consensus" in (run / "inputs/agents/researcher.yaml").read_text()
    _invoke(*cmd, "--force")
    assert "distributed consensus" not in edit.read_text()
    assert "changed" in _invoke("diff", "specialization", str(run / "inputs"))
    shutil.rmtree("templates")
    _invoke("validate", "--stage", "inputs", str(run / "inputs"))
    _invoke("scaffold", "bindings", "--output", "bind.yaml")
    authored = read_yaml(Path("bind.yaml"))
    assert authored["resources"]["python_projects"] == {"worker": {"template": "default"}}
    bound = str(run / "instantiation")
    _invoke(
        "instantiate",
        "bind",
        "--source",
        str(run / "inputs"),
        "--output",
        bound,
        "--config-dir",
        ".",
        "--config-name",
        "bind",
    )
    _invoke("validate", "--stage", "bound", bound)
    resources = read_yaml(Path(bound) / "resources.yaml")
    fleet_id = read_yaml(run / "inputs/fleet-spec.yaml")["fleet_id"]
    assert resources["python_projects"]["worker"] == {
        "scope": "per-run",
        "template": "default",
        "fleet_id": fleet_id,
        "run_id": "example",
        "manifest": f"/srv/heming/workspaces/{fleet_id}/example/pixi/pixi.toml",
    }
    inspected = json.loads(_invoke("--json", "inspect", "--stage", "bound", bound))
    assert len(inspected["agents"]) == 1
    assert inspected["communication"]["topology"] == "open-fleet"
    agent_info = next(iter(inspected["agents"].values()))
    assert agent_info["persona"] == "inputs/personas/researcher.yaml"
    assert agent_info["persona_card"]["name"] == "Researcher"

    (run / "inputs/agents/researcher.yaml").write_text("edited")
    _invoke("validate", "--stage", "inputs", str(run / "inputs"), ok=False)


def test_cli_failure_boundaries(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep private variables, source choices and target materials separate."""
    assert "error" in json.loads(_invoke("--json", "--unknown", ok=False))
    _invoke("scaffold", "template", "--output", "templates")
    _invoke("scaffold", "specialization", "--output", "dest")
    baseline = Path("dest/provenance/manifest.yaml").read_bytes()
    original = Path("templates/specialization-args.yaml")
    selection = Path("dest/config/choices.yaml")
    selection.parent.mkdir()
    shutil.copyfile(original, selection)
    cmd = ("specialize", "--source", "templates", "--output", "dest", "--force")
    _invoke(*cmd, "--config-dir", "dest/config", "--config-name", "choices", ok=False)
    assert selection.is_file()
    monkeypatch.setenv("SECRET_FLEET_VALUE", "never-retain")
    original.write_text(
        original.read_text().replace(
            "subject: collaborative engineering",
            "subject: $" + "{oc.env:SECRET_FLEET_VALUE}",
        )
    )
    message = _invoke(
        *cmd,
        "--config-dir",
        "templates",
        "--config-name",
        "specialization-args",
        ok=False,
    )
    assert "never-retain" not in message
    assert selection.read_text().find("never-retain") == -1
    assert Path("dest/provenance/manifest.yaml").read_bytes() == baseline


@pytest.mark.parametrize("structured", [True, False])
def test_compatibility_diagnostics(structured: bool) -> None:
    """Allow minor and patch drift while retaining parseable stdout."""
    _invoke("scaffold", "specialization", "--output", "authored")
    spec = Path("authored/fleet-spec.yaml")
    spec.write_text(spec.read_text().replace("0.1.0", "0.2.0"))
    page = Path("authored/skills/system/heming-agent-harness/SKILL.md")
    page.write_text(page.read_text().replace("0.1.0", "0.1.1"))
    args = ["validate", "--stage", "specialization", "authored"]
    result = CliRunner().invoke(main, ["--json", *args] if structured else args)
    assert result.exit_code == 0, result.output
    if structured:
        assert json.loads(result.stdout)["valid"]
        issues = [json.loads(line) for line in result.stderr.splitlines()]
        assert {i["observed"] for i in issues} == {"0.1.1", "0.2.0"}
        assert all(i["severity"] == "warning" for i in issues)
    else:
        assert (
            "Warning:" in result.stderr
            and "0.2.0" in result.stderr
            and "0.1.1" in result.stderr
        )
    spec.write_text(spec.read_text().replace("0.2.0", "9.0.0"))
    assert "migrate" in _invoke(*args, ok=False)


def test_cli_plugin_extension_hook() -> None:
    """CliPlugin instances targeting 'fleet' mount dynamically onto the CLI group."""

    class _DemoFleetCliPlugin(BaseCliPlugin):
        def __init__(self) -> None:
            super().__init__("demo-fleet-ext", "fleet")

        def register(self, group: click.Group) -> None:
            @group.command("demo-ping")
            def demo_ping() -> None:
                click.echo("pong-from-plugin")

    registry = PluginRegistry(include_builtins=True)
    registry.register_cli(_DemoFleetCliPlugin())
    set_registry(registry)

    group = click.Group("heming-fleet-mgr-test")
    mounted = mount_plugins(group)
    assert mounted == ["demo-fleet-ext"]
    result = CliRunner().invoke(group, ["demo-ping"])
    assert result.exit_code == 0
    assert result.stdout.strip() == "pong-from-plugin"


def test_guidance_render_and_bound_preview() -> None:
    """Preview standalone and bound multi-member guidance offline."""
    source = Path("guidance.yaml")
    source.write_text("""schema_version: 1
task:
  objectives: ["shared {{ untouched }}", "verify results"]
  reminders: [recheck, report]
by_instance:
  t02: {objectives: [review], reminders: []}
""")
    schema = json.loads(
        _invoke("schema", "--stage", "specialization", "--kind", "guidance")
    )
    Draft202012Validator(schema).validate(
        json.loads(
            _invoke(
                "parse", "--stage", "specialization", "--kind", "guidance", str(source)
            )
        )
    )
    cmd = ("guidance", "render", str(source))
    shared = _invoke(*cmd)
    assert shared == _invoke(*cmd, "--agent", "t01")
    assert "- shared {{ untouched }}\n- verify results" in shared
    assert "## Reminders" in shared and shared.endswith("- recheck\n- report\n")
    selected = _invoke(*cmd, "--agent", "t02")
    assert "review" in selected and "shared" not in selected and "Reminders" not in selected

    # Exercise bound guidance with v2 overlays and multiple agents.
    _invoke("scaffold", "specialization", "--output", "spec")
    _invoke("scaffold", "bindings", "--output", "bindings.yaml")
    fleet = Path("spec/fleet-spec.yaml")
    material = read_yaml(fleet)
    material["teams"]["core"]["count"] = 3
    material["agent_guides"] = {"matching": {"overlays": ["same.yaml"]}}
    write_yaml(fleet, material)
    Path("spec/guidance.yaml").write_text("""schema_version: 2
task:
  objectives: [Shared goal]
  reminders: [First, Second]
by_instance:
  t03: {reminders: [Second, First]}
""")
    Path("spec/same.yaml").write_text(
        "schema_version: 2\ntask: {objectives: [Shared goal]}\n"
    )
    binding_file = Path("bindings.yaml")
    args = read_yaml(binding_file)
    members = ["t01", "t02", "t03"]
    args["instances"] = {"core": [{"researcher": [member]} for member in members]}
    args["assignments"]["by_instance"] = {"t02": {"agent_guidance": "matching"}}
    write_yaml(binding_file, args)
    run = Path("runs/example")
    inputs = str(run / "inputs")
    target = str(run / "instantiation")
    _invoke("freeze", "--source", "spec", "--output", inputs)
    _invoke(
        "instantiate",
        "bind",
        "--source",
        inputs,
        "--output",
        target,
        "--config-dir",
        ".",
        "--config-name",
        "bindings",
    )
    shutil.rmtree("spec")
    binding_file.unlink()
    bound = ("--bound", target)
    verified = json.loads(_invoke("--json", "guidance", "validate", *bound))
    assert verified["agents"] == members and verified["view"] == "initial"
    result = json.loads(_invoke("--json", "guidance", "render", *bound))
    assert [group["agents"] for group in result["groups"]] == [["t01", "t02"], ["t03"]]
    details = json.loads(_invoke("--json", "guidance", "explain", *bound))
    assert details["groups"][0]["traces"]["t02"]["agent_guidance"] == "matching"
    shutil.rmtree(run / "guidance")
    _invoke("guidance", "render", *bound, ok=False)


def test_guidance_compose_explain_diff_and_privacy() -> None:
    """Exercise v2 guidance composition, diff, explain, and private file security."""
    Path("base.yaml").write_text(r"""schema_version: 2
task:
  objectives: [Investigate concurrency.]
  reminders: [old]
  constraints:
    allows: [public docs]
    forbids: [unverified claims]
  custom:
    notes.v1:
      title: Notes
      description: Record results.
      content: First observation
by_instance:
  t02:
    objectives: [Verify edge cases.]
  t03:
    objectives: [Other private instructions]
""")
    Path("a.yaml").write_text(r"""schema_version: 2
task:
  constraints:
    allows:
  custom:
    notes.v1:
      content: ???
  reminders: [discard, discard]
""")
    Path("b.yaml").write_text(r"""schema_version: 2
task:
  reminders:
    - 'Next step: ${task.objectives[0]}'
    - 'Literal \${HOME} and {{ item }}'
  custom:
    notes.v1:
      content: Record measurements.
""")
    selected = ("base.yaml", "--overlay", "a.yaml", "--overlay", "b.yaml", "--agent", "t02")
    exported = parse_yaml(_invoke("guidance", "compose", *selected))
    assert exported["schema_version"] == 2
    assert exported["task"]["objectives"] == ["Verify edge cases."]
    assert exported["task"]["constraints"] == {
        "allows": None,
        "forbids": ["unverified claims"],
    }
    markdown = _invoke("guidance", "render", *selected)
    assert "Next step: Verify edge cases." in markdown
    assert "Literal ${HOME} and {{ item }}" in markdown
    assert "Other private instructions" not in markdown

    trace = json.loads(_invoke("--json", "guidance", "explain", *selected))
    assert trace["sources"][:3] == ["base.yaml", "a.yaml", "b.yaml"]
    assert "Other private instructions" not in json.dumps(trace)

    # Private output permissions (0600) and symlink refusal.
    dest = Path("private/out.md")
    assert not _invoke("guidance", "render", *selected, "--output", str(dest))
    assert dest.stat().st_mode & 0o777 == 0o600
    Path("dest_dir").mkdir()
    Path("link").symlink_to("dest_dir", target_is_directory=True)
    _invoke("guidance", "render", *selected, "--output", "link/out.md", ok=False)

    # Diff compares normalized tasks and preserves custom section ordering.
    diff_result = json.loads(
        _invoke(
            "--json",
            "guidance",
            "diff",
            "base.yaml",
            "base.yaml",
            "--left-agent",
            "t02",
            "--right-agent",
            "t03",
        )
    )
    assert not diff_result["equal"]
    assert diff_result["changes"][0]["path"] == ["task", "objectives"]
