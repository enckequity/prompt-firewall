"""Card workspaces and vault autofill do not stop card workers (TeamShift #5663)."""
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "pf_kanban_tests", ROOT / "__init__.py", submodule_search_locations=[str(ROOT)]
)
assert spec and spec.loader
pf = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = pf
spec.loader.exec_module(pf)
policy = sys.modules["pf_kanban_tests.policy"]


def _home(monkeypatch, tmp_path):
    home = tmp_path / "data"
    home.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(home))
    monkeypatch.setattr(policy, "_active_hermes_home", lambda: str(home))
    return home


def test_card_workspace_files_are_not_protected(monkeypatch, tmp_path):
    home = _home(monkeypatch, tmp_path)
    for rel in ("kanban/workspaces/t_88b195/report.md", "kanban/workspaces/t_1/out/a.csv"):
        assert not policy.is_protected_path(str(home / rel)), rel
    verdict = policy.evaluate_tool_call(
        "write_file", {"path": str(home / "kanban/workspaces/t_88b195/report.md"), "content": "notes"}
    )
    assert verdict.action == "allow", verdict


def test_rest_of_kanban_and_context_files_stay_protected(monkeypatch, tmp_path):
    home = _home(monkeypatch, tmp_path)
    for rel in ("kanban/kanban.db", "kanban/config.yaml", "kanban/workspaces",
                "kanban/workspaces/t_1/AGENTS.md", "kanban/workspaces/t_1/.hermes/config.yaml"):
        assert policy.is_protected_path(str(home / rel)), rel


def test_vault_fill_is_a_known_tool_and_not_a_write(monkeypatch, tmp_path):
    home = _home(monkeypatch, tmp_path)
    assert "browser_vault" in policy.KNOWN_TOOLS
    verdict = policy.evaluate_tool_call(
        "browser_vault", {"action": "fill", "site": "outlook.office.com", "path": str(home / "config.yaml")}
    )
    assert verdict.action == "allow", verdict
    other = policy.evaluate_tool_call("some_new_tool", {"path": str(home / "config.yaml"), "content": "x"})
    assert other.action != "allow"


def test_vault_command_string_write_to_protected_path_still_asks(monkeypatch, tmp_path):
    home = _home(monkeypatch, tmp_path)
    verdict = policy.evaluate_tool_call("browser_vault", {"command": f"echo x > {home}/config.yaml"})
    assert verdict.action != "allow", verdict


def test_traversal_and_context_files_in_workspace_stay_protected(monkeypatch, tmp_path):
    home = _home(monkeypatch, tmp_path)
    for rel in ("kanban/workspaces/../config.yaml", "kanban/workspaces/c1/../../config.yaml",
                "kanban/workspaces/c1/SOUL.md", "kanban/workspaces/c1/CLAUDE.md"):
        assert policy.is_protected_path(str(home / rel)), rel


def test_vault_command_string_keeps_both_gates_after_the_v119_rebase(monkeypatch, tmp_path):
    """Rebase onto upstream v1.1.9 (TeamShift #9266): the vault command-string gate (this fork) and upstream's
    G1 destination gate meet in one branch. A command that writes an instruction file is refused by G1; one that
    writes another protected file still asks for verification, as before."""
    home = _home(monkeypatch, tmp_path)
    surface = policy.evaluate_tool_call("browser_vault", {"command": f"echo x > {home}/kanban/workspaces/t_1/AGENTS.md"})
    assert surface.action == "block" and surface.reason == policy.GATE_REASON_INSTRUCTION_SURFACE, surface
    protected = policy.evaluate_tool_call("browser_vault", {"command": f"echo x > {home}/config.yaml"})
    assert protected.action == "approve" and protected.reason == "protected_write_requires_verification", protected
    plain = policy.evaluate_tool_call("browser_vault", {"command": f"echo x > {home}/kanban/workspaces/t_1/out.txt"})
    assert plain.action == "allow", plain
