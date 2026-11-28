"""The agent's own work dirs under the Hermes home are not protected (TeamShift #5658)."""
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "pf_work_tests", ROOT / "__init__.py", submodule_search_locations=[str(ROOT)]
)
assert spec and spec.loader
pf = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = pf
spec.loader.exec_module(pf)
policy = sys.modules["pf_work_tests.policy"]


def _home(monkeypatch, tmp_path):
    home = tmp_path / "data"
    home.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(home))
    monkeypatch.setattr(policy, "_active_hermes_home", lambda: str(home))
    return home


def test_work_files_are_not_protected(monkeypatch, tmp_path):
    home = _home(monkeypatch, tmp_path)
    for rel in ("work/backlog/research/template-catalogs.md", "work/acme/acme-preview.md", "workspace/report.csv"):
        assert not policy.is_protected_path(str(home / rel)), rel
        assert not policy.is_control_plane_path(str(home / rel)), rel


def test_config_and_instruction_files_stay_protected(monkeypatch, tmp_path):
    home = _home(monkeypatch, tmp_path)
    for rel in ("config.yaml", "SOUL.md", "skills/x/SKILL.md", "plugins/prompt-firewall/policy.py",
                "work/AGENTS.md", "workspace/SOUL.md", "work/.hermes/config.yaml", "scripts/note.md"):
        assert policy.is_protected_path(str(home / rel)), rel


def test_context_files_in_work_dirs_stay_protected(monkeypatch, tmp_path):
    home = _home(monkeypatch, tmp_path)
    for rel in ("work/proj/.hermes.md", "work/proj/HERMES.md", "workspace/.cursor/rules/x.mdc", "work/.cursorrules"):
        assert policy.is_protected_path(str(home / rel)), rel


def test_relative_paths_keep_the_nested_hermes_check(monkeypatch, tmp_path):
    home = _home(monkeypatch, tmp_path)
    (home / "work" / "proj").mkdir(parents=True)
    monkeypatch.chdir(home)
    assert policy.is_protected_path("work/.hermes/config.yaml")
    assert not policy.is_protected_path("work/proj/report.md")
    monkeypatch.chdir(home / "work")
    assert policy.is_protected_path(".hermes/config.yaml")
    assert policy.is_protected_path("../config.yaml")
    assert not policy.is_protected_path("proj/report.md")
