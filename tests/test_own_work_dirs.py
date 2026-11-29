"""Named business-area folders under the Hermes home are the assistant's own work (TeamShift #5663); state and secrets stay protected (the deny list is tests/test_own_data_tree.py)."""
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("pf_own_tests", ROOT / "__init__.py", submodule_search_locations=[str(ROOT)])
assert spec and spec.loader
pf = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = pf
spec.loader.exec_module(pf)
policy = sys.modules["pf_own_tests.policy"]


def _home(monkeypatch, tmp_path):
    home = tmp_path / "data"
    home.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(home))
    monkeypatch.setattr(policy, "_active_hermes_home", lambda: str(home))
    return home


def test_named_own_folders_are_not_protected_and_a_write_is_allowed(monkeypatch, tmp_path):
    home = _home(monkeypatch, tmp_path)
    for rel in ("paid-ads/build-sheets/sheet.csv", "ts-founding/run.command", "growth/plan.md"):
        assert not policy.is_protected_path(str(home / rel)), rel
        verdict = policy.evaluate_tool_call("write_file", {"path": str(home / rel), "content": "rows"})
        assert verdict.action == "allow", (rel, verdict)


def test_any_other_folder_and_state_stay_protected(monkeypatch, tmp_path):
    home = _home(monkeypatch, tmp_path)
    for rel in ("github-push-tickets/x.json", "browser-profile/Default/Cookies", "dev-worker-spool/requests/1.json",
                "scripts/job.py", "hooks/pre.sh", "tripwire/events.jsonl", "auth/token.json", "config.yaml", "plugins/x/policy.py"):
        assert policy.is_protected_path(str(home / rel)), rel


def test_instruction_files_traversal_and_symlinks_stay_protected_in_an_own_folder(monkeypatch, tmp_path):
    home = _home(monkeypatch, tmp_path)
    (home / "growth").mkdir()
    (home / "plugins").mkdir()
    (home / "growth" / "link").symlink_to(home / "plugins")
    for rel in ("growth/AGENTS.md", "growth/SOUL.md", "growth/.env", "growth/.hermes/config.yaml", "growth/../config.yaml",
                "growth/link/x.py", "growth/../plugins/x.py"):
        assert policy.is_protected_path(str(home / rel)), rel


def test_a_shell_brace_or_glob_into_an_unlisted_folder_asks(monkeypatch, tmp_path):
    home = _home(monkeypatch, tmp_path)
    for target in ("{growth,skills}/x", "s*/x", "$(echo skills)/x"):
        verdict = policy.evaluate_tool_call("terminal", {"command": f"echo x | tee {home}/{target}"})
        assert verdict.action != "allow", (target, verdict)
    ok = policy.evaluate_tool_call("terminal", {"command": f"printf 'a,b\\n' >> {home}/paid-ads/build-sheets/ledger.csv"})
    assert ok.action == "allow", ok
