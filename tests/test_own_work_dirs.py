"""The workspace's own folders under the Hermes home are not protected (TeamShift #5663): the assistant makes one per business area
(paid-ads/, ts-founding/, growth/), and saving a file there asked the owner every time. State the stack loads or runs, instruction and
credential files, and files kept directly in the home stay protected."""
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


def test_own_folders_are_not_protected_and_a_write_is_allowed(monkeypatch, tmp_path):
    home = _home(monkeypatch, tmp_path)
    for rel in ("paid-ads/build-sheets/sheet.csv", "ts-founding/run.command", "growth/plan.md", "health/caregiving/notes.txt",
                "gtm/mail/outreach.csv", "works/note.md", "owner-work/x.md", "dogfood/drafts/n.md", "paid-ads"):
        assert not policy.is_protected_path(str(home / rel)), rel
        assert not policy.is_control_plane_path(str(home / rel)), rel
    for rel in ("paid-ads/build-sheets/sheet.csv", "ts-founding/run.command"):
        verdict = policy.evaluate_tool_call("write_file", {"path": str(home / rel), "content": "rows"})
        assert verdict.action == "allow", (rel, verdict)


def test_state_the_stack_loads_or_runs_stays_protected(monkeypatch, tmp_path):
    home = _home(monkeypatch, tmp_path)
    for rel in ("config.yaml", "SOUL.md", "memories/m.md", "skills/x/SKILL.md", "plugins/prompt-firewall/policy.py", "cron/jobs.json",
                "profiles/p/config.yaml", "hooks/pre.sh", "scripts/job.py", "tools/bin/op", "bin/x", "brand-guard/ledger.jsonl",
                "plugin-data/x/state.json", "mcp-tokens/t", "op-config/c", "kanban/kanban.db", "kanban/config.yaml", "claude-subscription/CLAUDE.md",
                "claude-team-ops/settings.json", "gateway-1/x", ".ssh/config", ".env", ".teamshift-migrations/m", "follow-through/follow-through-seed"):
        assert policy.is_protected_path(str(home / rel)), rel
    verdict = policy.evaluate_tool_call("write_file", {"path": str(home / "scripts/job.py"), "content": "x"})
    assert verdict.action != "allow", verdict


def test_files_kept_directly_in_the_home_stay_protected(monkeypatch, tmp_path):
    home = _home(monkeypatch, tmp_path)
    for rel in ("auth.json", "kanban.db", "state.db", "hermes_otel.yaml", "shell-hooks-allowlist.json"):
        assert policy.is_protected_path(str(home / rel)), rel
    (home / "Makefile").write_text("x")  # an existing plain-named file is a file, not a folder to make
    assert policy.is_protected_path(str(home / "Makefile"))


def test_instruction_credential_and_context_files_stay_protected_inside_an_own_folder(monkeypatch, tmp_path):
    home = _home(monkeypatch, tmp_path)
    for rel in ("paid-ads/AGENTS.md", "paid-ads/SOUL.md", "paid-ads/CLAUDE.md", "paid-ads/.hermes.md", "paid-ads/HERMES.md", "paid-ads/.env",
                "paid-ads/.hermes/config.yaml", "paid-ads/.cursor/rules/x.mdc", "paid-ads/.cursorrules"):
        assert policy.is_protected_path(str(home / rel)), rel
    assert policy.is_skill_path(str(home / "paid-ads/skills/x/SKILL.md"))  # a skill file keeps its own injection check wherever it sits


def test_traversal_and_symlinks_out_of_an_own_folder_stay_protected(monkeypatch, tmp_path):
    home = _home(monkeypatch, tmp_path)
    (home / "paid-ads").mkdir()
    (home / "plugins").mkdir()
    (home / "paid-ads" / "link").symlink_to(home / "plugins")
    for rel in ("paid-ads/../config.yaml", "paid-ads/../plugins/x/__init__.py", "paid-ads/link/x/__init__.py", "paid-ads/build/../../SOUL.md"):
        assert policy.is_protected_path(str(home / rel)), rel
    monkeypatch.chdir(home / "paid-ads")
    assert policy.is_protected_path("../config.yaml")
    assert not policy.is_protected_path("sheet.csv")


def test_a_shell_write_into_an_own_folder_is_allowed_and_one_out_of_it_asks(monkeypatch, tmp_path):
    home = _home(monkeypatch, tmp_path)
    ok = policy.evaluate_tool_call("terminal", {"command": f"printf 'a,b\\n' >> {home}/paid-ads/build-sheets/ledger.csv"})
    assert ok.action == "allow", ok
    for target in ("scripts/run.sh", "config.yaml", "paid-ads/AGENTS.md"):
        verdict = policy.evaluate_tool_call("terminal", {"command": f"echo x > {home}/{target}"})
        assert verdict.action != "allow", (target, verdict)
