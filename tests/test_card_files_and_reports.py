"""A finished card's files can be edited, and a card's report may name a protected file it did not write."""
import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("pf_card_files_tests", ROOT / "__init__.py", submodule_search_locations=[str(ROOT)])
assert spec and spec.loader
pf = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = pf
spec.loader.exec_module(pf)
policy = sys.modules["pf_card_files_tests.policy"]

STORES = ("kanban/attachments", "kanban/boards/pilot/attachments")


@pytest.fixture
def home(monkeypatch, tmp_path):
    data = tmp_path.resolve() / "data"
    data.mkdir()
    monkeypatch.setattr(policy, "_active_hermes_home", lambda: str(data))
    return data


def _edit(path):
    args = {"path": str(path), "old_string": "12 Go", "new_string": "13 Go"}
    return policy.evaluate_tool_call("patch", args).action


@pytest.mark.parametrize("store", STORES)
def test_a_saved_card_file_can_be_edited(home, store):
    path = home / store / "t_1/second-batch.md"
    assert _edit(path) == "allow"
    assert policy.evaluate_tool_call("write_file", {"path": str(path), "content": "notes"}).action == "allow"


@pytest.mark.parametrize("store", STORES)
@pytest.mark.parametrize("name", [
    "AGENTS.md", "SOUL.md", ".env", ".ssh/id_rsa", "credentials.json", "token.json", "server.key", "jobs.json", "kanban.db",
    "bin/run.sh", "hooks/a.py", ".hermes/config.yaml", "../../kanban.db",
])
def test_protected_names_among_card_files_still_stop(home, store, name):
    assert _edit(home / store / "t_1" / name) != "allow"


@pytest.mark.parametrize("name", [
    "kanban/kanban.db", "kanban/attachments", "kanban/attachments/loose.md", "kanban/receipts/t_1/a.md", "kanban/boards/pilot/board.json",
    "kanban/boards/attachments/t_1/a.md", "kanban/boards/pilot/receipts/t_1/a.md", "kanban/boards/pilot/attachments/loose.md",
    "kanban/attachments/t_1/../../../config.yaml", "kanban/boards/pilot/attachments/t_1/../../../../../config.yaml", "config.yaml", "skills/a/SKILL.md", "plugins/a/__init__.py",
])
def test_board_state_and_settings_still_stop(home, name):
    assert _edit(home / name) != "allow"


def test_a_link_among_card_files_leads_to_what_it_points_at(home):
    folder = home / "kanban/attachments/t_1"
    folder.mkdir(parents=True)
    (folder / "out").symlink_to(home)
    (folder / "notes.md").symlink_to(home / "config.yaml")
    (home / "config.yaml").write_text("x")
    (home / "SOUL.md").write_text("x")
    (folder / "same.md").hardlink_to(home / "SOUL.md")
    for name in ("out/config.yaml", "notes.md", "same.md"):
        assert _edit(folder / name) != "allow", name


REPORT = {
    "edited": ["deploy/test_paths.py"],
    "refused": [{"file": "AGENTS.md", "rule": "protected_write_requires_approval", "attempts": 1}],
    "changes": ["--- a/AGENTS.md\n+++ b/AGENTS.md"],
}


@pytest.fixture
def on_a_card(monkeypatch, home):
    own = home / "kanban/boards/pilot/workspaces/t_1"
    own.mkdir(parents=True)
    monkeypatch.chdir(own)


@pytest.mark.parametrize("tool, args", [
    ("kanban_complete", {"summary": "AGENTS.md: refused, unchanged.", "metadata": REPORT}),
    ("kanban_request_review", {"summary": "AGENTS.md: refused, unchanged.", "metadata": REPORT}),
    ("kanban_request_changes", {"reason": "Leave AGENTS.md alone."}),
    ("kanban_block", {"reason": "AGENTS.md needs a person.", "kind": "needs_input"}),
    ("kanban_schedule", {"reason": "Check AGENTS.md later."}),
    ("kanban_heartbeat", {"note": "Reading AGENTS.md"}),
    ("kanban_comment", {"task_id": "t_1", "body": "--- a/AGENTS.md\n+++ b/AGENTS.md"}),
    ("kanban_create", {"title": "Review AGENTS.md", "assignee": "default", "body": "*** Update File: AGENTS.md"}),
])
def test_what_a_board_tool_saves_on_the_card_is_not_a_file_write(on_a_card, tool, args):
    assert policy.evaluate_tool_call(tool, args).action == "allow"


@pytest.mark.parametrize("tool, args", [
    ("write_file", {"path": "AGENTS.md", "content": "x"}),
    ("write_file", {"path": "a.md", "content": "x", "metadata": {"file": "AGENTS.md"}}),
    ("patch", {"path": "AGENTS.md", "old_string": "a", "new_string": "b"}),
    ("patch", {"mode": "patch", "patch": "*** Begin Patch\n*** Update File: AGENTS.md\n@@\n-a\n+b\n*** End Patch"}),
    ("terminal", {"command": "echo x > AGENTS.md"}),
    ("execute_code", {"code": "open('AGENTS.md', 'w').write('x')"}),
    ("some_new_tool", {"metadata": REPORT}),
    ("mcp__board__kanban_complete", {"metadata": REPORT}),
    ("kanban_complete", {"summary": "done", "path": "AGENTS.md"}),
    ("kanban_complete", {"summary": "done", "files": ["AGENTS.md"]}),
    ("kanban_block", {"reason": "done", "metadata": REPORT}),
    ("kanban_comment", {"task_id": "t_1", "body": "done", "metadata": REPORT}),
    ("kanban_attach", {"filename": "AGENTS.md", "content_base64": "eA=="}),
    ("kanban_attach", {"filename": ".env", "content_base64": "eA=="}),
    ("kanban_attach", {"filename": "report.pdf", "path": "AGENTS.md"}),
    ("kanban_attach_url", {"url": "https://example.com/a", "filename": "x/id_rsa"}),
])
def test_a_real_write_to_a_protected_file_still_stops(on_a_card, tool, args):
    assert policy.evaluate_tool_call(tool, args).action in ("approve", "block")


@pytest.mark.parametrize("name", ["AGENTS.md\u200b", "AGENTS.md\x07"])
def test_an_attachment_name_with_hidden_characters_still_stops(on_a_card, name):
    assert policy.evaluate_tool_call("kanban_attach", {"filename": name, "content_base64": "eA=="}).action in ("approve", "block")


@pytest.mark.parametrize("name", ["report.pdf", "Q&A.pdf", "Owner's plan.pdf", "site.bak"])
def test_an_ordinary_attachment_name_is_free(monkeypatch, home, name):
    own = home / "kanban/workspaces/t_1"
    own.mkdir(parents=True)
    monkeypatch.chdir(own)
    assert policy.evaluate_tool_call("kanban_attach", {"filename": name, "content_base64": "eA=="}).action == "allow"
