"""A send's recipient (email address or phone number) is not a file path (TeamShift #5658)."""
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "pf_recipient_tests", ROOT / "__init__.py", submodule_search_locations=[str(ROOT)]
)
assert spec and spec.loader
pf = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = pf
spec.loader.exec_module(pf)
policy = sys.modules["pf_recipient_tests.policy"]


def _home(monkeypatch, tmp_path):
    home = tmp_path / "data"
    home.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(home))
    monkeypatch.setattr(policy, "_active_hermes_home", lambda: str(home))
    monkeypatch.chdir(home)
    return home


def test_recipients_are_not_targets():
    for args in ({"to": "pat.lee+ops@example-mail.co.uk", "subject": "Invoice", "body": "Attached."},
                 {"to": ["a@example.com", "b@example.org"], "body": "hi"},
                 {"target": "+1 (717) 555-0142", "message": "hi"},
                 {"message": {"to": "c@example.com", "attachments": []}}):
        assert policy.extract_target_paths("send_email", args) == [], args


def test_send_to_an_address_does_not_ask_as_a_protected_write(monkeypatch, tmp_path):
    _home(monkeypatch, tmp_path)
    v = policy.evaluate_tool_call("send_message", {"to": "pat@example.com", "message": "Here is the file."})
    assert v.reason != "protected_path_write" and "protected" not in v.reason, v


def test_file_names_under_recipient_keys_stay_targets():
    for value in ("config.yaml", "SOUL.md", ".env", "../a@example.com", "skills/x/SKILL.md", "notes/pat@example.com"):
        assert policy.extract_target_paths("write_file", {"to": value}) == [value], value
    # Other path keys never take the recipient exemption.
    assert policy.extract_target_paths("write_file", {"path": "pat@example.com"}) == ["pat@example.com"]


def test_an_existing_entry_named_like_an_address_is_still_a_target(monkeypatch, tmp_path):
    home = _home(monkeypatch, tmp_path)
    (home / "config.yaml").write_text("x: 1\n")
    (home / "ops@corp.io").symlink_to(home / "config.yaml")
    (home / "gone@corp.io").symlink_to(home / "missing.yaml")
    assert policy.extract_target_paths("copy_file", {"destination": "ops@corp.io"}) == ["ops@corp.io"]
    assert policy.extract_target_paths("copy_file", {"dest": "gone@corp.io"}) == ["gone@corp.io"]
    v = policy.evaluate_tool_call("copy_file", {"source": "/tmp/x", "to": "ops@corp.io"})
    assert v.action != "allow", v
