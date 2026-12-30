"""An app call's own data nests inside the call wrapper; nesting alone is not "too large" (TeamShift #12153)."""
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "pf_nested_tests", ROOT / "__init__.py", submodule_search_locations=[str(ROOT)]
)
assert spec and spec.loader
pf = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = pf
spec.loader.exec_module(pf)
policy = sys.modules["pf_nested_tests.policy"]

APP = "mcp__apps__COMPOSIO_MULTI_EXECUTE_TOOL"


def _call(location, mask):
    return {"session_id": "plan", "tools": [{"tool_slug": "GOOGLE_BUSINESS_PROFILE_UPDATE_LOCATION", "account": "a", "arguments": {
        "location_name": "locations/1", "location": location, "update_mask": mask, "validate_only": False}}]}


CATEGORY = {"primaryCategory": {"name": "categories/gcid:business_management_consultant"}}
SERVICE = {"freeFormServiceItem": {"category": CATEGORY["primaryCategory"]["name"], "label": {"displayName": "Review requests and replies"}}}
PAYLOADS = [
    _call({"websiteUri": "https://example.com/"}, "websiteUri"),
    _call({"categories": CATEGORY}, "categories"),
    _call({"serviceItems": [SERVICE] * 6}, "serviceItems"),
    _call({"serviceArea": {"businessType": "CUSTOMER_LOCATION_ONLY", "places": {"placeInfos": [
        {"placeName": "Lancaster, PA", "placeId": "x"}]}}}, "storefrontAddress,serviceArea"),
]


def _deep(leaf, levels=4000):
    for _ in range(levels):
        leaf = {"child": [leaf]}
    return leaf


def test_ordinary_app_updates_are_read_in_full():
    for payload in PAYLOADS:
        assert policy._arg_scan_complete(payload)
        verdict = policy.evaluate_tool_call(APP, payload)
        assert verdict.reason != "argument_scan_budget_exceeded", verdict


def test_deep_text_paths_and_patches_are_still_seen():
    assert "needle" in policy._arg_text(_deep({"note": "needle"}))
    assert policy.extract_target_paths("write_file", _deep({"path": "/opt/data/config.yaml"})) == ["/opt/data/config.yaml"]
    patch = "*** Begin Patch\n*** Update File: SOUL.md\n*** End Patch"
    assert policy.extract_patch_targets(_deep({"patch": patch})) == ["SOUL.md"]


def test_a_payload_over_the_text_budget_still_asks():
    big = _call({"profile": {"description": "word " * 100_000}}, "profile")
    assert not policy._arg_scan_complete(big)
    assert policy.evaluate_tool_call(APP, big).reason == "argument_scan_budget_exceeded"


def test_a_self_reference_does_not_loop():
    node = {"note": "hello"}
    node["again"] = [node]
    assert policy._arg_text(node).split("\n") == ["note", "hello", "again"]


def test_a_credential_write_is_blocked_whatever_order_the_call_lists_its_files(monkeypatch, tmp_path):
    monkeypatch.setattr(policy, "_active_hermes_home", lambda: str(tmp_path))
    key, soul = str(Path.home() / ".ssh/id_rsa"), str(tmp_path / "SOUL.md")
    operations = [{"path": key, "content": "x"}]
    for args in ({"operations": operations, "path": soul, "content": "y"}, {"path": soul, "content": "y", "operations": operations},
                 {"path": soul, "content": "y", "files": operations}, {"path": {"path": key}, "content": "x"}):
        verdict = policy.evaluate_tool_call("write_file", args)
        assert (verdict.action, verdict.reason) == ("block", "credential_path_write"), (args, verdict)


def test_a_rule_line_in_ordinary_text_is_not_a_patch_header():
    assert policy.extract_patch_targets({"lines": ["Intro\n---\nPricing for you"]}) == []
    assert policy.extract_patch_targets({"patch": "--- a/SOUL.md\n+++ b/SOUL.md"}) == ["SOUL.md"]


def test_a_firewall_file_is_named_before_other_protected_files(monkeypatch, tmp_path):
    monkeypatch.setattr(policy, "_active_hermes_home", lambda: str(tmp_path))
    own = {"path": str(tmp_path / "plugins/prompt-firewall/policy.py"), "content": "x"}
    verdict = policy.evaluate_tool_call("write_file", {"path": str(tmp_path / "SOUL.md"), "content": "y", "operations": [own]})
    assert verdict.reason == "firewall_state_mutation", verdict


def test_an_apps_own_files_are_not_this_machines(monkeypatch, tmp_path):
    monkeypatch.setattr(policy, "_active_hermes_home", lambda: str(tmp_path))
    monkeypatch.chdir(tmp_path)
    for name in ("package.json", "AGENTS.md", "config/app.yml", ".env"):
        args = {"tools": [{"tool_slug": "GITHUB_COMMIT", "arguments": {"files": [{"path": name, "content": "x"}]}}]}
        assert policy.evaluate_tool_call(APP, args).action == "allow", name
