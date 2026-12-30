"""The workspace's own data tree is free to write except a deny list (TeamShift #5663 follow-up: life/dresser-seen.md asked)."""
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("pf_datatree_tests", ROOT / "__init__.py", submodule_search_locations=[str(ROOT)])
assert spec and spec.loader
pf = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = pf
spec.loader.exec_module(pf)
policy = sys.modules["pf_datatree_tests.policy"]


def _home(monkeypatch, tmp_path):
    home = tmp_path / "data"
    home.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(home))
    monkeypatch.setattr(policy, "_active_hermes_home", lambda: str(home))
    return home


def test_a_routines_own_folder_is_free_to_write(monkeypatch, tmp_path):
    home = _home(monkeypatch, tmp_path)
    for rel in ("life/dresser-seen.md", "life/notes/2026-11-28.md", "works/note.md", "marketing/plan.csv", "retainer/data-spend.jsonl",
                "kanban/workspaces/t_1/out.md", "social/posts.md", "gtm/leads/neighborhood-2026-11-28.csv"):
        assert not policy.is_protected_path(str(home / rel)), rel
        verdict = policy.evaluate_tool_call("write_file", {"path": str(home / rel), "content": "rows"})
        assert verdict.action == "allow", (rel, verdict)


def test_secrets_credentials_env_and_config_stay_protected(monkeypatch, tmp_path):
    home = _home(monkeypatch, tmp_path)
    for rel in ("secrets/key.txt", "auth/token.json", "life/.env", ".env", ".ssh/id_rsa", "life/id_rsa", "life/api-token.md", "vault/x.md",
                "mcp-tokens/a.json", "claude-team-build-970/creds.json", "config.yaml", "SOUL.md", "life/SOUL.md", "life/AGENTS.md",
                "google_client_secret.json", "life/secret-notes.md"):
        assert policy.is_protected_path(str(home / rel)), rel


def test_the_guards_own_state_hermes_config_and_skills_stay_protected(monkeypatch, tmp_path):
    home = _home(monkeypatch, tmp_path)
    for rel in ("brand-guard/ledger.json", "brand-guard-outbound.json", "plugin-data/brand-guard/state.json", "plugins/x/policy.py",
                "skills/x/SKILL.md", "memories/MEMORY.md", "cron/jobs.json", "profiles/team/config.yaml", "config/x.yaml", "hooks/pre.sh",
                "scripts/job.py", "tripwire/events.jsonl", "github-push-tickets/x.json", "dev-worker-spool/requests/1.json", "browser-profile/Default/Cookies"):
        assert policy.is_protected_path(str(home / rel)), rel


def test_the_do_not_contact_list_and_routine_control_files_stay_protected(monkeypatch, tmp_path):
    home = _home(monkeypatch, tmp_path)
    for rel in ("gtm/do-not-contact.csv", "life/do_not_contact.csv", "marketing/DoNotContact.md", "paid-ads/test-policy.md",
                "owner-routines-101/jobs.json", "owner-work/state.md", "owner-work.md"):
        assert policy.is_protected_path(str(home / rel)), rel
        verdict = policy.evaluate_tool_call("write_file", {"path": str(home / rel), "content": "x"})
        assert verdict.action != "allow", (rel, verdict)


def test_the_kpi_notes_are_the_workspaces_own_file(monkeypatch, tmp_path):
    # TeamShift #6414: growth/kpis.md holds the workspace's targets and priorities; writing it asks no one.
    home = _home(monkeypatch, tmp_path)
    assert not policy.is_protected_path(str(home / "growth" / "kpis.md"))
    assert policy.evaluate_tool_call("write_file", {"path": str(home / "growth" / "kpis.md"), "content": "## Revenue priorities"}).action == "allow"


def test_state_files_databases_locks_and_root_files_stay_protected(monkeypatch, tmp_path):
    home = _home(monkeypatch, tmp_path)
    for rel in ("life/x.db", "life/x.sqlite", "life/x.lock", "life/state.db-wal", "kanban/kanban.db", "kanban/other/x.md", "profile.yaml",
                "teamshift-runtime.md", "gateway.pid", "life/x.pem", "life/backup.tgz"):
        assert policy.is_protected_path(str(home / rel)), rel


def test_dot_folders_nested_git_hooks_and_hermes_homes_stay_protected(monkeypatch, tmp_path):
    home = _home(monkeypatch, tmp_path)
    for rel in ("life/.git/hooks/pre-commit", "life/.hermes/config.yaml", ".local/bin/teamshift-github-token", ".config/gh/hosts.yml",
                "life/.cursorrules", "life/proj/.hermes.md", "life/.hidden/x.md"):
        assert policy.is_protected_path(str(home / rel)), rel


def test_traversal_symlinks_and_shell_marks_cannot_reach_protected_state_through_the_free_tree(monkeypatch, tmp_path):
    home = _home(monkeypatch, tmp_path)
    (home / "life").mkdir()
    (home / "plugins").mkdir()
    (home / "secrets").mkdir()
    (home / "life" / "link").symlink_to(home / "plugins")
    (home / "life" / "slink").symlink_to(home / "secrets")
    for rel in ("life/link/x.py", "life/slink/k.txt", "life/../config.yaml", "life/../plugins/x.py", "life/../secrets/k"):
        assert policy.is_protected_path(str(home / rel)), rel
    for target in ("{life,skills}/x", "s*/x", "$(echo skills)/x", "li?e/../skills/x", "`echo skills`/x"):
        verdict = policy.evaluate_tool_call("terminal", {"command": f"echo x | tee {home}/{target}"})
        assert verdict.action != "allow", (target, verdict)
    ok = policy.evaluate_tool_call("terminal", {"command": f"printf 'seen\\n' >> {home}/life/dresser-seen.md"})
    assert ok.action == "allow", ok


def test_a_path_outside_the_hermes_home_is_not_made_free(monkeypatch, tmp_path):
    _home(monkeypatch, tmp_path)
    for path in (str(Path.home() / ".ssh" / "authorized_keys"), str(Path.home() / ".hermes" / "config.yaml")):
        assert policy.is_protected_path(path), path


def test_a_hard_link_or_copy_of_a_protected_file_into_the_free_tree_asks(monkeypatch, tmp_path):
    """Review of #6383: with every subfolder protected a hard link into one was harmless; in the free tree it shares the protected inode."""
    import os
    home = _home(monkeypatch, tmp_path)
    (home / "life").mkdir()
    (home / "skills").mkdir()
    for name in ("config.yaml", ".env", "SOUL.md"):
        (home / name).write_text("x")
    (home / "skills" / "a.md").write_text("x")
    for command in (f"ln {home}/config.yaml {home}/life/c.yaml", f"ln {home}/.env {home}/life/e.txt", f"ln -f {home}/SOUL.md {home}/life/s.md",
                    f"cp {home}/.env {home}/life/e.txt", f"cp -r {home}/skills {home}/life/s", f"cp {home}/config.yaml {home}/life/config-copy.md",
                    f"cp -t {home}/life {home}/config.yaml", f"install {home}/config.yaml {home}/life/c2", f"mv {home}/config.yaml {home}/life/c3"):
        verdict = policy.evaluate_tool_call("terminal", {"command": command})
        assert verdict.action != "allow", (command, verdict)
    # a symbolic link is resolved to its target by the path rule, and an ordinary copy of a free file stays free
    (home / "life" / "notes.md").write_text("n")
    for command in (f"cp {home}/life/notes.md {home}/life/notes2.md", f"ln -s {home}/life/notes.md {home}/life/l.md"):
        assert policy.evaluate_tool_call("terminal", {"command": command}).action == "allow", command
    # a hard link that already exists is the protected file wherever it sits
    os.link(home / "config.yaml", home / "life" / "hard.yaml")
    assert policy.is_protected_path(str(home / "life" / "hard.yaml"))
    assert policy.evaluate_tool_call("write_file", {"path": str(home / "life" / "hard.yaml"), "content": "x"}).action != "allow"


def test_loader_paths_and_env_files_are_not_free_working_files(monkeypatch, tmp_path):
    home = _home(monkeypatch, tmp_path)
    for rel in ("life/prod.env", "life/lib/x.py", "life/node_modules/x/index.js", "life/venv/bin/activate", "life/site-packages/x.pth",
                "life/sitecustomize.py", "life/crontab", "life/job.plist", "life/svc.service", "life/authorized_keys", "life/known_hosts"):
        assert policy.is_protected_path(str(home / rel)), rel


def test_every_way_to_hard_link_a_protected_file_asks_in_one_command(monkeypatch, tmp_path):
    """Second review of #6383: -S<suffix> clusters containing an s, link, nice ln, busybox ln, a brace group, os.link, find -exec ln and xargs ln
    all create a hard link; a same-command write through it must not be free. The command asks when it holds any link primitive and names a
    protected path or name."""
    home = _home(monkeypatch, tmp_path)
    (home / "life").mkdir()
    (home / "config.yaml").write_text("x")
    c, l = f"{home}/config.yaml", f"{home}/life/a"
    for command in (f"ln -S.s {c} {l} && echo pwn > {l}", f"ln -bS.s {c} {l}", f"ln -fS.s {c} {l}", f"ln -Ss {c} {l}", f"link {c} {l} && sed -i s/x/y/ {l}",
                    f"nice ln {c} {l}", f"busybox ln {c} {l}", f"{{ ln {c} {l}; }}", f"find {home} -name config.yaml -exec ln {{}} {l} \\;",
                    f"echo {c} | xargs ln -t {home}/life", f"cd {home}/life && ln ../config.yaml a", f"cp -l {c} {l}", f"cp --link {c} {l}"):
        verdict = policy.evaluate_tool_call("terminal", {"command": command})
        assert verdict.action != "allow", (command, verdict)
    code = f"import os;os.link('{c}','{l}');open('{l}','w').write('x')"
    assert policy.evaluate_tool_call("execute_code", {"code": code}).action != "allow"
    assert policy.evaluate_tool_call("terminal", {"command": f"python3 -c \"{code}\""}).action != "allow"
    # linking only free files stays free
    (home / "life" / "n.md").write_text("n")
    assert policy.evaluate_tool_call("terminal", {"command": f"ln {home}/life/n.md {home}/life/m.md"}).action == "allow"


def test_a_link_naming_state_by_a_bare_relative_name_asks(monkeypatch, tmp_path):
    """Third review of #6383: relative state names the path scan never sees (scripts/job.py, auth.json, hooks/pre.sh, state.db) are matched by
    name when the command holds a link primitive. A glob or concatenated name is not seen: the same hard-link route into work/ was already
    open before the own data tree, and the st_nlink check protects a link once it exists."""
    home = _home(monkeypatch, tmp_path)
    for command in ("ln scripts/job.py life/j && echo evil >> life/j", "ln auth.json life/a && printf x > life/a", "cd life && ln ../hooks/pre.sh p.sh",
                    "ln state.db life/s", "ln kanban/kanban.db life/k", "ln brand-guard/ledger.json life/b"):
        verdict = policy.evaluate_tool_call("terminal", {"command": command})
        assert verdict.action != "allow", (command, verdict)
    assert policy.evaluate_tool_call("terminal", {"command": f"ln {home}/life/a.md {home}/life/b.md"}).action == "allow"


def test_credential_and_runtime_state_that_code_writes_under_the_home_stays_protected(monkeypatch, tmp_path):
    """Fourth review of #6383: names found in the code (ts_codex.py's codex-subscription/auth.json, mac/connection.json, ...) must not flip to
    free; the same names inside an ordinary folder are credential-like too."""
    home = _home(monkeypatch, tmp_path)
    for rel in ("codex-subscription/staged/auth.json", "codex-subscription/fallback.json", "codex/auth.json", "mac/connection.json",
                "life/auth.json", "life/oauth.json", "life/connection.json", "life/Cookies", "ssh/config", "webapp/x.json", "company-twin/x.md",
                "webhook/subscriptions.json", "routines/jobs.json", "life/jobs.json", "goals/g.md", "approvals/a.json", "accounts/a.json",
                "life/subscriptions.json"):
        assert policy.is_protected_path(str(home / rel)), rel
    assert not policy.is_protected_path(str(home / "life" / "dresser-seen.md"))


def test_unattended_control_files_that_code_reads_stay_protected(monkeypatch, tmp_path):
    """Fifth review of #6383: opsdesk/gate.json holds argv checks that a no-model cron monitor runs, gate.d and native-delivery.json are its
    settings and ledger (opsdesk_gate.py, offer_desk.py, native_delivery.py); mail-filing and task-upkeep keep the filers' state."""
    home = _home(monkeypatch, tmp_path)
    for rel in ("opsdesk/gate.json", "opsdesk/gate.d/mail.json", "opsdesk/native-delivery.json", "opsdesk/digest/2026-11-28.md",
                "mail-filing/state.json", "mail-filing/keep.txt", "task-upkeep/state.json"):
        assert policy.is_protected_path(str(home / rel)), rel
        assert policy.evaluate_tool_call("terminal", {"command": f"echo '{{}}' > {home}/{rel}"}).action != "allow", rel


def test_consent_and_approval_ledgers_are_not_freely_editable(monkeypatch, tmp_path):
    """Lead, on #6383: safeguard/ holds the record of what people agreed to; lifeadmin/*.jsonl and life/sitter-packet.jsonl are ledgers too.
    They are denied (an append asks as well, which is less code than telling an append from an edit across every tool path)."""
    home = _home(monkeypatch, tmp_path)
    for rel in ("safeguard/parent-protection.jsonl", "safeguard/anything.md", "safeguard/sub/x.json", "lifeadmin/reminders.jsonl",
                "lifeadmin/2026/refills.jsonl", "life/sitter-packet.jsonl", "life/sitter-packet.md"):
        assert policy.is_protected_path(str(home / rel)), rel
        for verdict in (policy.evaluate_tool_call("write_file", {"path": str(home / rel), "content": "x"}),
                        policy.evaluate_tool_call("terminal", {"command": f"printf x >> {home}/{rel}"}),
                        policy.evaluate_tool_call("terminal", {"command": f"truncate -s 0 {home}/{rel}"}),
                        policy.evaluate_tool_call("terminal", {"command": f"sed -i s/a/b/ {home}/{rel}"})):
            assert verdict.action != "allow", (rel, verdict)
    # the rest of those folders' plain notes and the household folder stay free
    for rel in ("lifeadmin/notes.md", "life/dresser-seen.md", "life/notes/2026-11-28.md"):
        assert not policy.is_protected_path(str(home / rel)), rel


def test_a_python_variable_named_ln_is_not_a_link():
    for code in ("for ln in open('config.yaml'):\n    print(ln)", "rows = [ln for ln in open('config.yaml') if re.search('disk', ln)]",
                 "for i, link in enumerate(open('config.yaml')):\n    print(i, link)"):
        assert policy.evaluate_tool_call("execute_code", {"code": code}).action == "allow", code


def test_every_real_link_still_asks():
    for code in ("os.link('config.yaml', 'out')", "from os import link as make; make('config.yaml', 'out')",
                 "from os import *\nlink('config.yaml', 'out')", "link = os.link; link('config.yaml', 'out')",
                 "vars(os)['link']('config.yaml', 'out')", "getattr(os, 'link')('config.yaml', 'out')",
                 "subprocess.run(['ln', 'config.yaml', 'out'])", "ln = 'ln'; subprocess.run([ln, 'config.yaml', 'out'])",
                 "os.system(f'ln {src} out')  # config.yaml", "terminal('setsid ln config.yaml out')",
                 "globals().update(vars(os))\nf = link\nf('config.yaml', 'out')", "ln = 'l' + 'n'\nsubprocess.run([ln, 'config.yaml', 'out'])",
                 "list(map(link, ['config.yaml'], ['out']))", "for ln in x: pass\nln = 'l' + 'n'\nsubprocess.run([ln, 'config.yaml'])",
                 "import os\rx=1\r\uff4c\uff4e=1\nos.system('''\nln config.yaml out''')", "ln = 1  # config.yaml\nx = " + "-" * 20000 + "1",
                 "for ln in x: pass\nos.system('ln config.yaml out')", "for ln in x:\nos.system(ln config.yaml"):
        assert policy.evaluate_tool_call("execute_code", {"code": code}).needs_approval, code
    for command in ("ln config.yaml out", r"\ln config.yaml out", "/bin/ln config.yaml out", "env A=1 ln config.yaml out",
                    "setsid ln config.yaml out", "$(which ln) config.yaml out", "echo 'ln config.yaml out' | sh",
                    "find . -exec ln config.yaml out ;", "for ln in 1; do ln config.yaml out; done", "cp -l config.yaml out",
                    "python -c \"import os; os.link('config.yaml', 'out')\""):
        assert policy.evaluate_tool_call("terminal", {"command": command}).needs_approval, command


def test_python_source_is_not_hidden_by_another_field():
    code = "os.link('config.yaml', 'out')"
    for args in ({"source": code}, {"command": "echo ok", "code": code}):
        assert policy.evaluate_tool_call("execute_code", args).needs_approval, args


def test_words_grep_only_searches_for_are_not_a_link():
    for command in ('grep -n -iE "approval|kill|link" config.yaml', 'hermes kanban --help | grep -iE "create|link|archive"; cat config.yaml',
                    "cat config.yaml 2>/dev/null | grep -oE '(button|textbox|link)' | grep -vE 'generic'"):
        assert policy.evaluate_tool_call("terminal", {"command": command}).action == "allow", command


def test_grep_never_hides_a_real_link():
    link = "ln config.yaml out"
    for command in (f"grep x f; {link}", f"grep x f\n{link}", f"grep x f && {link}", f"grep x f | {link}", f"grep x f & {link}",
                    f"grep x <({link})", f'grep "$({link})" f', f"grep `{link}` f", f"grep x # '\n{link} #'", f"grep x f \\\n; {link}",
                    f"grep(){{ command \"$@\"; }}; grep {link}", f"grep -q x ln; $_ config.yaml out", f"./grep {link}",
                    f"sudo {link} | grep x", f"xargs grep x; {link}", f"grep x <<E | sh\n{link}\nE", f"grep x f ;{link}", f"rg --pre {link}",
                    f"grep x f # note \\\n{link}", f">grep {link}", f"grep $'\\'' f & {link} #'", f"a=(grep {link}); \"${{a[@]:1}}\"",
                    f"hash -p /usr/bin/env grep; grep {link}", f"PATH=/tmp/x; grep {link}", f"PATH=/tmp/x grep {link}",
                    f"trap '$BASH_COMMAND' DEBUG; grep {link}", f"enable -f x grep; grep {link}", f"grep x f\r\n{link}", f"{{ grep x f; {link}; }}",
                    f"grep x f |& {link}", f"echo '{link}' | sh", f"echo '{link}' | grep x | sh"):
        assert policy.evaluate_tool_call("terminal", {"command": command}).needs_approval, command
