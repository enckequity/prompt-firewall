"""A command may redirect its output into an ordinary file in the card's own folder on a named board."""
import importlib.util
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("pf_redirect_tests", ROOT / "__init__.py", submodule_search_locations=[str(ROOT)])
assert spec and spec.loader
pf = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = pf
spec.loader.exec_module(pf)
policy = sys.modules["pf_redirect_tests.policy"]


@pytest.fixture
def card(monkeypatch, tmp_path):
    """(home, this card's folder), with the worker started in that folder."""
    home = tmp_path.resolve() / "data"
    own = home / "kanban/boards/pilot/workspaces/t_1"
    for folder in (own / "repo/web", own / "logs", own / "plugins", own / "repo/.git/hooks", home / "cache/t_1", home / "plugins",
                   own.parent / "t_2"):
        folder.mkdir(parents=True)
    (home / "config.yaml").write_text("x")
    (own / "up").symlink_to(home)
    (own / "notes.md").symlink_to(home / "config.yaml")
    (own / "same.md").hardlink_to(home / "config.yaml")
    monkeypatch.setattr(policy, "_active_hermes_home", lambda: str(home))
    monkeypatch.setenv("HERMES_KANBAN_TASK", "t_1")
    monkeypatch.setenv("HERMES_KANBAN_WORKSPACE", str(own))
    monkeypatch.chdir(own)
    return home, own


def _run(card, command, workdir=None):
    home, own = card
    fill = lambda text: text.replace("HOME", str(home)).replace("OWN", str(own))
    args = {"command": fill(command)}
    if workdir:
        args["workdir"] = fill(workdir)
    return policy.evaluate_tool_call("terminal", args).action


@pytest.mark.parametrize("command, workdir", [
    ("gh issue list --json number > OWN/issues.json", None),
    ("gh issue list > 'OWN/open issues.json'", None),
    ("gh issue list > issues.json", "OWN"),
    ("make >> logs/make.log 2>&1 || true; make &> logs/make.log", "OWN"),
    ("cd OWN; gh issue list -R a/b > issues.json; python3 - <<'E'\nimport json\nd=json.load(open('issues.json'))\nprint(len(d))\nE", None),
    ("cd OWN && gh issue list > issues.json", None),
    ("cd OWN/repo && cd web && make > out.log 2>&1", None),
    ("cd repo/web; make > out.log", "OWN"),
    ("git clone -q x OWN/new && cd OWN/new && make > out.log", None),
    ("L=OWN/logs; mkdir -p $L; python3 -m pytest -q > $L/py.log 2>&1; tail -3 $L/py.log", None),
    ("L=logs\nmake > \"${L}/py.log\"", "OWN"),
    ("cd OWN && L=logs && make > $L/py.log", None),
    ("export L=OWN/logs; (cd repo/web && make > $L/web.log 2>&1; echo \"exit $?\"; tail -5 $L/web.log)\necho $(date) > $L/done.txt", None),
    ("# save the list\nif [ -f x ]; then echo y; fi; gh issue list > OWN/issues.json", None),
    ("cat > OWN/a.json <<'E'\n{\"a\": 1}\nE\necho ok > OWN/b.txt", None),
    # the checks of a real card: output kept in the shared cache
    ("cd OWN/repo && export PATH=/opt/node/bin:$PATH; L=HOME/cache/t_1; mkdir -p $L\n(cd web && node a.mjs; echo \"a exit $?\"; node b.mjs)\n"
     "FILES=$(git grep -l -E \"a|b\" -- 'tests/*.py'); echo \"$FILES\"\npytest -q $FILES > $L/py.log 2>&1; echo \"py exit $?\"\n"
     "(cd web && pnpm test > $L/web.log 2>&1; echo \"exit $?\"; tail -15 $L/web.log)\ngit status --short", None),
])
def test_output_kept_in_the_cards_folder_does_not_ask(card, command, workdir):
    assert _run(card, command, workdir) == "allow"


@pytest.mark.parametrize("target", [
    "OWN/AGENTS.md", "OWN/repo/AGENTS.md", "OWN/SOUL.md", "OWN/config.yaml", "OWN/.env", "OWN/repo/.env", "OWN/repo/.git/config",
    "OWN/repo/.git/hooks/pre-commit", "OWN/hooks/a.sh", "OWN/skills/a/SKILL.md", "OWN/plugins/a.py", "OWN/.hermes/config.yaml",
    "OWN/auth.json", "OWN/server.key", "OWN/../t_2/a.txt", "OWN/../../kanban.db", "OWN/up/plugins/a.py", "OWN/notes.md", "OWN/same.md",
    "HOME/config.yaml", "HOME/plugins/a.py", "HOME/kanban/boards/pilot/workspaces/t_2/a.txt",
    "HOME/kanban/boards/pilot/board.json",
])
def test_protected_files_still_stop_however_they_are_written(card, target):
    folder, name = target.rsplit("/", 1)
    for command in (f"echo x > {target}", f"cd {folder} && echo x > {name}", f"L={folder}; echo x > $L/{name}",
                    f"L={folder}; echo x >> \"${{L}}/{name}\"", f"echo x > OWN/a.txt; echo x > {target}"):
        assert _run(card, command) in ("approve", "block"), command
    assert _run(card, f"echo x > {name}", folder) in ("approve", "block")


@pytest.mark.parametrize("command", [
    # a value that is not known
    "echo x > OWN/$NAME.txt", "echo x > $L/a.txt", "L=$(pwd); echo x > $L/a.txt", "echo x > OWN/$(date).txt", "echo x > OWN/`date`.txt",
    "echo x > OWN/*.txt", "echo x > OWN/{a,b}.txt", "L=OWN/logs; L=$X; echo x > $L/a.txt", "L=OWN; read L < f; echo x > $L/plugins.txt",
    "L=OWN; L+=/../t_2; echo x > $L/a.txt", "L=OWN/logs cat f; echo x > $L/a.txt", "L=OWN | true; echo x > $L/a.txt",
    "(L=OWN); echo x > $L/a.txt", "false && L=OWN; echo x > $L/a.txt", "for L in OWN HOME; do echo x > $L/a.txt; done",
    "L=OWN; unset L; echo x > $L/a.txt", "L=OWN; eval L=HOME; echo x > $L/a.txt", "L=OWN & echo x > $L/a.txt",
    "true || L=OWN && echo x > $L/a.txt", "if false\nthen\nL=OWN\nfi\necho x > $L/a.txt", "L=OWN; printf -v L HOME; echo x > $L/a.txt",
])
def test_an_unknown_value_still_stops(card, command):
    assert _run(card, command) == "approve"


@pytest.mark.parametrize("command", [
    "echo x > a.txt", "cd $X; echo x > a.txt", "cd OWN/missing; echo x > a.txt", "false && cd OWN; echo x > a.txt",
    "true || cd OWN && echo x > a.txt", "(cd OWN); echo x > a.txt", "cd OWN | true; echo x > a.txt", "cd OWN & echo x > a.txt",
    "cd OWN; cd -; echo x > a.txt", "cd OWN; pushd HOME; echo x > a.txt", "cd OWN; . ./env.sh; echo x > a.txt",
    "false && { true | true; cd OWN; }; echo x > a.txt", "false && { true & cd OWN; }; echo x > a.txt",
    "f() { cd HOME; }; cd OWN; f; echo x > a.txt", "cd OWN; $RUN; echo x > a.txt", "if false\nthen\ncd OWN\nfi\necho x > a.txt",
])
def test_an_unknown_folder_is_judged_as_before(card, command):
    """The worker may be in another folder by then, so nothing is taken as the card's own."""
    text = command.replace("HOME", str(card[0])).replace("OWN", str(card[1]))
    assert policy._without_free_redirects(text, None) == text


def test_a_path_that_climbs_still_stops(card):
    """`..` after a link leads somewhere else than it reads."""
    for command in ("echo x > OWN/../t_1/a.txt", "L=OWN/..; echo x > $L/t_1/a.txt", "cd OWN/repo; echo x > ../a.txt"):
        assert _run(card, command) == "approve", command
    assert _run(card, "echo x > a.txt", "OWN/up/..") == "approve"


def test_a_link_made_in_the_command_still_stops(card):
    for command in ("ln -s HOME OWN/x; echo x > OWN/x/plugins/a.py", "ln -s ../../../../.. x && echo x > OWN/x/plugins/a.py"):
        assert _run(card, command) == "approve", command


def test_other_writes_beside_a_free_redirect_are_still_read(card):
    for command in ("cp a HOME/config.yaml > OWN/log.txt", "make | tee HOME/plugins/a.py > OWN/log.txt",
                    "bash -c 'echo x > HOME/config.yaml' > OWN/log.txt", "echo x > OWN/a.txt > HOME/config.yaml"):
        assert _run(card, command) == "approve", command


def test_another_cards_folder_is_not_this_cards(card, monkeypatch):
    monkeypatch.setenv("HERMES_KANBAN_TASK", "t_2")
    assert _run(card, "echo x > OWN/a.txt") == "approve"


def test_long_commands_are_read_quickly(card):
    began = time.monotonic()
    for text in ("$(" * 20000, "(" * 20000, '"' + "a$x" * 20000, "a=b;" * 20000, "<<a\n" * 2000, "echo " + "'x'" * 20000, "#" * 40000, "cd a&&" * 5000):
        policy._without_free_redirects(text, "/tmp")
    assert time.monotonic() - began < 5
