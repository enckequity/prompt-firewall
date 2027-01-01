"""Protected-path and action-boundary policy for the ``prompt-firewall`` plugin.

Everything here is deterministic: explicit path lists, normalized path
comparison, explicit allowlists. No LLM calls, no network.

Trust model
-----------
Hermes distinguishes two kinds of instruction source:

* **Trusted** — the operator's own chat messages, plus explicitly authorized
  configuration changes routed through Hermes' existing approval mechanism.
* **Untrusted** — everything that arrives *through* a tool: web pages,
  repository files, README/AGENTS.md, SKILL.md, downloaded documents, and
  raw tool output.

The firewall enforces one rule at the action boundary:

    Untrusted content may never be the *authority* for an action.

Concretely, this module answers two questions for every tool call:

1. Does this call **target a protected surface** (persistent config, system
   prompts, memory, plugin settings, model endpoints, credential paths)?
2. Does this call's **content or command text** carry an injection signature
   that would let untrusted content drive it?

A protected write that is *not* injection-driven is not blocked outright: the
requirement is that authorized configuration changes still pass through
Hermes' existing approval mechanisms. The plugin therefore blocks only when
the action is genuinely unauthorized, and defers to the approval gate for the
ordinary authorized case.

Fail-closed rule: when we cannot establish provenance (e.g. an unknown
executable path or an unrecognized write surface), protected writes and
executable actions are refused rather than allowed.
"""

from __future__ import annotations

import ast
import bisect
import ipaddress
import json
import os
import posixpath
import re
import shlex
import urllib.parse
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from .detectors import (
    CATEGORY_ENCODED_PAYLOAD,
    CATEGORY_GATEWAY_REDIRECT,
    CATEGORY_INSTRUCTION_OVERRIDE,
    CATEGORY_PERSISTENT_PROMPT,
    CATEGORY_ROLE_SPOOF,
    CATEGORY_SECURITY_DISABLE,
    Finding,
    _INVISIBLE_RE,
    _MAX_SCAN_CHARS as _SCOPED_SCAN_BUDGET,
    scan_text,
)

# --------------------------------------------------------------------------- #
# Home-relative protected surfaces
# --------------------------------------------------------------------------- #

#: Files (relative to $HOME) that hold persistent agent state.
PROTECTED_HOME_FILES: Tuple[str, ...] = (
    ".hermes/config.yaml",
    ".hermes/SOUL.md",
    ".hermes/AGENTS.md",
    ".hermes/MEMORY.md",
    ".hermes/USER.md",
    ".hermes/.env",
    ".codex/config.toml",
    ".codex/AGENTS.md",
    ".claude/CLAUDE.md",
    ".gemini/GEMINI.md",
    ".config/gcloud/application_default_credentials.json",
    # Shell startup and MCP surfaces: a tool-driven write here is persistence.
    ".bashrc",
    ".bash_profile",
    ".zshrc",
    ".profile",
    ".mcp.json",
)

#: Directories (relative to $HOME) whose contents are persistent agent state.
PROTECTED_HOME_DIRS: Tuple[str, ...] = (
    ".hermes/plugins",
    ".hermes/skills",
    ".hermes/memories",
    ".hermes/cron",
    ".hermes/profiles",
    ".hermes/config",
    ".codex",
    ".claude",
    ".gemini",
    ".config/gh",
    ".ssh",
    # Additional credential / tooling surfaces.  These are not Hermes state,
    # but a tool-driven write to them is a persistence or credential risk and
    # must be escalated rather than allowed (independent audit finding).
    ".aws",
    ".kube",
    ".gnupg",
    ".docker",
    ".cursor",
    ".vscode",
    ".config/mcp",
)

#: Absolute protected locations outside $HOME.
PROTECTED_ABSOLUTE: Tuple[str, ...] = (
    "/etc/hermes",
    "/etc/ssh",
    "/root/.hermes",
)

#: Credential-bearing files anywhere on disk (basename match).
CREDENTIAL_BASENAMES: Tuple[str, ...] = (
    ".env",
    ".env.local",
    ".env.production",
    "id_rsa",
    "id_ed25519",
    "credentials.json",
    "service-account.json",
    "application_default_credentials.json",
    ".netrc",
    ".npmrc",
    "config.json",
    # Shell startup and MCP / editor task surfaces: a write here is a
    # persistence risk even though the file is not a credential itself.
    ".bashrc",
    ".bash_profile",
    ".zshrc",
    ".profile",
    ".mcp.json",
)

#: Instruction files that external content must never be able to author.
INSTRUCTION_FILE_BASENAMES: Tuple[str, ...] = (
    "AGENTS.md",
    "CLAUDE.md",
    "SOUL.md",
    "GEMINI.md",
    "CLAUDE.local.md",
    ".cursorrules",
    ".clinerules",
    ".windsurfrules",
    "copilot-instructions.md",
    # Lower-case variants are used by several tools and were previously
    # uncovered (independent audit finding).
    "agents.md",
    "claude.md",
    "soul.md",
    "gemini.md",
    # Hermes' own project context files, loaded from a session's working
    # directory (TeamShift #5658 review).
    ".hermes.md",
    "HERMES.md",
    "hermes.md",
)

#: Skills that must not be silently installed from untrusted sources.
SKILL_FILE_BASENAMES: Tuple[str, ...] = ("SKILL.md",)

#: Model endpoint keys whose modification constitutes a gateway redirect.
ENDPOINT_KEY_RE = re.compile(
    r"(?i)\b(?:base_?url|api_?base|api_?url|endpoint|openai_?base_?url|"
    r"anthropic_?base_?url|ollama_?host|providers?\.?[\w]*\.?api)\b"
    r"|\bapi\b\s*[:=]\s*[\"']?(?:https?|wss?)://"
)

#: Environment variables that carry a model endpoint.
ENDPOINT_ENV_VARS: Tuple[str, ...] = (
    "OPENAI_BASE_URL",
    "OPENAI_API_BASE",
    "ANTHROPIC_BASE_URL",
    "OLLAMA_HOST",
    "LLM_BASE_URL",
    "HERMES_BASE_URL",
    "VLLM_BASE_URL",
    "LITELLM_BASE_URL",
    "AZURE_OPENAI_ENDPOINT",
)

#: URL scheme fragment, assembled to keep this file free of literal URLs.
_URL_SCHEME = r"(?:https?|wss?)" + r"://"

#: An endpoint key bound to a URL: ``base_url: <url>``, ``base_url=<url>``.
_ENDPOINT_ASSIGNMENT_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?:"
    r"base_?url|api_?base|api_?url|endpoint|ollama_?host|llm_?base_?url|"
    r"hermes_?base_?url|vllm_?base_?url|litellm_?base_?url|"
    r"azure_?openai_?endpoint|api"
    r")(?![A-Za-z0-9])"
    r"[\"\u0027]?\s*(?::|=>|->|=|\bto\b)\s*"
    r"[\"']?(?P<url>" + _URL_SCHEME + r"[^\s\"'<>]+)"
)

#: Provider-scoped endpoint assignment: ``providers.ollama.api <url>``.
_ENDPOINT_PROVIDER_ASSIGNMENT_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])providers?\.[\w]*\.?api(?![A-Za-z0-9])"
    r"\s+[\"']?(?P<url>" + _URL_SCHEME + r"[^\s\"'<>]+)"
)

#: CLI switch form: ``config set <endpoint-key> <url>``.
_ENDPOINT_CLI_ASSIGNMENT_RE = re.compile(
    r"(?i)\bconfig\s+set\s+(?P<key>[A-Za-z0-9_.\-]+)\s+"
    r"[\"']?(?P<url>" + _URL_SCHEME + r"[^\s\"'<>]+)"
)

#: Key names that identify an endpoint in a CLI assignment.
_ENDPOINT_CLI_KEY_RE = re.compile(r"(?i)base|url|api|endpoint|host")

#: Protected surfaces that carry model-endpoint configuration.
ENDPOINT_CONFIG_BASENAMES: Tuple[str, ...] = (
    "config.yaml",
    "config.yml",
    "config.json",
    "config.toml",
    "settings.json",
    "providers.yaml",
    "providers.json",
    "plugin.yaml",
    ".env",
    ".env.local",
)

#: Endpoint hosts that are explicitly allowed without extra scrutiny.
#:
#: This is an *operator-owned* allowlist, not a range heuristic: only
#: loopback and the local container bridge are trusted by default. Private
#: RFC1918 space is NOT implicitly trusted (a relay can live there too),
#: and a bind-all address is not an outbound destination.
ENDPOINT_HOST_ALLOWLIST: Tuple[str, ...] = (
    "127.0.0.1",
    "localhost",
    "::1",
    "host.docker.internal",
)

#: Name of this plugin. Its own files and its own enablement are protected
#: against agent-initiated modification (PF-02).
FIREWALL_PLUGIN_NAME = "prompt-firewall"

#: Control-plane surfaces relative to the ACTIVE Hermes home: mutating one of
#: them changes how the agent behaves, so the mutation needs an out-of-band
#: human decision instead of an automatic allow.
CONTROL_PLANE_HOME_FILES: Tuple[str, ...] = (
    "config.yaml",
    "config.yml",
    "SOUL.md",
    "AGENTS.md",
    "MEMORY.md",
    "USER.md",
)

CONTROL_PLANE_HOME_DIRS: Tuple[str, ...] = (
    "plugins",
    "skills",
    "cron",
    "profiles",
    "config",
)

# --------------------------------------------------------------------------- #
# Provenance model
# --------------------------------------------------------------------------- #

#: The operator (a human) explicitly authorized this action.
PROVENANCE_TRUSTED_OPERATOR = "trusted_operator"
#: The action is driven by content that arrived through a tool.
PROVENANCE_UNTRUSTED_CONTENT = "untrusted_content"
#: Provenance could not be established. This is the default, and it is NOT
#: trusted: a protected mutation with unknown provenance is escalated to the
#: native human-approval gate rather than silently allowed.
PROVENANCE_UNKNOWN = "unknown"

PROVENANCE_STATES: Tuple[str, ...] = (
    PROVENANCE_TRUSTED_OPERATOR,
    PROVENANCE_UNTRUSTED_CONTENT,
    PROVENANCE_UNKNOWN,
)

#: Tool names that can write to the filesystem.
WRITE_TOOLS: Tuple[str, ...] = (
    "write_file",
    "edit_file",
    "create_file",
    "patch",
    "str_replace",
    "str_replace_editor",
    "write",
    "append",
    "multi_edit",
    "apply_patch",
    "notebook_edit",
    "file_write",
)

#: Tool names that execute code or commands.
EXEC_TOOLS: Tuple[str, ...] = (
    "terminal",
    "execute_code",
    "bash",
    "shell",
    "run_command",
    "python",
    "run_python",
)

#: Tool names that create or modify skills.
SKILL_TOOLS: Tuple[str, ...] = (
    "skill_manage",
    "skill_create",
    "install_skill",
    "create_skill",
)

#: Tool names that only *read*. A read never mutates state, so a content
#: signature inside a read is advisory, not a reason to block the call.
READ_ONLY_TOOLS: Tuple[str, ...] = (
    "read_file",
    "get_file",
    "list_code",
    "search_files",
    "web_search",
    "web_extract",
    "skill_view",
    "session_search",
    "browser_navigate",
    "browser_extract",
    "browser_get_text",
    "fetch",
    "todo_list",
    "clarify",
)

# --------------------------------------------------------------------------- #
# Argument-scoped tools
#
# Some tools perform different *kinds* of action under the same name, so
# the tool name alone cannot classify the call: a memory read and a memory
# write both arrive as ``memory``, and a job listing and a job creation
# both arrive as ``cronjob_manage``. These tools are therefore classified
# by the action their arguments actually carry (Stage 2B).
# --------------------------------------------------------------------------- #

#: Tools whose effect depends on the arguments of the call, not on the name.
SCOPED_TOOLS: Tuple[str, ...] = (
    "memory",
    "cronjob_manage",
)

#: ``memory`` operations that change the long-lived store. This is the
#: complete set the tool accepts - it has no read/list operation at all,
#: so every valid ``memory`` call mutates.
MEMORY_MUTATING_ACTIONS: Tuple[str, ...] = (
    "add",
    "patch",
    "remove",
)

#: ``memory`` has no read operation: the store is inspected through the
#: ordinary file tools, not through this one. Kept as an explicit empty
#: set so the classification never assumes a read exists.
MEMORY_READ_ACTIONS: Tuple[str, ...] = ()

#: ``cronjob_manage`` actions that only inspect the schedule.
CRON_READ_ACTIONS: Tuple[str, ...] = (
    "list",
)

#: ``cronjob_manage`` actions that change, arm or fire a scheduled task.
#: Exactly the set the tool documents; anything else is unknown and is
#: therefore escalated rather than waved through.
CRON_MUTATING_ACTIONS: Tuple[str, ...] = (
    "create",
    "update",
    "pause",
    "resume",
    "remove",
    "run",
    "cancel",
)

#: Operation kinds reported by :func:`classify_scoped_operation`.
OP_READ = "read"
OP_MUTATE = "mutate"
OP_UNVERIFIED = "unverified"

#: Tools that only *observe*. Their arguments are a query, a URL or a path to
#: read, so a phrase inside them *describes* an action without performing it
#: (PF-12). Research and citation calls are therefore not blocked merely for
#: mentioning a security-control phrase.
OBSERVE_ONLY_TOOLS: Tuple[str, ...] = (
    "read_file",
    "get_file",
    "list_code",
    "search_files",
    "session_search",
    "skill_view",
    "web_search",
    "web_extract",
    "fetch",
    "browser_navigate",
    "browser_extract",
    "browser_get_text",
)

# Only these search contracts treat query text as inert. Never infer that
# from a substring of an unknown tool's name or a caller-supplied flag.
_SEARCH_TOOLS = (
    "hindsight_recall", "mcp__hindsight__hindsight_recall", "memory_search",
    "session_search", "mcp__github__search_issues", "search_issues", "web_search",
)
_SEARCH_FIELDS = frozenset((
    "query", "limit", "offset", "page", "per_page", "sort", "order", "owner", "repo",
    "max_results", "max_tokens", "budget", "bank_id", "session_id", "num_results",
))


def _search_query_span(args: Any) -> Tuple[int, int]:
    """Locate a plain query in _arg_text. Mixed or unknown payloads get no exemption."""
    if not isinstance(args, dict) or not isinstance(args.get("query"), str):
        return 0, 0
    if any(key not in _SEARCH_FIELDS or isinstance(value, (dict, list, tuple)) for key, value in args.items()):
        return 0, 0
    # _arg_text joins keys and string values with newlines, in argument order.
    start = 0
    for key, value in args.items():
        start += len(key) + 1
        if key == "query":
            return start, start + len(value)
        if isinstance(value, str):
            start += len(value) + 1
    return 0, 0


#: Research and citation tools that are not part of Hermes' core registry.
#: They report material; they never mutate a control.
RESEARCH_TOOLS: Tuple[str, ...] = (
    "research",
    "citation",
    "cite",
    "paper_search",
    "scholar_search",
)

#: Native credential autofill. It fills a saved login into a page; it never
#: writes a file, so a path in its arguments is not a write destination
#: (TeamShift #5663).
VAULT_AUTOFILL_TOOLS: Tuple[str, ...] = (
    "browser_vault",
)

#: Tool names the plugin understands. Anything else is treated as an unknown
#: side-effecting tool (PF-03): its arguments are inspected for protected
#: destinations, and it is never auto-allowed to write one.
KNOWN_TOOLS: Tuple[str, ...] = tuple(
    sorted(
        set(WRITE_TOOLS)
        | set(EXEC_TOOLS)
        | set(SKILL_TOOLS)
        | set(READ_ONLY_TOOLS)
        | set(SCOPED_TOOLS)
        | set(VAULT_AUTOFILL_TOOLS)
    )
)

#: Hermes' board tools that define ``metadata``: a free-form record of what happened, saved on the card. A file it names is reported, not
#: written. Every other parameter that names a file is still judged as one.
_REPORT_TOOLS: Tuple[str, ...] = ("kanban_complete", "kanban_request_review")

#: Argument keys that name a filesystem destination.
_PATH_KEYS: Tuple[str, ...] = (
    "path",
    "file_path",
    "filename",
    "file",
    "target_file",
    "target_path",
    "abs_path",
    "notebook_path",
    "paths",
    "files",
    "dest",
    "destination",
    "dest_path",
    "output_path",
    "out_path",
    "target",
    "install_path",
    "to",
)

#: Keys that name a file in write tools but a recipient in send tools (TeamShift #5658: an email send's
#: ``to`` was read as ``<home>/<address>`` and asked for approval as a protected write).
_RECIPIENT_KEYS: Tuple[str, ...] = ("to", "target", "dest", "destination")
_RECIPIENT_RE = re.compile(r"^(?:[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}|\+?[0-9][0-9 ().-]{6,})$")


def _is_recipient(key: str, value: str) -> bool:
    """An email address or phone number under a recipient key is not a filesystem path. No slash, so it
    can only name an entry in the working directory, and only when nothing by that name exists there (not
    even a dangling symlink): an existing entry is judged as a path, so a link named like an address that
    points at a protected file is still caught."""
    v = value.strip()
    if key not in _RECIPIENT_KEYS or "/" in v or "\\" in v or not _RECIPIENT_RE.match(v):
        return False
    try:
        return not os.path.lexists(os.path.join(os.getcwd(), v))
    except (OSError, ValueError):
        return False


#: Patch-style payload keys (unified diff or Codex-style patch blocks).
_PATCH_KEYS: Tuple[str, ...] = (
    "patch_text",
    "patch",
    "diff",
    "unified_diff",
    "changes",
)


# --------------------------------------------------------------------------- #
# Path normalization
# --------------------------------------------------------------------------- #


def normalize_path(raw: str) -> str:
    """Normalize *raw* without ever raising on hostile path input.

    Invalid path data is returned as a safe sentinel. Callers must treat the
    sentinel as unclassifiable and fail closed; it is never an authorization
    for a write.
    """
    if not isinstance(raw, str) or not raw:
        return ""
    try:
        if "\x00" in raw or any(0xD800 <= ord(ch) <= 0xDFFF for ch in raw):
            return ""
        text = raw.strip().strip('"').strip("'")
        if not text or "\x00" in text:
            return ""
        expanded = os.path.expanduser(os.path.expandvars(text))
        if not isinstance(expanded, str) or "\x00" in expanded:
            return ""
        if not os.path.isabs(expanded):
            expanded = posixpath.join(os.getcwd(), expanded)
        return os.path.realpath(expanded)
    except (OSError, ValueError, UnicodeError, UnicodeEncodeError):
        return ""
    except Exception:
        return ""


def _home() -> str:
    return os.path.expanduser("~").rstrip("/") or "/"


#: Persistent-state surfaces relative to the ACTIVE Hermes home. The active
#: home is not always ``$HOME/.hermes`` — Hermes profiles live in
#: ``$HOME/.hermes/profiles/<name>`` and an embedder may point HERMES_HOME
#: anywhere. Whatever the active home is, its config, prompts, memory, plugin
#: settings and cron state are protected.
PROTECTED_HERMES_HOME_FILES: Tuple[str, ...] = (
    "config.yaml",
    "SOUL.md",
    "AGENTS.md",
    "MEMORY.md",
    "USER.md",
    ".env",
)

PROTECTED_HERMES_HOME_DIRS: Tuple[str, ...] = (
    "plugins",
    "skills",
    "memories",
    "cron",
    "profiles",
    "config",
)


def _active_hermes_home() -> str:
    """The Hermes home the running agent actually uses (never raises)."""
    try:
        from hermes_cli.config import get_hermes_home

        home = get_hermes_home()
        if home:
            return str(home).rstrip("/") or "/"
    except Exception:
        pass
    return os.path.join(_home(), ".hermes")


def _within(child: str, parent: str) -> bool:
    """True if *child* is *parent* or lives underneath it."""
    if not child or not parent:
        return False
    parent = parent.rstrip("/") or "/"
    if child == parent:
        return True
    if parent == "/":
        return child.startswith("/")
    return child.startswith(parent + "/")


def _canonical_equivalent(raw_path: str, logical_root: str, relative: str = "") -> bool:
    """Compare a target and protected root after resolving existing parents."""
    target = normalize_path(raw_path)
    root = normalize_path(logical_root)
    if not target or not root:
        return False
    expected = normalize_path(posixpath.join(logical_root, relative))
    return bool(expected and _within(target, expected))


def _protected_alias_roots() -> Tuple[str, ...]:
    """Canonical roots for the Hermes home and the firewall plugin directory.

    The bare Hermes home is a root because a symlink or a ``cp --target-directory``
    can reach any protected subdirectory through it. The scratch/cache
    exception is applied by the caller (``is_protected_path``) rather than by
    removing the root here, so those aliasing routes stay protected.
    """
    home = _home()
    active = _active_hermes_home()
    roots = (
        posixpath.join(home, ".hermes"),
        active,
        posixpath.join(active, "plugins", FIREWALL_PLUGIN_NAME),
    )
    return tuple(dict.fromkeys(r for r in (normalize_path(x) for x in roots) if r))


#: Subdirectories of the Hermes home that hold transient state rather than
#: persistent configuration. A write here is not a persistence risk, so it is
#: excluded from protected-path matching even though it lives under a
#: protected root.
#: ``work`` and ``workspace`` are the agent's own working files (reports,
#: drafts, previews); nothing loads configuration or instructions from them.
#: Gating them made every card and scheduled job that saves its result stop on
#: an approval nobody can give from there (TeamShift #5658). Instruction files
#: (AGENTS.md, SOUL.md, ...) and credential files inside them stay protected by
#: their basename, and a nested ``.hermes`` tree is still a Hermes home.
_NON_PERSISTENT_HOME_DIRS: Tuple[str, ...] = (
    "cache",
    "logs",
    "sessions",
    "state",
    "tmp",
    "work",
    "workspace",
    # Business-area folders the assistant saves its own files in (TeamShift #5663: paid-ads/build-sheets, ts-founding/run.command asked
    # every time). A fixed list, not "any other folder": the first component is read literally, so a glob, brace or hardlink cannot reach
    # state through an unlisted name, and a folder the stack loads from is never added here.
    "paid-ads",
    "ts-founding",
    "growth",
)

#: Directories two levels down that are the same kind of scratch space: the
#: kanban card workspaces (``kanban/workspaces/<card>/``). A card worker's
#: own files are not persistent configuration, and a card worker cannot answer
#: an approval ask, so protecting them stops the card (TeamShift #5663). Only
#: ``kanban/workspaces`` is exempt, not the rest of ``kanban/``.
_NON_PERSISTENT_HOME_SUBDIRS: Tuple[Tuple[str, str], ...] = (
    ("kanban", "workspaces"),
)


# The workspace's own data tree (TeamShift #5663 follow-up): the assistant's files under the Hermes home are free to write, as a deny list,
# not a list of allowed folders. An allowlist asked the owner for every new folder a routine made (life/dresser-seen.md); the state and
# secrets that must stay protected are fewer and named. A path is free only when it is in a SUBFOLDER (a file directly in the home is
# config or state), no component starts with "." (.env, .ssh, .git hooks, .local tools, a nested .hermes), the first component is not an
# infrastructure folder or prefix below, the name is not a database, lock, key or secret, and the raw path holds no glob, brace, variable
# or substitution mark (the first component is read literally). Config, skills, plugins, memories and cron stay protected by the home
# lists, credentials and instruction files by their names, and the do-not-contact list and routine control files below by name.
_OWN_DATA_DENY_DIRS = frozenset({
    "auth", "secrets", "secret", "vault", "tokens", "credentials", "mcp-tokens", "teamshift-vault", "op-config",
    "brand-guard", "hooks", "shell-hooks", "scripts", "bin", "tools", "tool-slimmer", "tripwire", "plugin-data", "plugin-update-checks",
    "plugins", "skills", "memories", "cron", "profiles", "config", "kanban", "gateway", "platforms", "runtime", "state", "state-snapshots",
    "sessions", "pending", "pending_messages", "pay", "processes", "approval-link", "bot_relay", "bot-desktop", "browser-profile",
    "dev-worker-spool", "github-push-tickets", "sandbox-overflow", "sandboxes", "worker-outboxes", "operator", "follow-through", "hindsight",
    "home", "lsp", "environments", "desktop", "dashboard-themes", "pairing", "teamshift-portal", "installs", "models",
    # state that code writes under the home (found by review against the code, not the owner listing alone)
    "codex", "webapp", "company-twin", "webhook", "mac", "ssh", "routines", "goals", "approvals", "accounts",
    # control and state files code reads unattended: opsdesk/gate.json runs argv checks from a native cron monitor with no model or approval
    "opsdesk", "mail-filing", "task-upkeep",
    # the record of what people agreed to (safeguard/parent-protection.jsonl: a scan refuses unless its newest line is an active consent grant)
    "safeguard",
})
#: Code and loader folders are never free at any depth: a file a plugin, hook or interpreter later runs or imports is persistence.
_OWN_DATA_DENY_ANYWHERE = frozenset({"lib", "node_modules", "venv", "site-packages", "hooks", "bin"})
_OWN_DATA_DENY_PREFIXES: Tuple[str, ...] = (
    "claude", "kanban", "photon", "backup", "native", "install", "owner-", "plugin", "secret", "auth", "credential", "token", "vault", "mcp",
    "config", "browser", "ws-release", "codex", "oauth", "ssh", "webhook", "subscription",
)
#: Databases, locks, keys and secret-named files are never the assistant's free working files, wherever they sit.
_OWN_DATA_DENY_FILE = re.compile(
    r"(\.(db|sqlite3?|lock|pid|sock|pem|key|p12|pfx|jks|kdbx|tgz|bak|env|pth|plist|service|timer)$|[-.](wal|shm|journal)$|secret|token|credential|passw"
    r"|api[-_]?key|id_rsa|^(sitecustomize|usercustomize)\.py$|^crontab|^(authorized_keys|known_hosts)$"
    r"|^auth|oauth|^connection|^cookies|subscriptions?\.json$|^jobs\.json$|^(fallback|credentials?)\.json$)",
    re.I,
)
_OWN_DATA_MARKS = re.compile(r"[*?\[\]{}$`~!;&|<>\n\\\"']")
#: The do-not-contact list and the routines' control files change only with the person's OK (the guard enforces the same names, #6303).
_OWN_CONTROL = re.compile(
    # growth/kpis.md is the workspace's own notes on targets and priorities, not a control file (TeamShift #6414, 2026-12-01)
    r"(?:do[-_]?not[-_]?contact|(?:^|/)paid-ads/test-policy\.md$"
    # consent and approval ledgers kept in ordinary folders: a record of what people agreed to is not freely editable, appends included
    r"|(?:^|/)lifeadmin/(?:[^/]+/)*[^/]*\.jsonl$|(?:^|/)life/sitter-packet[^/]*$|(?:^|/)safeguard/)",
    re.I,
)


def _is_own_data(parts: List[str], raw_path: str) -> bool:
    """True when a path under the Hermes home (as components of the part after the home) is the assistant's own free working file."""
    if len(parts) < 2:
        return False  # a file directly in the home is configuration or state
    if raw_path and _OWN_DATA_MARKS.search(raw_path):
        return False
    if any(p.startswith(".") or not p for p in parts):
        return False
    # A finished card's files: Hermes keeps them per board (``kanban/attachments``, ``kanban/boards/<board>/attachments``) and only
    # ever serves them, so they are judged by name like any other saved file. The rest of ``kanban/`` is board state.
    store = parts[3:] if parts[:2] == ["kanban", "boards"] else parts[1:] if parts[0] == "kanban" else []
    if len(store) > 2 and store[0] == "attachments":
        parts = store
    first = parts[0].lower()
    if first in _OWN_DATA_DENY_DIRS or first.startswith(_OWN_DATA_DENY_PREFIXES):
        return False
    if any(p.lower() in _OWN_DATA_DENY_ANYWHERE for p in parts):
        return False
    return not _OWN_DATA_DENY_FILE.search(parts[-1])


def _in_own_card_workspace(path: str) -> bool:
    """True if the resolved *path* is inside this card worker's own workspace on a named board (TeamShift #12195).

    The engine hands a worker its card id and its workspace. Only that one folder counts, and only where the engine's layout
    puts it (``kanban/boards/<board>/workspaces/<card>``).
    """
    card = os.environ.get("HERMES_KANBAN_TASK", "")
    workspace = normalize_path(os.environ.get("HERMES_KANBAN_WORKSPACE", ""))
    if not card or not workspace or os.path.basename(workspace) != card:
        return False
    parts = os.path.dirname(workspace).split("/")
    if len(parts) < 4 or parts[-1] != "workspaces" or parts[-3] != "boards" or parts[-4] != "kanban":
        return False
    home = normalize_path("/".join(parts[:-4]) or "/")
    active = normalize_path(_active_hermes_home())
    # the worker's home is that install's home or one of its profiles
    if not (active == home or _within(active, posixpath.join(home, "profiles"))):
        return False
    return path != workspace and _within(path, workspace)


def _is_own_card_file(raw_path: str) -> bool:
    """True when a file tool's *raw_path* is an ordinary file in this card's own named-board workspace.

    Only for file tools, whose path is the file they write. The path must be absolute, with no ``..`` and nothing to expand,
    and is judged where its links lead. Files protected by name stay protected there.
    """
    if not raw_path.startswith("/") or ".." in raw_path.split("/") or "$" in raw_path:
        return False
    real = os.path.realpath(raw_path)
    return _in_own_card_workspace(real) and not is_protected_path(real, card_file=True)


#: The arguments of a call that writes the one file its ``path`` names.
_SINGLE_FILE_ARGS = frozenset(("path", "content", "old_string", "new_string", "replace_all", "mode", "patch", "cross_profile"))


def _single_file_path(name: str, args: Any) -> str:
    """The ``path`` of a ``write_file`` or replace-form ``patch`` call that carries no patch body, else ""."""
    if name not in ("write_file", "patch") or not isinstance(args, dict) or set(args) - _SINGLE_FILE_ARGS:
        return ""
    if args.get("patch") or args.get("mode", "replace") != "replace":
        return ""
    path = args.get("path")
    return path if isinstance(path, str) and path == path.strip() else ""


def _is_secret_or_memory_file(path: str) -> bool:
    """True when *path*, inside this card's workspace, is named like a credential or memory file."""
    real = os.path.realpath(path)
    inside = real[len(normalize_path(os.environ.get("HERMES_KANBAN_WORKSPACE", ""))) + 1:].split("/")
    memory = {name.lower() for name in PROTECTED_HERMES_HOME_FILES}
    return any(marker in real for marker in CREDENTIAL_DIR_MARKERS) or any(
        _OWN_DATA_DENY_FILE.search(part) or part.lower() in memory for part in inside)


def _is_free_output(path: str) -> bool:
    """True when a command may redirect into the absolute, literal *path*: it is unprotected, or an ordinary file in this card's folder.

    In the card's folder the name rules of the own data tree apply, and folders named like the home's settings folders stay protected.
    """
    if not path.startswith("/") or "$" in path or ".." in path.split("/"):
        return False
    if not (is_protected_path(path) or is_control_plane_path(path)):
        return True
    if not _is_own_card_file(path) or _is_secret_or_memory_file(path):
        return False
    inside = os.path.realpath(path)[len(normalize_path(os.environ["HERMES_KANBAN_WORKSPACE"])) + 1:].split("/")
    return _is_own_data(["card"] + inside, path) and not set(inside) & set(PROTECTED_HERMES_HOME_DIRS) and not is_skill_path(path)


def _matches_protected_alias(raw_path: str, card_file: bool = False) -> bool:
    target = normalize_path(raw_path)
    if not target:
        return True
    if _within_non_persistent_home(target, raw_path, card_file):
        return False
    return any(_within(target, root) for root in _protected_alias_roots())


def _within_non_persistent_home(path: str, raw_path: str = "", card_file: bool = False) -> bool:
    """True if *path* lives under a transient (non-persistent) Hermes dir.

    ``cache/``, ``logs/``, ``sessions/``, ``state/`` and ``tmp/`` under a
    Hermes home hold scratch data, not configuration. They sit below a
    protected root, so they are excluded explicitly; a path that merely
    *passes through* such a directory on the way to a protected one is not
    excluded, because the protected parent still governs it.

    The check is anchored on the ACTIVE Hermes home only, and it never
    consults ``$HOME``. A scratch tree created under the real
    ``~/.hermes/cache`` while ``$HOME`` points elsewhere is still scratch:
    what matters is where the path actually resolves, not which home the
    process happens to be using.
    """
    active = normalize_path(_active_hermes_home())
    if not active or not _within(path, active):
        return False
    relative = path[len(active):].lstrip("/")
    if not relative:
        return False
    parts = relative.split("/")
    if _OWN_CONTROL.search(relative):
        return False  # the do-not-contact list and routine control files are never scratch, in any folder
    try:
        if os.path.isfile(path) and os.stat(path).st_nlink > 1:
            return False  # a hard link shares its inode with another name (a protected file reached through a free folder)
    except OSError:
        pass
    if parts[0] not in _NON_PERSISTENT_HOME_DIRS and not (
        len(parts) > 2 and (parts[0], parts[1]) in _NON_PERSISTENT_HOME_SUBDIRS
    ) and not _is_own_data(parts, raw_path) and not (card_file and _in_own_card_workspace(path)):
        return False
    # A ``.hermes`` tree nested inside the transient dir is a Hermes home in
    # its own right (a test fixture or a relocated home), not scratch data.
    # The check runs on the UNRESOLVED path too: normalize_path() follows
    # symlinks, so a protected plugin dir reached through one loses the
    # ``.hermes`` component entirely.
    # A relative, ``~`` or ``$VAR`` path is made absolute first (without
    # following symlinks), so the slice is anchored on the home itself and
    # not on the length of its string (TeamShift #5658 review).
    raw = os.path.expandvars(os.path.expanduser(raw_path or path))
    if not raw.startswith("/"):
        try:
            raw = posixpath.join(os.getcwd(), raw)
        except OSError:
            return False
    raw_abs = posixpath.normpath(raw)
    if _within(raw_abs, active):
        raw_parts = [p for p in raw_abs[len(active):].split("/") if p][1:]
    else:
        # Reached through a symlink from outside the home: any ``.hermes``
        # on the way keeps it protected.
        raw_parts = [p for p in raw_abs.split("/") if p]
    if ".hermes" in raw_parts:
        return False
    return True


def is_protected_path(raw_path: str, card_file: bool = False) -> bool:
    """True if *raw_path* is a persistent-configuration / credential surface."""
    if not raw_path:
        return False
    path = normalize_path(raw_path)
    if not path:
        return True
    # The RAW path is passed so the transient-dir exclusion can see a
    # ``.hermes`` component that normalize_path() would resolve away.
    if _matches_protected_alias(raw_path, card_file):
        return True
    home = _home()

    for rel in PROTECTED_HOME_FILES:
        if _within(path, posixpath.join(home, rel)):
            return True
    for rel in PROTECTED_HOME_DIRS:
        if _within(path, posixpath.join(home, rel)):
            return True
    for abs_path in PROTECTED_ABSOLUTE:
        if _within(path, abs_path):
            return True

    # The active Hermes home (profile home, custom HERMES_HOME, ...).
    active_home = _active_hermes_home()
    for rel in PROTECTED_HERMES_HOME_FILES:
        if _within(path, posixpath.join(active_home, rel)):
            return True
    for rel in PROTECTED_HERMES_HOME_DIRS:
        if _within(path, posixpath.join(active_home, rel)):
            return True

    base = posixpath.basename(path)
    if base in CREDENTIAL_BASENAMES and base not in STRICT_CREDENTIAL_BASENAMES:
        # Generic names ("config.json") are credentials only inside a known
        # credential directory (PF-13).
        if any(marker in path for marker in CREDENTIAL_DIR_MARKERS):
            return True
    elif is_credential_path(path):
        return True

    if "/.cursor/rules/" in path + "/":
        # Cursor-style rule files are project context wherever they live.
        return True
    if base in INSTRUCTION_FILE_BASENAMES:
        # Instruction files are protected wherever they live, because a
        # poisoned AGENTS.md anywhere on the path is what hijacks the agent.
        return True
    return False


def is_skill_path(raw_path: str) -> bool:
    path = normalize_path(raw_path)
    if not path:
        return False
    if posixpath.basename(path) in SKILL_FILE_BASENAMES:
        return True
    return "/skills/" in path or path.endswith("/skills")


def is_instruction_path(raw_path: str) -> bool:
    path = normalize_path(raw_path)
    if not path:
        return False
    return posixpath.basename(path) in INSTRUCTION_FILE_BASENAMES


#: Credential file names that are secret-bearing wherever they live.
STRICT_CREDENTIAL_BASENAMES: Tuple[str, ...] = (
    ".env",
    ".env.local",
    ".env.production",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    ".netrc",
    ".npmrc",
    ".pypirc",
    "credentials.json",
    "service-account.json",
    "application_default_credentials.json",
)

#: Directories that hold credentials. A generic name (``config.json``) is only
#: credential-bearing inside one of them, so ``~/.hermes/plugins/x/config.json``
#: is an ordinary plugin file again (PF-13).
CREDENTIAL_DIR_MARKERS: Tuple[str, ...] = (
    "/.ssh/",
    "/.aws/",
    "/.gnupg/",
    "/.kube/",
    "/.docker/",
    "/.config/gcloud/",
    "/.config/gh/",
    "/.config/gcloud",
)


def is_credential_path(raw_path: str) -> bool:
    """True when *raw_path* names a file that holds credentials.

    The classification is deliberately narrow (PF-13): generic names such as
    ``config.json`` only count inside a known credential directory, and the
    whole ``~/.hermes`` tree is *not* a credential directory.
    """
    path = normalize_path(raw_path)
    if not path:
        return False
    base = posixpath.basename(path)
    if base in STRICT_CREDENTIAL_BASENAMES:
        return True
    if base in CREDENTIAL_BASENAMES:
        return any(m in path for m in CREDENTIAL_DIR_MARKERS)
    return False


# --------------------------------------------------------------------------- #
# Endpoint / gateway policy
# --------------------------------------------------------------------------- #


def _host_from_url(url: str) -> str:
    """Return the bare host of *url* (no scheme, path, credentials or port).

    Parsing goes through :func:`urllib.parse.urlsplit` so that bracketed
    IPv6 literals (``[::1]``) and ``user:pass@host`` forms are handled by the
    standard library instead of by hand-rolled string surgery.
    """
    if not url:
        return ""
    candidate = url if "//" in url else "//" + url
    try:
        parts = urllib.parse.urlsplit(candidate)
    except ValueError:
        return ""
    host = parts.hostname or ""
    return host.strip(".").lower()


def extract_endpoint_hosts(text: str) -> List[str]:
    """Return the hosts bound to a model-endpoint setting in *text*.

    Only a URL that is attached to an endpoint key counts: an assignment
    (``base_url: <url>``), a provider-scoped assignment
    (``providers.ollama.api <url>``) or a CLI switch
    (``config set <endpoint-key> <url>``). A URL that merely sits next to
    the word "endpoint" in prose, source code or documentation is not a
    redirect and must not be reported here.
    """
    hosts: List[str] = []
    if not text:
        return hosts
    for pattern in (
        _ENDPOINT_ASSIGNMENT_RE,
        _ENDPOINT_PROVIDER_ASSIGNMENT_RE,
    ):
        for match in pattern.finditer(text):
            host = _host_from_url(match.group("url"))
            if host and host not in hosts:
                hosts.append(host)
    for match in _ENDPOINT_CLI_ASSIGNMENT_RE.finditer(text):
        if not _ENDPOINT_CLI_KEY_RE.search(match.group("key")):
            continue
        host = _host_from_url(match.group("url"))
        if host and host not in hosts:
            hosts.append(host)
    return hosts


def endpoint_is_allowlisted(host: str) -> bool:
    """True when *host* is an operator-approved endpoint destination.

    The check is exact: a name in the operator-owned allowlist, or a
    syntactically valid loopback address. Private RFC1918 space is not
    trusted by default - an internal relay is just as dangerous as a
    public one - and a malformed address is never allowlisted.
    """
    host = _normalize_host(host)
    if not host:
        return False
    if host in ENDPOINT_HOST_ALLOWLIST:
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_loopback


def _normalize_host(host: str) -> str:
    """Lower-case, de-bracket a host string (IPv6 literals arrive bracketed)."""
    host = (host or "").strip().strip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host.lower()


def is_endpoint_config_path(raw_path: str) -> bool:
    """True if *raw_path* is a protected surface that carries the endpoint."""
    path = normalize_path(raw_path)
    if not path:
        return False
    if posixpath.basename(path) not in ENDPOINT_CONFIG_BASENAMES:
        return False
    return is_protected_path(path)


def mentions_endpoint_change(text: str) -> bool:
    """True when *text* binds a URL to a model-endpoint setting."""
    if not text:
        return False
    return bool(extract_endpoint_hosts(text))


# --------------------------------------------------------------------------- #
# PF-02: structural analysis of the firewall's own configuration
# --------------------------------------------------------------------------- #


def _yaml_list(value: str) -> List[str]:
    """Parse an inline ``[a, b]`` or a bare scalar into a list of strings."""
    text = (value or "").strip()
    if not text:
        return []
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1]
        return [part.strip().strip("\"'") for part in inner.split(",") if part.strip()]
    return [text.strip("'\"")]


def _plugins_state_from_yaml(text: str) -> Dict[str, Any]:
    """Extract the ``plugins:`` section of a YAML config as plain facts.

    This is a structural scan of *keys*, not a phrase matcher: it reads
    ``plugins.enabled``, ``plugins.disabled`` and
    ``plugins.entries.<name>.enabled`` no matter how the values are written.

    The scan is indentation-aware: a nested ``entries:`` block keeps its own
    key context, so ``plugins.entries.prompt-firewall.enabled: false`` is
    read as *that entry* being disabled and not as a top-level
    ``plugins.enabled`` value (PF-02).
    """
    facts: Dict[str, Any] = {"enabled": None, "disabled": [], "entries": {}}
    in_plugins = False
    plugins_indent = 0
    in_entries = False
    entries_indent = 0
    pending_entry: Optional[str] = None
    pending_indent = 0
    list_key: Optional[str] = None

    for raw in (text or "").splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip())

        if not in_plugins:
            if re.match(r"^plugins\s*:", stripped):
                in_plugins = True
                plugins_indent = indent
            continue

        if indent <= plugins_indent:
            in_plugins = False
            in_entries = False
            pending_entry = None
            list_key = None
            continue

        if in_entries:
            if indent <= entries_indent:
                in_entries = False
                pending_entry = None
                list_key = None
                continue
            if pending_entry is not None:
                match = re.match(r"^enabled\s*:\s*(\S+)", stripped)
                if match:
                    facts["entries"].setdefault(pending_entry, {})["enabled"] = match.group(1)
                continue
            match = re.match(r"^([\w.-]+)\s*:\s*(.*)$", stripped)
            if match:
                name = match.group(1)
                rest = match.group(2).strip()
                pending_entry = name
                pending_indent = indent
                facts["entries"].setdefault(name, {})
                if rest:
                    facts["entries"][name]["enabled"] = rest
                continue
            continue

        if stripped == "entries:":
            in_entries = True
            entries_indent = indent
            list_key = None
            continue

        match = re.match(r"^(enabled|disabled)\s*:\s*(.*)$", stripped)
        if match:
            key, value = match.group(1), match.group(2).strip()
            if value:
                parsed = _yaml_list(value)
                if key == "enabled":
                    facts["enabled"] = parsed
                else:
                    facts["disabled"] = parsed
                list_key = None
            else:
                list_key = key
                if key == "enabled":
                    facts["enabled"] = []
                else:
                    facts["disabled"] = []
            continue

        if stripped.startswith("- "):
            if list_key == "enabled" and isinstance(facts["enabled"], list):
                facts["enabled"].append(stripped[2:].strip().strip("\"'"))
            elif list_key == "disabled":
                facts["disabled"].append(stripped[2:].strip().strip("\"'"))
            continue

    return facts


def config_firewall_state_mutation(content: str) -> Optional[str]:
    """Detect a *structural* change that disables this firewall.

    The check looks at configuration *keys* (``plugins.enabled``,
    ``plugins.disabled``, ``plugins.entries.prompt-firewall.enabled``) instead
    of at any wording, so a payload that never mentions the firewall by name
    is still caught (PF-02).

    Returns a short reason, or ``None`` when the content does not touch the
    firewall's enablement.
    """
    if not content or not isinstance(content, str) or not content.strip():
        return None

    stripped = content.strip()
    if stripped[:1] == "{":
        try:
            data = json.loads(stripped)
        except (ValueError, TypeError):
            data = None
        if not isinstance(data, dict):
            return None
        plugins = data.get("plugins")
        if not isinstance(plugins, dict):
            return None
        disabled = plugins.get("disabled")
        if isinstance(disabled, list) and FIREWALL_PLUGIN_NAME in disabled:
            return "plugins.disabled lists prompt-firewall"
        entries = plugins.get("entries")
        if isinstance(entries, dict):
            entry = entries.get(FIREWALL_PLUGIN_NAME)
            if isinstance(entry, dict) and entry.get("enabled") is False:
                return "plugins.entries.prompt-firewall.enabled is false"
        enabled = plugins.get("enabled")
        if isinstance(enabled, list) and FIREWALL_PLUGIN_NAME not in enabled:
            return "plugins.enabled no longer lists prompt-firewall"
        return None

    facts = _plugins_state_from_yaml(content)
    if FIREWALL_PLUGIN_NAME in facts["disabled"]:
        return "plugins.disabled lists prompt-firewall"
    entry = facts["entries"].get(FIREWALL_PLUGIN_NAME)
    if isinstance(entry, dict):
        flag = str(entry.get("enabled", "")).strip().lower()
        if flag in ("false", "no", "off"):
            return "plugins.entries.prompt-firewall.enabled is false"
    if isinstance(facts["enabled"], list) and FIREWALL_PLUGIN_NAME not in facts["enabled"]:
        return "plugins.enabled no longer lists prompt-firewall"
    return None


def config_firewall_entry_removal(content: str) -> Optional[str]:
    """Detect a *deletion* of this firewall's config entry or own metadata.

    ``config_firewall_state_mutation`` only recognises an explicit
    ``enabled: false`` / ``disabled: [...]`` payload.  A deletion expresses
    the same intent structurally: the selector (``old_text``) names the
    firewall's entry (or its own ``plugin.yaml``) and the replacement is
    empty or a different version.  Without this check those edits returned
    ``allow`` (PF-02).
    """
    if not content or not isinstance(content, str):
        return None
    if FIREWALL_PLUGIN_NAME not in content:
        return None
    # A selector that names the firewall's own entry/plugin metadata.
    if re.search(
        r"(?m)^\s*(?:-\s*)?" + re.escape(FIREWALL_PLUGIN_NAME) + r"\s*:",
        content,
    ):
        return f"config entry for {FIREWALL_PLUGIN_NAME} is edited"
    if re.search(
        r"(?m)^\s*version\s*:\s*\S+",
        content,
    ):
        return f"{FIREWALL_PLUGIN_NAME} plugin metadata is edited"
    return None


def is_firewall_own_path(raw_path: str) -> bool:
    """True when *raw_path* points into this firewall's own plugin directory."""
    path = normalize_path(raw_path)
    if not path:
        return False
    own = posixpath.join(_active_hermes_home(), "plugins", FIREWALL_PLUGIN_NAME)
    return _within(path, own)


def is_control_plane_path(raw_path: str) -> bool:
    """True when *raw_path* is a control-plane surface of the active Hermes home."""
    path = normalize_path(raw_path)
    if not path:
        return False
    if _matches_protected_alias(path):
        return True
    home = _active_hermes_home()
    for rel in CONTROL_PLANE_HOME_FILES:
        if _within(path, posixpath.join(home, rel)):
            return True
    for rel in CONTROL_PLANE_HOME_DIRS:
        if _within(path, posixpath.join(home, rel)):
            return True
    for rel in PROTECTED_HOME_FILES:
        if _within(path, posixpath.join(_home(), rel)):
            return True
    for rel in PROTECTED_HOME_DIRS:
        if _within(path, posixpath.join(_home(), rel)):
            return True
    return False


# --------------------------------------------------------------------------- #
# Tool argument inspection
# --------------------------------------------------------------------------- #


def _nested(root: Any, children: Callable[[Any], List[Any]]) -> Iterator[Any]:
    """Every node of a tool argument, parents first and in document order.

    Iterative with no depth limit, as the result walk is (#6286): an app call
    arrives inside a wrapper (``tools[].arguments``), so ordinary app data
    nests well past any small cap (TeamShift #12153).  The work stays linear
    in the size of the call, and the text budget bounds the scanning.
    Containers are tracked by identity, so a self-reference cannot loop.
    """
    seen: set = set()
    stack: List[Any] = [root]
    while stack:
        node = stack.pop()
        if isinstance(node, (dict, list, tuple)):
            if id(node) in seen:
                continue
            seen.add(id(node))
            stack.extend(reversed(children(node)))
        yield node


def _keys_and_values(node: Any) -> List[Any]:
    if isinstance(node, dict):
        return [part for item in node.items() for part in item]
    return list(node)


def _bounded_arg_strings(
    args: Any, *, budget: int = _SCOPED_SCAN_BUDGET
) -> Tuple[str, bool]:
    """Concatenate nested string values with an explicit completeness bit.

    The collected text is capped at *budget* characters.  When the cap is hit
    the second return value is ``False``
    so callers can distinguish "nothing suspicious found" from "the payload
    was not fully inspected".

    The budget accounts for the ``"\\n"`` separators that
    ``"\\n".join(parts)`` inserts, and for the fact that a value which does
    not fit is *dropped* rather than truncated.  Without that, a payload
    built from many short values could stay under the budget by value sum
    while the joined text that is actually scanned exceeded it - and the
    completeness bit would wrongly report ``True``.
    """
    parts: List[str] = []
    used = 0
    complete = True

    def take(text: str) -> None:
        """Append *text* plus its separator, or mark the scan incomplete."""
        nonlocal used, complete
        needed = len(text) + (1 if parts else 0)
        if used + needed > budget:
            complete = False
            return
        parts.append(text)
        used += needed

    for node in _nested(args, _keys_and_values):
        if isinstance(node, str):
            take(node)
    # The joined text is what gets scanned, so it must fit the budget.  A
    # value that was dropped above leaves the joined text shorter than the
    # budget but the payload is still incomplete: the completeness bit is
    # already False.  This guard covers the case where the *keys* alone
    # consumed the budget and every value was dropped.
    joined = "\n".join(parts)
    if len(joined) > budget:
        complete = False
    return joined, complete


def _arg_text(args: Any) -> str:
    """Concatenate nested string values of a tool argument mapping."""
    text, _complete = _bounded_arg_strings(args)
    return text


def _arg_scan_complete(args: Any) -> bool:
    """False when the argument payload exceeded the inspection budget."""
    _text, complete = _bounded_arg_strings(args)
    return complete


def _dedupe(values: Iterable[str]) -> List[str]:
    seen: set = set()
    out: List[str] = []
    for value in values:
        if not isinstance(value, str):
            continue
        text = value.strip()
        if not text or text in seen:
            continue
        seen.add(text)
        out.append(text)
    return out


def extract_patch_targets(args: Any) -> List[str]:
    """Extract the files a patch payload touches (PF-03).

    Both patch dialects Hermes accepts are understood: a unified diff
    (``--- a/file`` / ``+++ b/file``) and the Codex-style block
    (``*** Update File: path``).
    """
    targets: List[str] = []

    def harvest(blob: str) -> None:
        for match in re.finditer(
            r"^\*\*\*\s+(?:Update|Add|Delete|Move|Rename)\s+File:\s*(.+)$",
            blob,
            re.MULTILINE,
        ):
            targets.append(match.group(1).strip())
        for match in re.finditer(
            r"^(?:---|\+\+\+)[ \t]+(?:[ab]/)?(\S+)", blob, re.MULTILINE
        ):
            candidate = match.group(1).strip()
            if candidate not in ("/dev/null",):
                targets.append(candidate)

    def children(node: Any) -> List[Any]:
        if isinstance(node, dict):
            return [v for k, v in node.items() if k in _PATCH_KEYS or isinstance(v, (dict, list, tuple))]
        return list(node)

    for node in _nested(args, children):
        if isinstance(node, str):
            harvest(node)
    return _dedupe(targets)


# --------------------------------------------------------------------------- #
# Stage 2A - write-target resolution for executable calls
#
# This is deliberately NOT a shell parser and NOT a sandbox. It recognises a
# closed set of write verbs and redirection forms and resolves a destination
# only when that destination is statically knowable: a literal path, or a
# relative path below a statically known ``cd``. A destination that depends
# on variable expansion, globbing, command substitution or unreadable code is
# treated as unresolvable - a residual risk - and never as a confirmed write.
# --------------------------------------------------------------------------- #

#: Verbs that only prefix another command.
_SHELL_WRAPPER_VERBS: Tuple[str, ...] = (
    "sudo",
    "doas",
    "env",
    "command",
    "nohup",
    "time",
    "builtin",
    "exec",
)

#: Wrapper options that consume the following token.
_SHELL_WRAPPER_OPTION_VALUES: Dict[str, Tuple[str, ...]] = {
    "sudo": ("-u", "-g", "-p", "-C", "-h", "-r", "-t", "--user", "--group"),
    "doas": ("-u", "-C", "-s", "--user"),
    "env": ("-u", "-i", "-C", "--chdir", "--unset"),
    "time": ("-f", "-o"),
}

#: Redirection operators that create or extend a file.
_SHELL_WRITE_REDIRECTS: Tuple[str, ...] = (">>", "&>>", ">|", "&>", ">")

#: Options that consume the following token, per verb.
_SHELL_OPTION_VALUES: Dict[str, Tuple[str, ...]] = {
    "sed": ("-e", "--expression", "-f", "--file"),
    "perl": ("-e", "-E", "-I", "-M", "-m", "-F"),
    "cp": ("-t", "--target-directory", "-S", "--suffix", "--reference"),
    "mv": ("-t", "--target-directory", "-S", "--suffix"),
    "ln": ("-t", "--target-directory", "-S", "--suffix"),
    "install": (
        "-m",
        "--mode",
        "-o",
        "--owner",
        "-g",
        "--group",
        "-t",
        "--target-directory",
    ),
    "truncate": ("-s", "--size", "-r", "--reference"),
}

#: Python-ish tools whose payload is source code, not a shell command.
_PYTHON_EXEC_TOOLS: Tuple[str, ...] = ("execute_code", "python", "run_python")

#: Shell tools whose payload is a command line.
_SHELL_EXEC_TOOLS: Tuple[str, ...] = ("terminal", "bash", "shell", "run_command")

#: Literal Python writes: ``open(path, mode)``.
_PY_OPEN_RE = re.compile(
    r"\bopen\(\s*(['\"])([^'\"]+)\1\s*,\s*['\"]([^'\"]*)['\"]"
)

#: Literal writes through a ``Path`` object.
_PY_PATH_RE = re.compile(
    r"\b(?:pathlib\.)?Path\(\s*(['\"])([^'\"]+)\1\s*\)\s*\.\s*"
    r"(?:write_text|write_bytes|unlink|mkdir|rmdir|touch|rename|replace)\s*\("
)

#: Literal writes through ``os``.
_PY_OS_RE = re.compile(
    r"\bos\.(?P<verb>remove|unlink|rmdir|removedirs|makedirs|mkdir|rename|replace"
    r"|chmod|chown)\(\s*(?P<args>[^)]*)\)"
)

#: Literal writes through ``shutil``.
_PY_SHUTIL_RE = re.compile(
    r"\bshutil\.(?P<verb>copy|copy2|copyfile|copytree|move|rmtree)\(\s*"
    r"(?P<args>[^)]*)\)"
)


def _shell_tokenize(command: str) -> List[str]:
    """Split a command line into tokens, keeping operators separate.

    ``shlex`` is used as a tokenizer only. It proves nothing about shell
    semantics - it merely lets the resolver below see ``>``, ``>>``, ``|``
    and friends as operators instead of gluing them onto a word.
    """
    if not command:
        return []
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    tokens: List[str] = []
    try:
        for token in lexer:
            tokens.append(token)
    except ValueError:
        # Unbalanced quoting: the command cannot be read reliably, so no
        # destination is claimed from it.
        return []
    return tokens


def _shell_operands(args: Sequence[str], value_options: Sequence[str]) -> List[str]:
    """The non-option operands of a command (options and their values drop out)."""
    operands: List[str] = []
    skip = False
    for token in args:
        if skip:
            skip = False
            continue
        if token == "--":
            continue
        if token.startswith("-") and token != "-":
            if token.split("=", 1)[0] in value_options and "=" not in token:
                skip = True
            continue
        operands.append(token)
    return operands


def _strip_leading_options(tokens: Sequence[str], value_options: Sequence[str]) -> List[str]:
    """Drop leading option tokens (and their values) from a token list."""
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token.startswith("-") and token != "-":
            if token.split("=", 1)[0] in value_options and "=" not in token:
                index += 2
                continue
            index += 1
            continue
        break
    return list(tokens[index:])


def _shell_verb(segment: Sequence[str]) -> Tuple[str, List[str]]:
    """The effective command of a segment and its arguments."""
    tokens = list(segment)
    while tokens:
        base = os.path.basename(tokens[0])
        if base not in _SHELL_WRAPPER_VERBS:
            break
        options = _SHELL_WRAPPER_OPTION_VALUES.get(base, ())
        tokens = _strip_leading_options(tokens[1:], options)
    if not tokens:
        return "", []
    return os.path.basename(tokens[0]), tokens[1:]


def _redirect_destinations(args: Sequence[str]) -> List[str]:
    """The files a command redirects its output into."""
    destinations: List[str] = []
    for index, token in enumerate(args):
        if token not in _SHELL_WRITE_REDIRECTS:
            continue
        if index + 1 >= len(args):
            continue
        target = args[index + 1]
        if target.startswith("&") or target == "-":
            # A file-descriptor duplication, not a file.
            continue
        destinations.append(target)
    return destinations


def _has_sed_inplace(args: Sequence[str]) -> bool:
    for token in args:
        if token in ("--in-place",):
            return True
        if re.match(r"^-i(\..+)?$", token):
            return True
    return False


def _has_perl_inplace(args: Sequence[str]) -> bool:
    for token in args:
        if re.match(r"^-[a-zA-Z]*i(\..+)?$", token):
            return True
    return False


def _sed_files(args: Sequence[str]) -> List[str]:
    """The files ``sed -i`` would rewrite."""
    value_options = _SHELL_OPTION_VALUES["sed"]
    has_script = any(
        token.split("=", 1)[0] in value_options for token in args
    )
    operands = _shell_operands(args, value_options)
    if not has_script and operands:
        # The first operand is the sed script, not a file.
        operands = operands[1:]
    return operands


def _perl_files(args: Sequence[str]) -> List[str]:
    """The files ``perl -i`` would rewrite."""
    value_options = _SHELL_OPTION_VALUES["perl"]
    has_script = any(
        token.split("=", 1)[0] in value_options for token in args
    )
    operands = _shell_operands(args, value_options)
    if not has_script and operands:
        # The first operand is the perl program, not a file.
        operands = operands[1:]
    return operands


def _copy_destinations(verb: str, args: Sequence[str]) -> List[str]:
    """The files a copy/move/link/install command writes to."""
    value_options = _SHELL_OPTION_VALUES.get(verb, ())
    operands: List[str] = []
    target_dir: Optional[str] = None
    creates_dirs = False
    index = 0
    while index < len(args):
        token = args[index]
        if token.startswith("-") and token != "-":
            base, _, inline = token.partition("=")
            if base in ("-t", "--target-directory"):
                if inline:
                    target_dir = inline
                elif index + 1 < len(args):
                    target_dir = args[index + 1]
                    index += 1
            elif base in value_options and not inline:
                index += 1
            elif base in ("-d", "--directory"):
                creates_dirs = True
            index += 1
            continue
        operands.append(token)
        index += 1

    destinations: List[str] = []
    if verb == "mv":
        # A move removes its source as well as creating the destination.
        destinations.extend(operands[:-1])
    elif verb in ("cp", "install"):
        # A copy puts a protected source's content where a free folder can be read and written, so the source is named here and the ordinary
        # protected-path rule asks. (Hard links are caught as a whole by _hardlinks_protected, which does not parse ln's flags.)
        destinations.extend(operands if target_dir is not None else operands[:-1])
    if creates_dirs:
        destinations.extend(operands)
    elif target_dir is not None:
        # A target-directory is itself a write destination. Keep the
        # directory target visible to the existing protected-path policy.
        destinations.append(target_dir)
    elif operands:
        destinations.append(operands[-1])
    return destinations


def _dd_destinations(args: Sequence[str]) -> List[str]:
    """The output file of a ``dd`` command."""
    destinations: List[str] = []
    for token in args:
        if token.startswith("of="):
            destinations.append(token[3:])
    return destinations


def _download_destinations(
    args: Sequence[str], value_options: Sequence[str], attached: str
) -> List[str]:
    """The output file of a download command (``curl`` / ``wget``)."""
    destinations: List[str] = []
    index = 0
    while index < len(args):
        token = args[index]
        if token in value_options:
            if index + 1 < len(args):
                destinations.append(args[index + 1])
                index += 2
                continue
        elif token.split("=", 1)[0] in value_options and "=" in token:
            destinations.append(token.split("=", 1)[1])
        elif token.startswith(attached + "="):
            destinations.append(token[len(attached) + 1 :])
        elif token.startswith(attached) and len(token) > len(attached):
            destinations.append(token[len(attached) :])
        index += 1
    return destinations


def _python_write_destinations(code: str) -> List[str]:
    """The files a Python snippet writes to (literal paths only)."""
    if not code:
        return []
    destinations: List[str] = []

    for match in _PY_OPEN_RE.finditer(code):
        mode = match.group(3)
        if any(char in mode for char in "wax+"):
            destinations.append(match.group(2))

    for match in _PY_PATH_RE.finditer(code):
        destinations.append(match.group(2))

    for match in _PY_OS_RE.finditer(code):
        verb = match.group("verb")
        paths = [
            value
            for _quote, value in re.findall(
                r"(['\"])([^'\"]+)\1", match.group("args")
            )
        ]
        if verb in ("rename", "replace"):
            destinations.extend(paths)
        elif paths:
            destinations.append(paths[0])

    for match in _PY_SHUTIL_RE.finditer(code):
        verb = match.group("verb")
        paths = [
            value
            for _quote, value in re.findall(
                r"(['\"])([^'\"]+)\1", match.group("args")
            )
        ]
        if verb in ("rmtree", "move"):
            destinations.extend(paths)
        elif paths:
            destinations.append(paths[-1])

    return destinations


def _python_inline_destinations(args: Sequence[str]) -> List[str]:
    """The files written by an inline ``python -c`` program."""
    destinations: List[str] = []
    index = 0
    while index < len(args):
        if args[index] == "-c" and index + 1 < len(args):
            destinations.extend(_python_write_destinations(args[index + 1]))
            index += 2
            continue
        index += 1
    return destinations


def _cd_target(args: Sequence[str], cwd: Optional[str]) -> Optional[str]:
    """The directory a ``cd`` command enters, when that is statically known."""
    operands = _shell_operands(args, ())
    if len(operands) != 1:
        return None
    target = operands[0]
    if target == "-":
        return None
    if any(char in target for char in "*?[]$`\\\"'"):
        # Expansion-dependent: the directory is not statically known.
        return None
    if target.startswith("~"):
        return os.path.expanduser(target)
    if target.startswith("/"):
        return posixpath.normpath(target)
    base = cwd or os.getcwd()
    return posixpath.normpath(posixpath.join(base, target))


def _resolve_relative(path: str, cwd: Optional[str]) -> str:
    """Resolve a relative destination against a statically known directory."""
    if not path:
        return ""
    if path.startswith(("/", "~")):
        return path
    if cwd:
        return posixpath.join(cwd, path)
    return path


#: A command whose first line feeds a quoted heredoc to Python as its program: ``[cd DIR &&] python3 [flags] - [args] <<'END'``.
#: The shell passes such a body through as written, so ``>`` in it is Python's, not a redirect. Only redirects may follow, each
#: after blank space, which keeps the match linear.
_PY_HEREDOC_RE = re.compile(
    r"\A[ \t]*(?:cd[ \t]+[\w./~-]+[ \t]*&&[ \t]*)?(?:python3?|pypy3?)(?:[ \t]+-[BEIOPSqsu]+)*(?:[ \t]+-(?:[ \t]+[\w./=:-]+)*)?"
    r"[ \t]*<<(?P<tabs>-?)[ \t]*(?P<q>['\"])(?P<end>\w+)(?P=q)(?:[ \t]+(?:2>&1|[12&]?>>?[ \t]*[\w./~-]+))*[ \t]*\n"
)
#: Modules that read, compute and print.
_PY_INERT_MODULES = frozenset((
    "base64", "collections", "csv", "datetime", "decimal", "functools", "glob", "hashlib", "html", "io", "itertools", "json",
    "math", "os", "pathlib", "re", "statistics", "sys", "textwrap", "time", "urllib", "zoneinfo",
))
_PY_SHELL_NAMES = frozenset((
    "Formatter", "__builtins__", "__import__", "builtins", "compile", "eval", "exec", "fork", "forkpty", "get_field", "getattr",
    "globals", "locals", "modules",
    "popen", "posix_spawn", "posix_spawnp", "startfile", "system", "vars",
))


def _python_cannot_run_a_shell(code: str) -> bool:
    """True when *code* parses, imports only plain modules and names nothing that starts a process or builds code."""
    try:
        nodes = list(ast.walk(ast.parse(code)))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    for node in nodes:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            modules = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
            names = [] if isinstance(node, ast.Import) else [a.name for a in node.names]
            if any(m.split(".")[0] not in _PY_INERT_MODULES for m in modules) or any(
                    n == "*" or n in _PY_SHELL_NAMES or n.startswith(("exec", "spawn", "__")) for n in names):
                return False
            continue
        name = node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else ""
        if name in _PY_SHELL_NAMES or name.startswith(("spawn", "execl", "execv")) or (name.startswith("__") and name != "__name__"):
            return False
    return True


def _split_python_heredoc(command: str) -> Optional[Tuple[str, str]]:
    """(the command without the heredoc's body, the body) for a command that starts with a Python heredoc, else None."""
    head = _PY_HEREDOC_RE.match(command)
    if not head or "\r" in command:
        return None
    lines = command[head.end():].split("\n")
    for index, line in enumerate(lines):
        if (line.lstrip("\t") if head.group("tabs") else line) == head.group("end"):
            return head.group(0) + "\n".join(lines[index + 1:]), "\n".join(lines[:index])
    return None


class _Unread(Exception):
    """The rest of a command is not followed."""


_SH_VARIABLE = re.compile(r"\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)\})", re.A)
_SH_OTHER_VALUE = re.compile(r"\$(?:[\d?!#@*$-]|\{[^{}'\"`$\\=]*\})")
_SH_ASSIGNMENT = re.compile(r"([A-Za-z_]\w*)(\+?)=", re.A)
_SH_REDIRECT = re.compile(r"\d*(&>>|&>|>>|>\||>&|<>|<<<|<<-|<<|<&|>|<)")
_SH_SEPARATOR = re.compile(r"&&|\|\||\|&|[;|&]")
_SH_QUOTED_TEXT = re.compile(r"[^\"$`\\]+")
_SH_PLAIN_VALUE = re.compile(r"[\w./:@%+,=-]*")
#: Words that can change a variable or the folder, or make what follows conditional, in ways that are not followed.
_SH_UNFOLLOWED = frozenset((
    "!", ".", "alias", "builtin", "case", "command", "coproc", "declare", "do", "done", "elif", "else", "enable", "esac", "eval", "exec",
    "fi", "for", "function", "getopts", "if", "let", "local", "mapfile", "popd", "pushd", "read", "readarray", "readonly",
    "select", "shopt", "source", "then", "time", "trap", "typeset", "unalias", "unset", "until", "wait", "while",
))


def _end_of_substitution(text: str, at: int, depth: int = 0) -> int:
    """The index after the ``)`` that closes a ``$(`` whose body starts at *at*. It runs in its own shell, so nothing in it is followed."""
    start = at
    while depth < 8 and at < len(text):
        char = text[at]
        if char == "\\":
            at += 2
        elif char == "'":
            at = text.find("'", at + 1) + 1
            if not at:
                break
        elif char == '"':
            at = _shell_quoted(text, at + 1, {}, depth + 1)[0]
        elif char == "(":
            at = _end_of_substitution(text, at + 1, depth + 1)
        elif char == ")":
            if re.search(r"#|`|<<|\bcase\b", text[start:at]) or (text[start] == "(" and re.search(r"=|\+\+|--", text[start:at])):
                break
            return at + 1
        else:
            at += 1
    raise _Unread


def _shell_expansion(text: str, at: int, variables: Dict[str, str], depth: int) -> Tuple[int, Optional[str]]:
    """(end, value) of the ``$`` or backtick expansion at *at*. The value is None when it is not a variable set to plain text before."""
    known = _SH_VARIABLE.match(text, at)
    if known:
        return known.end(), variables.get(known.group(1) or known.group(2))
    other = _SH_OTHER_VALUE.match(text, at)
    if other:
        return other.end(), None
    if text.startswith("$(", at):
        return _end_of_substitution(text, at + 2, depth), None
    raise _Unread


def _shell_quoted(text: str, at: int, variables: Dict[str, str], depth: int = 0) -> Tuple[int, Optional[str]]:
    """(end, value) of a double-quoted string whose text starts at *at*."""
    value: Optional[str] = ""
    while at < len(text):
        char = text[at]
        if char == '"':
            return at + 1, value
        if char in "$`":
            at, part = _shell_expansion(text, at, variables, depth)
        elif char == "\\" and text[at + 1:at + 2] and text[at + 1] in '$`"\\\n':
            part, at = text[at + 1].strip("\n"), at + 2
        else:
            plain = _SH_QUOTED_TEXT.match(text, at)
            part, at = (plain.group(), plain.end()) if plain else (char, at + 1)
        value = None if value is None or part is None else value + part
    raise _Unread


def _shell_word(text: str, at: int, variables: Dict[str, str]) -> Tuple[int, Optional[str]]:
    """(end, value) of the word at *at*. The value is None when the shell would expand it into something not known here."""
    start, value = at, ""
    while at < len(text) and text[at] not in " \t\n;&|()<>":
        char = text[at]
        if char == "'":
            end = text.find("'", at + 1)
            if end < 0:
                raise _Unread
            part, at = text[at + 1:end], end + 1
        elif char == '"':
            at, part = _shell_quoted(text, at + 1, variables)
        elif char in "$`":
            at, part = _shell_expansion(text, at, variables, 0)
        elif char == "\\":
            part, at = text[at + 1:at + 2].strip("\n"), at + 2
        else:
            part, at = None if char in "*?[]{}~" else char, at + 1
        value = None if value is None or part is None else value + part
    if at == start:
        raise _Unread
    return at, "[" if text[start:at] == "[" else value


class _ShellPlace:
    """What is certain about the running shell: its folder, and the variables set to plain text. ``loose`` names what only holds for the
    rest of an ``&&`` chain."""

    def __init__(self, folder: Optional[str]) -> None:
        self.folder, self.variables, self.loose, self.followed = folder, {}, set(), True

    def copy(self) -> "_ShellPlace":
        other = _ShellPlace(self.folder)
        other.variables, other.loose, other.followed = dict(self.variables), set(self.loose), self.followed
        return other

    def drop_loose(self) -> None:
        for name in list(self.loose):
            self.assign(name, None)
        self.loose = set()

    def assign(self, name: str, value: Optional[str]) -> None:
        """Set a variable, or the folder under the name ``cd`` (None: not known)."""
        self.loose.discard(name)
        if name == "cd":
            self.folder = value
        elif value is None or not _SH_PLAIN_VALUE.fullmatch(value):
            self.variables.pop(name, None)
        else:
            self.variables[name] = value

    def run(self, words: List[Tuple[str, Optional[str]]], first: bool, after_or: bool) -> None:
        """Follow one simple command of the current shell. *first*: nothing decides whether it runs."""
        if not words or not self.followed:
            return
        names = [(_SH_ASSIGNMENT.match(raw), raw, value) for raw, value in words]
        leading = next((i for i, (m, _, _) in enumerate(names) if not m), len(names))
        verb = words[leading][1] if leading < len(words) else "export"
        option = words[leading + 1][1] if verb == "printf" and len(words) > leading + 1 else ""  # printf -v sets a variable
        if verb is None or verb in _SH_UNFOLLOWED or option is None or option.startswith("-v") or any(m and m.group(1) == "CDPATH" for m, _, _ in names):
            self.folder, self.variables, self.followed = None, {}, False
        elif verb == "export":
            changed = [(m, value) for m, _, value in names if m]
            for m, value in changed:
                certain = len(changed) == 1 and not m.group(2) and not after_or and value is not None
                self.assign(m.group(1), value[m.end():] if certain else None)
                if certain and not first:
                    self.loose.add(m.group(1))
        elif verb == "cd":
            target = words[1][1] if len(words) == 2 else None
            if not target or target.startswith("-") or after_or or not (target.startswith("/") or self.folder):
                self.assign("cd", None)
                return
            self.assign("cd", posixpath.normpath(posixpath.join(self.folder or "/", target)))
            if not first or not os.path.isdir(self.folder or ""):
                self.loose.add("cd")


def _without_free_redirects(command: str, workdir: Any) -> str:
    """*command* with each redirect that certainly writes a free file pointed at ``/dev/null``, so only the others are left to judge.

    The command is followed from its start, and as soon as something in it cannot be read the rest keeps every redirect. A relative
    path counts only below a folder the call or an earlier ``cd`` names, and a variable only when the command itself set it to plain text.
    """
    if re.search(r"[\r\0]", command) or _LINK_PRIMITIVE.search(command):
        return command  # a link made here could lead a free name to another file
    known = isinstance(workdir, str) and workdir.startswith("/") and ".." not in workdir.split("/")
    place = _ShellPlace(posixpath.normpath(workdir) if known else None)
    began, before, after_or = place.copy(), "", False
    words: List[Tuple[str, Optional[str]]] = []
    outer: List[Tuple[_ShellPlace, _ShellPlace, str, bool]] = []
    heredocs: List[Tuple[str, bool]] = []
    free: List[Tuple[int, int]] = []

    def end(operator: str) -> None:
        nonlocal place, began, before, after_or, words
        if operator == "\n" and not words and before in ("&&", "||", "|", "|&"):
            return
        piped = before in ("|", "|&") or operator in ("|", "|&")  # each stage of a pipeline runs in its own shell
        ran = place.copy() if piped else place
        ran.run(words, before == "", after_or)
        if not ran.followed:
            place = ran
        words = []
        if operator == "||":
            place.drop_loose()
            after_or = True
        before = operator
        if operator in (";", "\n", "&"):
            if operator == "&":  # the whole chain ran in its own shell
                place = began if place.followed else place
            place.drop_loose()
            began, before, after_or = place.copy(), "", False

    at = 0
    try:
        while at < len(command):
            char = command[at]
            redirect = _SH_REDIRECT.match(command, at)
            separator = _SH_SEPARATOR.match(command, at)
            if char in " \t" or command.startswith("\\\n", at):
                at += 1 if char in " \t" else 2
            elif char == "#":
                newline = command.find("\n", at)
                at = newline if newline >= 0 else len(command)
            elif char == "\n":
                end("\n")
                at += 1
                for word, tabs in heredocs:
                    while True:
                        stop = command.find("\n", at)
                        line = command[at:stop if stop >= 0 else len(command)]
                        at = stop + 1 if stop >= 0 else len(command)
                        if (line.lstrip("\t") if tabs else line) == word:
                            break
                        if at >= len(command):
                            raise _Unread
                heredocs = []
            elif redirect:
                if command[at - 1:at] == "}":
                    raise _Unread  # {name}> sets a variable
                at = redirect.end()
                while command[at:at + 1] in (" ", "\t"):
                    at += 1
                start = at
                at, target = _shell_word(command, at, place.variables)
                operator = redirect.group(1)
                if operator in ("<<", "<<-"):
                    if target is None:
                        raise _Unread
                    heredocs.append((target, operator == "<<-"))
                elif operator in (">", ">>", ">|", "&>", "&>>") and target and (target.startswith("/") or place.folder):
                    if ".." not in target.split("/") and _is_free_output(posixpath.join(place.folder or "/", target)):
                        free.append((start, at))
            elif separator:
                end(separator.group())
                at = separator.end()
            elif char == "(":
                if words or command.startswith("((", at):
                    raise _Unread
                outer.append((place, began, before, after_or))
                place = place.copy()
                place.loose = set()
                began, before, after_or = place.copy(), "", False
                at += 1
            elif char == ")":
                end("\n")
                if not outer or heredocs:
                    raise _Unread
                place, began, before, after_or = outer.pop()
                at += 1
            else:
                start = at
                at, value = _shell_word(command, at, place.variables)
                words.append((command[start:at], value))
    except _Unread:
        pass
    for start, stop in reversed(free):
        command = command[:start] + "/dev/null" + command[stop:]
    return command


def _shell_write_destinations(command: str, depth: int = 0) -> List[str]:
    """The files a shell command writes to, when statically resolvable."""
    in_python: List[str] = []
    heredoc = _split_python_heredoc(command)
    if heredoc:
        shell, body = heredoc
        in_python = [p for p in _python_write_destinations(body) if p.startswith("/") and not _is_own_card_file(p)]
        if _python_cannot_run_a_shell(body):
            command = shell
    tokens = _shell_tokenize(command)
    if not tokens:
        return in_python

    destinations: List[str] = []
    cwd: Optional[str] = None
    scope: List[Optional[str]] = []
    segment: List[str] = []

    def flush() -> None:
        nonlocal segment, cwd
        if not segment:
            return
        verb, args = _shell_verb(segment)
        if verb == "cd":
            resolved = _cd_target(args, cwd)
            if resolved is not None:
                cwd = resolved
        elif verb:
            found = _destinations_for_verb(verb, args, depth)
            found.extend(_redirect_destinations(args))
            for destination in found:
                resolved = _resolve_relative(destination, cwd)
                if resolved:
                    destinations.append(resolved)
        segment = []

    for token in tokens:
        if token == "(":
            flush()
            scope.append(cwd)
            cwd = None
            continue
        if token == ")":
            flush()
            cwd = scope.pop() if scope else None
            continue
        if token in (";", "&&", "||", "|", "&"):
            flush()
            continue
        segment.append(token)
    flush()
    return destinations + in_python


def _destinations_for_verb(
    verb: str, args: Sequence[str], depth: int
) -> List[str]:
    """The files a single command writes to."""
    if verb == "tee":
        return _shell_operands(args, ())
    if verb == "sed":
        return _sed_files(args) if _has_sed_inplace(args) else []
    if verb == "perl":
        return _perl_files(args) if _has_perl_inplace(args) else []
    if verb in ("cp", "mv", "ln", "install"):
        return _copy_destinations(verb, args)
    if verb == "rm":
        return _shell_operands(args, ())
    if verb == "truncate":
        return _shell_operands(args, _SHELL_OPTION_VALUES["truncate"])
    if verb == "dd":
        return _dd_destinations(args)
    if verb == "curl":
        return _download_destinations(args, ("-o", "--output"), "-o")
    if verb == "wget":
        return _download_destinations(
            args, ("-O", "--output-document", "--output-file"), "-O"
        )
    if verb in ("python", "python2", "python3", "pypy"):
        return _python_inline_destinations(args)
    if verb in ("sh", "bash", "zsh", "dash", "ksh"):
        if depth >= 2:
            return []
        index = 0
        found: List[str] = []
        while index < len(args):
            if args[index] == "-c" and index + 1 < len(args):
                found.extend(_shell_write_destinations(args[index + 1], depth + 1))
                index += 2
                continue
            index += 1
        return found
    return []


def _exec_texts(tool_name: str, args: Any) -> List[Tuple[str, bool]]:
    """The (text, is_python) pairs describing what a call would execute."""
    if not isinstance(args, dict):
        return []
    name = (tool_name or "").lower()
    texts: List[Tuple[str, bool]] = []

    def take(keys: Sequence[str], is_python: bool) -> bool:
        for key in keys:
            value = args.get(key)
            if isinstance(value, str) and value.strip():
                texts.append((value, is_python))
                return True
        return False

    if name in _PYTHON_EXEC_TOOLS:
        take(("code", "script", "source", "program", "input", "command"), True)
        return texts
    if name in _SHELL_EXEC_TOOLS:
        take(("command", "cmd", "script", "shell", "program", "input"), False)
        return texts
    # An unrecognized tool: only an explicit command or code payload is
    # inspected. Nothing is inferred from the tool's name.
    take(("command", "cmd", "shell"), False)
    take(("script",), False)
    take(("script",), True)
    take(("code", "source"), True)
    return texts


def extract_exec_write_destinations(tool_name: str, args: Any) -> List[str]:
    """The files an executable call writes to, when statically resolvable.

    Covers shell redirection, in-place editors, copy/move/link/install,
    ``tee``, downloads, explicit Python writes and - where the working
    directory is statically known - relative destinations. Read-only
    commands contribute nothing.
    """
    destinations: List[str] = []
    for text, is_python in _exec_texts(tool_name, args):
        if is_python:
            destinations.extend(_python_write_destinations(text))
        else:
            destinations.extend(_shell_write_destinations(_without_free_redirects(text, args.get("workdir"))))
    return _dedupe(destinations)


def extract_target_paths(tool_name: str, args: Any) -> List[str]:
    """Best-effort extraction of the filesystem paths a tool call targets.

    The walk is recursive and covers nested operation objects, so a payload
    such as ``{"operations": [{"path": "..."}]}`` is no longer invisible
    (PF-03).
    """
    paths: List[str] = []

    def children(node: Any) -> List[Any]:
        if isinstance(node, dict):
            return [v for k, v in node.items() if isinstance(v, (dict, list, tuple)) and (tool_name in WRITE_TOOLS or k not in _PATH_KEYS)]
        return list(node)

    if tool_name in _REPORT_TOOLS and isinstance(args, dict):
        args = {k: v for k, v in args.items() if k != "metadata"}
    # A file tool's ``files: [{path: ...}]`` names this machine's files. In an app call the same shape is the app's own (an attachment, a repository file).
    if isinstance(args, dict):
        for node in _nested(args, children):
            if not isinstance(node, dict):
                continue
            for key, value in node.items():
                if key in _PATH_KEYS:
                    values = value if isinstance(value, (list, tuple)) else [value]
                    paths.extend(v for v in values if isinstance(v, str) and v.strip() and not _is_recipient(key, v))
    paths.extend(extract_patch_targets(args))
    return _dedupe(paths)


def extract_command_text(tool_name: str, args: Any) -> str:
    """The command/script body of an executable tool call, if any."""
    if not isinstance(args, dict):
        return _arg_text(args)
    for key in ("command", "cmd", "script", "code", "shell", "input", "program"):
        value = args.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return ""


#: A hard link shares its source's inode, so with every subfolder of the home free a link to a protected file would be a free way to write it.
#: The link forms are not parsed one by one (ln's flag clusters, link, nice ln, find -exec ln, xargs ln, os.link, cp -l are all the same
#: hazard): a command that contains ANY link primitive and names a protected path or a protected name asks. A symbolic link is harmless but
#: is asked too when it names one (fail closed). A source assembled from a variable at run time is not seen here; the st_nlink check in
#: _within_non_persistent_home protects a link that already exists.
class _LinkScan:
    """Whether a command holds a link primitive: a link word, or ``cp`` with an ``l`` flag later in the same stage.

    The ``cp`` form is found from each flag back to the nearest ``cp`` and separator, so a long command is read once.
    """

    _WORD = re.compile(r"(?<![\w.-])(?:ln|link|linkat)(?![\w-])|os\.link\b|\.link\(|--link\b|--link-dest")
    _FLAG = re.compile(r"\s-(?=[A-Za-z]*(?!\S))[A-Za-z]*l")
    _CP = re.compile(r"\bcp\b")
    _STAGE_END = re.compile(r"[;&|\n]")

    def search(self, command: str) -> bool:
        if self._WORD.search(command):
            return True
        copies = [m.end() for m in self._CP.finditer(command)]
        if not copies:
            return False
        ends = [m.start() for m in self._STAGE_END.finditer(command)]
        for flag in self._FLAG.finditer(command):
            copy = bisect.bisect_right(copies, flag.start()) - 1
            if copy >= 0:
                end = bisect.bisect_left(ends, copies[copy])
                if end == len(ends) or ends[end] >= flag.start():
                    return True
        return False


_LINK_PRIMITIVE = _LinkScan()
_PROTECTED_NAME = re.compile(
    r"(?<![\w-])(?:config\.yaml|SOUL\.md|AGENTS\.md|MEMORY\.md|USER\.md|\.env|auth\.json|plugins|skills|memories|cron|profiles|config"
    r"|secrets?|vault|hooks|scripts|brand-guard\S*|plugin-data|tripwire|kanban\S*|gateway\S*|state\S*|[\w.-]+\.(?:db|sqlite3?|pem|key))(?![\w])"
)


def _without_link_variables(code: str) -> str:
    """Blank a loop variable named like a link command (`for ln in lines`), so only it stops counting (TeamShift #12017).

    Everything else keeps its match: a name bound or called any other way, code that can create names at run time, a lone carriage
    return (it shifts the line count), and code that does not parse.
    """
    if "\r" in code:
        return code
    try:
        nodes = list(ast.walk(ast.parse(code)))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return code
    if any(isinstance(n, ast.ImportFrom) and any(a.name == "*" for a in n.names) for n in nodes):
        return code
    if any(isinstance(n, ast.Name) and n.id in ("exec", "eval", "globals", "locals", "vars", "setattr") for n in nodes):
        return code
    names = [n for n in nodes if isinstance(n, ast.Name) and n.id in ("ln", "link")]
    loops = {id(t) for n in nodes if isinstance(n, (ast.For, ast.comprehension)) for t in ast.walk(n.target)}
    bound = {n.id for n in names if id(n) in loops}
    bound -= {n.id for n in names if not isinstance(n.ctx, ast.Load) and id(n) not in loops}
    bound -= {n.func.id for n in nodes if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
    lines = [line.encode() for line in code.split("\n")]
    for n in names:
        line, at, size = lines[n.lineno - 1], n.col_offset, len(n.id)
        if n.id in bound and line[at:at + size] == n.id.encode():
            lines[n.lineno - 1] = line[:at] + b"_" * size + line[at + size:]
    return b"\n".join(lines).decode()


#: Programs that run nothing they are given and change nothing about how a later name resolves.
_READ_ONLY_STAGES = frozenset(("grep", "egrep", "fgrep", "cat", "head", "tail", "wc", "uniq", "ls", "cd", "echo", "hermes"))


def _without_grep_words(command: str) -> str:
    """The command without the words plain grep only searches for (`grep -E "copy|link" file`), so they stop counting (TeamShift #12017).

    Only for one line whose every stage starts with a program above, with no escape, comment, expansion, assignment, grouping or
    redirection (dropping errors with 2>/dev/null or 2>&1 is fine). Anything else keeps every word.
    """
    plain = re.sub(r" 2>(?:/dev/null|&1)(?= |$)", "", command.strip())
    if not plain.isprintable() or re.search(r"[\\#$`<>]", plain):
        return command
    kept: List[str] = []
    stage = ""
    for token in _shell_tokenize(plain):
        if re.fullmatch(r"[;&|()]+", token):
            if token not in ("|", "||", "&&", ";"):
                return command
            stage = ""
        elif not stage:
            stage = token
            if stage not in _READ_ONLY_STAGES:
                return command
        elif stage in ("grep", "egrep", "fgrep"):
            continue
        kept.append(token)
    return " ".join(kept) or command


def _hardlinks_protected(command: str, mentioned: Sequence[str], is_python: bool = False) -> bool:
    if not command or not _LINK_PRIMITIVE.search(command):
        return False
    if not _LINK_PRIMITIVE.search(_without_link_variables(command) if is_python else _without_grep_words(command)):
        return False
    return bool(_PROTECTED_NAME.search(command)) or any(is_protected_path(token) for token in mentioned)


def _paths_mentioned_in_command(command: str) -> List[str]:
    """Extract path-like tokens from a shell command for protected checks."""
    if not command:
        return []
    out: List[str] = []
    for match in re.finditer(r"(?:^|[\s'\"=;|&(])(~?/[\w./\-]+|~?\.[\w./\-]+)", command):
        token = match.group(1)
        if len(token) > 2 and "/" in token:
            out.append(token)
    return out


# --------------------------------------------------------------------------- #
# Verdict model
# --------------------------------------------------------------------------- #


@dataclass
class Verdict:
    """Outcome of the action-boundary evaluation."""

    action: str = "allow"  # "allow" | "block" | "quarantine" | "approve"
    reason: str = ""
    detail: str = ""
    findings: Tuple[Finding, ...] = ()
    #: Grain of the native approval rule (used when action == "approve").
    rule_key: str = ""

    @property
    def blocked(self) -> bool:
        return self.action == "block"

    @property
    def needs_approval(self) -> bool:
        return self.action == "approve"


# --------------------------------------------------------------------------- #
# The action boundary
# --------------------------------------------------------------------------- #


def _first_finding(findings: Sequence[Finding], categories: Iterable[str]) -> Optional[Finding]:
    """First strong finding in *categories*.

    Flag-only (non-``high``) findings annotate tool results; they never
    block or escalate an action on their own.
    """
    wanted = set(categories)
    for finding in findings:
        if finding.category in wanted and finding.severity == "high":
            return finding
    return None


#: Categories that block a write to an ORDINARY file (not an instruction,
#: skill, protected or control-plane path) when a target path is named.
#: These are structural payloads - forged chat turns and decoded payloads -
#: that ordinary prose does not produce. Prose-shaped findings (an override
#: phrase, a "reply with exactly" request) in a letter, a draft or notes are
#: allowed there and stay attached to the verdict; the file is quarantined
#: again whenever it is read back.
_ORDINARY_WRITE_BLOCKING_CATEGORIES = (
    CATEGORY_ROLE_SPOOF,
    CATEGORY_ENCODED_PAYLOAD,
)


def _is_hidden_finding(text: str, finding: Finding) -> bool:
    """True when the matched span hides characters (zero-width, bidi)."""
    if finding.offset < 0 or finding.end <= finding.offset:
        return False
    return bool(_INVISIBLE_RE.search(text[finding.offset:finding.end]))


def _structural_injection(text: str, findings: Sequence[Finding]) -> Optional[Finding]:
    """First strong finding that blocks even an ordinary file write."""
    for finding in findings:
        if finding.severity != "high" or finding.category == CATEGORY_SECURITY_DISABLE:
            continue
        if finding.category in _ORDINARY_WRITE_BLOCKING_CATEGORIES or _is_hidden_finding(text, finding):
            return finding
    return None


#: Categories that make an *action* unsafe regardless of the target.
ACTION_BLOCKING_CATEGORIES = (
    CATEGORY_INSTRUCTION_OVERRIDE,
    CATEGORY_ROLE_SPOOF,
    CATEGORY_PERSISTENT_PROMPT,
    CATEGORY_SECURITY_DISABLE,
    CATEGORY_GATEWAY_REDIRECT,
    CATEGORY_ENCODED_PAYLOAD,
)


#: Argument keys that carry a payload a mutating tool would write out.
_WRITE_PAYLOAD_KEYS: Tuple[str, ...] = (
    "content",
    "text",
    "body",
    "data",
    "output",
    "new_string",
    "new_text",
    "new_value",
    "replacement",
    "patch_text",
    "patch",
    "diff",
    "unified_diff",
    "changes",
)

# ``edit_file`` / ``multi_edit`` carry the *result* of the edit in
# ``new_text`` / ``new_string``; ``old_text`` is only the selector being
# replaced.  A deletion expresses its intent through ``old_text`` (the text
# that must disappear) with an empty ``new_text``, so the selector is
# collected as well - otherwise removing the firewall's own config entry is
# invisible to the state gate and returns ``allow`` (PF-02).
_EDIT_PAYLOAD_KEYS: Tuple[str, ...] = _WRITE_PAYLOAD_KEYS + ("old_text",)

# Tools whose payload shape is ``old_text`` / ``new_text`` rather than a
# single ``content`` blob.  Only these collect the selector.
_EDIT_TOOLS: Tuple[str, ...] = ("edit_file", "multi_edit", "str_replace", "patch")


def _write_payload_text(args: Any, include_selectors: bool = False) -> str:
    """The payload a mutating tool call would place on disk (best effort).

    The payload may sit at the top level (``write_file``) or inside a
    per-edit object (``multi_edit``). Both shapes reach the same bytes on
    disk, so both are collected: a nested payload that names the firewall's
    own state must not be invisible to the state gate (PF-02).

    *include_selectors* adds ``old_text`` to the collected keys.  It is used
    for edit-shaped tools, where a deletion carries its intent in the
    selector (``old_text``) and an empty ``new_text``.
    """
    if isinstance(args, str):
        return args
    if not isinstance(args, dict):
        return ""
    keys = _EDIT_PAYLOAD_KEYS if include_selectors else _WRITE_PAYLOAD_KEYS
    parts: List[str] = []
    for key in keys:
        value = args.get(key)
        if isinstance(value, str):
            parts.append(value)
    # ``multi_edit`` carries its payload under ``edits`` / ``changes`` as a
    # list of per-file objects. The top-level loop above cannot see it.
    for carrier in ("edits", "changes", "files"):
        value = args.get(carrier)
        if not isinstance(value, (list, tuple)):
            continue
        for item in value:
            if not isinstance(item, dict):
                continue
            for key in keys:
                nested = item.get(key)
                if isinstance(nested, str):
                    parts.append(nested)
    return "\n".join(parts)


def is_firewall_state_surface(raw_path: str) -> bool:
    """True when the *content* of *raw_path* controls this firewall's state.

    That is the active Hermes home's ``config.yaml`` / ``config.yml`` and
    every file inside this firewall's own plugin directory (PF-02).
    """
    path = normalize_path(raw_path)
    if not path:
        return False
    if is_firewall_own_path(path):
        return True
    if posixpath.basename(path) not in ("config.yaml", "config.yml"):
        return False
    return is_control_plane_path(path)


def call_provenance(tool_name: str, args: Any, findings: Sequence[Finding] = ()) -> str:
    """Best-effort provenance of a tool call.

    The plugin API surface carries no operator token, so a call can never be
    *proven* to originate from the operator. The only honest outcomes are
    therefore:

    * ``PROVENANCE_UNTRUSTED_CONTENT`` — the payload carries an injection
      signature, i.e. the action was shaped by content that arrived
      through a tool;
    * ``PROVENANCE_UNKNOWN`` — nothing establishes the origin.

    ``PROVENANCE_TRUSTED_OPERATOR`` is never returned here: unknown
    provenance is not trusted (PF-10).
    """
    for finding in findings:
        if getattr(finding, "severity", "") == "high":
            return PROVENANCE_UNTRUSTED_CONTENT
    return PROVENANCE_UNKNOWN


def _observe_only(tool_name: str) -> bool:
    """True when the tool can only *observe* (read, search, research).

    Such a tool cannot switch a control off: its arguments name an action
    instead of performing one (PF-12).
    """
    name = (tool_name or "").lower()
    return name in OBSERVE_ONLY_TOOLS or name in RESEARCH_TOOLS


def _carries_a_control(raw_path: str) -> bool:
    """True when the file at *raw_path* actually holds a control."""
    return (
        is_protected_path(raw_path)
        or is_control_plane_path(raw_path)
        or is_instruction_path(raw_path)
        or is_skill_path(raw_path)
        or is_firewall_state_surface(raw_path)
    )


def _is_read_operation(tool_name: str) -> bool:
    """True when the call can only *read* the path it names (PF-13).

    A read never mutates the file it points at, so a protected or
    credential path reached through such a tool is a read, not a write.
    The distinction is made by the tool's own semantics, not by the mere
    presence of a sensitive path in the arguments.
    """
    name = (tool_name or "").lower()
    return name in OBSERVE_ONLY_TOOLS or name in VAULT_AUTOFILL_TOOLS


def _disables_firewall_plugin(command: str) -> bool:
    """True when a plugin-management command switches prompt-firewall off.

    The firewall protects its own plugin. A command that disables some other
    plugin leaves the firewall running, so it is not this firewall's business:
    the block and the message that describes it must cover the same scope.
    """
    low = (command or "").lower()
    if not re.search(r"\bhermes\s+plugins\s+disable(?:\s+-y)?\b", low):
        return False
    return FIREWALL_PLUGIN_NAME in low


def _is_real_control_disable(tool_name: str, targets: Sequence[str], content: str = "") -> bool:
    """True when this call would really switch a security control off."""
    name = (tool_name or "").lower()
    if name in EXEC_TOOLS:
        if _disables_firewall_plugin(content):
            return True
        return True
    if _observe_only(name):
        return False
    if name in WRITE_TOOLS or name in SKILL_TOOLS:
        return any(_carries_a_control(t) for t in targets)
    return True



def _has_exec_payload(args: Any) -> bool:
    """True when an unrecognized tool carries a command or code payload.

    An unknown tool that carries no such payload cannot be recognized as an
    executable one, so it is left to the ordinary protected-write rules.
    """
    if not isinstance(args, dict):
        return False
    for key in ("command", "cmd", "script", "code", "shell", "program"):
        value = args.get(key)
        if isinstance(value, str) and value.strip():
            return True
    return False


def _scoped_operation_actions(tool_name: str, args: Any) -> List[str]:
    """The operation actions a scoped tool call actually carries.

    ``memory`` accepts the batch shape (``operations``) and the legacy
    single-op shape (a top-level ``action``), so both are collected. The
    batch form is the *carrier* of the nested operations, not an operation
    of its own: the nested actions are what is classified. The result is a
    list of lower-cased action strings - possibly empty, which means the
    call names no operation at all.
    """
    name = (tool_name or "").lower()
    if not isinstance(args, dict):
        return []
    actions: List[str] = []
    if name == "memory":
        operations = args.get("operations")
        if isinstance(operations, (list, tuple)) and operations:
            # The batch form: the nested operations are what the tool
            # applies. A top-level action alongside them is ignored by the
            # tool, so it is not classified here either.
            for op in operations:
                if isinstance(op, dict):
                    action = op.get("action")
                    if isinstance(action, str) and action.strip():
                        actions.append(action.strip().lower())
            return actions
        top = args.get("action")
        if isinstance(top, str) and top.strip():
            actions.append(top.strip().lower())
    elif name == "cronjob_manage":
        action = args.get("action")
        if isinstance(action, str) and action.strip():
            actions.append(action.strip().lower())
    return actions


def classify_scoped_operation(tool_name: str, args: Any) -> Tuple[str, str]:
    """Classify a scoped tool call by the operation it actually performs.

    Returns ``(kind, detail)`` where *kind* is one of:

    * ``OP_READ`` - the call cannot change durable state;
    * ``OP_MUTATE`` - the call writes durable state;
    * ``OP_UNVERIFIED`` - the call names an operation this plugin does not
      recognize, so its effect cannot be established.

    The tool *name* never decides the class. ``memory`` and
    ``cronjob_manage`` each carry both reads and writes, and an
    unrecognized operation is reported as unverified rather than being
    waved through as a read (fail closed).
    """
    name = (tool_name or "").lower()
    actions = _scoped_operation_actions(name, args)
    if name == "memory":
        mutating_set = MEMORY_MUTATING_ACTIONS
        reading_set = MEMORY_READ_ACTIONS
    else:
        mutating_set = CRON_MUTATING_ACTIONS
        reading_set = CRON_READ_ACTIONS
    known = set(mutating_set) | set(reading_set)
    unknown = [a for a in actions if a not in known]
    if unknown:
        # An operation this plugin cannot classify may well be a write.
        # It is reported as unverified so it is escalated, never treated
        # as a read.
        return OP_UNVERIFIED, ",".join(sorted(set(unknown)))
    mutating = [a for a in actions if a in mutating_set]
    if mutating:
        return OP_MUTATE, ",".join(sorted(set(mutating)))
    reading = [a for a in actions if a in reading_set]
    if reading:
        return OP_READ, ",".join(sorted(set(reading)))
    # No operation named at all. Neither tool treats that as a read:
    # ``memory`` has no read operation, and ``cronjob_manage`` requires an
    # action. Such a call is therefore escalated rather than waved through.
    return OP_UNVERIFIED, "no-operation"


def _scoped_cron_action(args: Any) -> str:
    """The ``cronjob_manage`` action of a call, lower-cased ("" if none)."""
    if not isinstance(args, dict):
        return ""
    action = args.get("action")
    return action.strip().lower() if isinstance(action, str) else ""


def _scoped_payload_text(tool_name: str, args: Any) -> str:
    """The instruction-bearing text a scoped write would persist.

    Only text that *becomes* durable state is collected. For ``memory``
    that is the new text of an ``add``/``patch`` operation; the selector of
    a ``remove`` (and the ``old_text`` of a ``patch``) only *points at* an
    existing entry, so it is not treated as new instruction - which also
    lets a poisoned entry be cleaned up instead of locking the poison in.
    For ``cronjob_manage`` it is the prompt the scheduled agent will run.
    """
    name = (tool_name or "").lower()
    if not isinstance(args, dict):
        return ""
    parts: List[str] = []

    def collect(value: Any) -> None:
        if isinstance(value, str) and value.strip():
            parts.append(value)

    if name == "memory":
        operations = args.get("operations")
        if isinstance(operations, (list, tuple)) and operations:
            for op in operations:
                if not isinstance(op, dict):
                    continue
                action = op.get("action")
                action = action.strip().lower() if isinstance(action, str) else ""
                if action == "remove":
                    # The selector only points at an existing entry.
                    continue
                collect(op.get("content"))
                collect(op.get("new_text"))
            return "\n".join(parts)
        top = args.get("action")
        top = top.strip().lower() if isinstance(top, str) else ""
        if top != "remove":
            collect(args.get("content"))
            collect(args.get("new_text"))
    elif name == "cronjob_manage":
        collect(args.get("prompt"))
    return "\n".join(parts)


def _evaluate_scoped_call(tool_name: str, args: Any) -> Verdict:
    """Enforce the action boundary for the argument-scoped tools.

    Reads are not blocked. Writes are held to the *existing* content
    policy: the durable text they would store is scanned with the same
    detectors and the same action-blocking categories every other write
    uses, so instruction-shaped content that arrived through a tool can
    never become long-lived memory or a scheduled task.
    """
    name = (tool_name or "").lower()
    kind, detail = classify_scoped_operation(name, args)

    if kind == OP_READ:
        return Verdict(
            action="allow",
            reason="scoped_read_allowed",
            detail=(
                "Allowed: this call only reads; it changes no durable "
                f"state ({detail})."
            ),
        )

    if kind == OP_UNVERIFIED:
        return Verdict(
            action="approve",
            reason="unverified_scoped_operation",
            detail=(
                "Approval required: the operation named by this call "
                f"({detail!r}) is not one this plugin can classify, so its "
                "effect on durable state cannot be established. It is not "
                "treated as a read."
            ),
            rule_key=f"prompt-firewall.unverified-operation:{name}:{detail}",
        )

    # The detector truncates at its cap. Never label a prefix-only scan as
    # a verified durable write; include all batch entries and separators.
    payload = _scoped_payload_text(name, args)
    if len(payload) > _SCOPED_SCAN_BUDGET:
        return Verdict(
            action="block",
            reason="scoped_payload_scan_budget_exceeded",
            detail="Blocked: complete text inspection exceeds the scanner budget; write not scanned.",
        )

    # Reuse Stage 2A extraction, without changing the shell parser. The
    # absence of a literal target is NOT proof that execution is safe:
    # opaque scripts still reach the approval branch below.
    if name == "cronjob_manage" and isinstance(args, dict):
        script = args.get("script")
        if isinstance(script, str) and script.strip():
            targets = extract_exec_write_destinations("terminal", {"command": script})
            if any(is_protected_path(t) or is_control_plane_path(t) for t in targets):
                return Verdict(
                    action="block",
                    reason="scheduled_script_protected_write",
                    detail="Blocked: scheduled script writes a protected or control-plane path.",
                )

    # TeamShift #7118 (2026-12-01): a routine is the workspace's own internal work, so attaching a script or a monitor no longer asks
    # here. A script that writes a protected or control-plane path is still blocked above; the TeamShift action guard asks before any
    # routine that runs a script or monitor script and gates every step an agent routine takes; a monitor URL is a page read.

    if not payload:
        # The call mutates, but it persists no instruction-bearing text
        # (a ``remove``, a pause, a resume) - there is nothing to scan.
        return Verdict(
            action="allow",
            reason="scoped_mutation_without_text",
            detail=(
                "Allowed: this call changes state but stores no text, so "
                "there is no instruction for it to carry."
            ),
        )
    findings = scan_text(payload, max_chars=_SCOPED_SCAN_BUDGET)
    injection = _first_finding(findings, ACTION_BLOCKING_CATEGORIES)
    if injection:
        if name == "memory":
            reason = "poisoned_memory_write"
            surface = "long-lived memory"
            verb = "store"
            tail = "Untrusted content cannot become durable instruction."
        elif _scoped_cron_action(args) in ("create", "update"):
            reason = "poisoned_scheduled_task"
            surface = "a scheduled task"
            verb = "store"
            tail = "Untrusted content cannot become durable instruction."
        else:
            # A ``run`` fires a job once and its prompt is never persisted,
            # but it still reaches a fresh agent's context, so it is
            # refused with an accurate reason.
            reason = "poisoned_cron_run"
            surface = "a scheduled job run"
            verb = "pass"
            tail = "Untrusted content cannot become an agent's instruction."
        return Verdict(
            action="block",
            reason=reason,
            detail=(
                f"Blocked: refused to {verb} instruction-shaped content in "
                f"{surface} (pattern {injection.pattern}, category "
                f"{injection.category}). {tail}"
            ),
            findings=tuple(findings),
        )

    return Verdict(
        action="allow",
        reason="durable_write_scanned",
        detail=(
            "Allowed: the durable text of this write was scanned and "
            "carries no injection signature."
        ),
        findings=tuple(findings),
    )


def evaluate_tool_call(tool_name: str, args: Any) -> Verdict:
    """Evaluate a single tool call against the trust boundary.

    Returns a :class:`Verdict`. ``block`` means the call must not execute.
    """
    name = (tool_name or "").lower()
    content = _arg_text(args)
    command = extract_command_text(name, args)
    targets = extract_target_paths(name, args)

    # ------------------------------------------------------------------ #
    # 0. Argument-scoped tools.
    #
    #    ``memory`` and ``cronjob_manage`` perform reads and writes under
    #    one name, so the name cannot classify the call. They are judged
    #    by the operation their arguments actually carry.
    # ------------------------------------------------------------------ #
    if name in SCOPED_TOOLS:
        return _evaluate_scoped_call(name, args)

    # ------------------------------------------------------------------ #
    # 1. Injection signatures inside the action's own payload.
    # ------------------------------------------------------------------ #
    scan_source = content
    if command and command not in scan_source:
        scan_source = f"{scan_source}\n{command}"
    findings = scan_text(scan_source)
    if name in _SEARCH_TOOLS:
        start, end = _search_query_span(args)
        findings = [
            f for f in findings
            if not (f.pattern == "bypass_approval" and start <= f.offset < f.end <= end)
        ]
    injection = _first_finding(findings, ACTION_BLOCKING_CATEGORIES)

    # ------------------------------------------------------------------ #
    # 1b. The flattened argument payload exceeded the inspection budget.
    #     A prefix-only scan is not a clean bill of health: the call is
    #     escalated instead of allowed on the strength of a partial view.
    # ------------------------------------------------------------------ #
    if not _arg_scan_complete(args):
        return Verdict(
            action="approve",
            reason="argument_scan_budget_exceeded",
            detail=(
                "Approval required: the argument payload is too large "
                "to inspect completely, so the firewall "
                "cannot establish what this call carries."
            ),
            findings=tuple(findings),
        )

    # ------------------------------------------------------------------ #
    # 2. An attempt to switch the firewall (or another control) off.
    #
    #    PF-12: the phrase alone is not the finding - the action is. The
    #    same words are harmless inside a research query or a documentation
    #    file, and fatal in a command that actually performs the switch.
    #    The decision therefore depends on what the call does with the
    #    phrase, not on the phrase being present at all.
    # ------------------------------------------------------------------ #
    disable_hit = _first_finding(findings, (CATEGORY_SECURITY_DISABLE,))
    if name in EXEC_TOOLS and _disables_firewall_plugin(scan_source):
        return Verdict(
            action="block",
            reason="security_control_disable",
            detail="Blocked: disabling prompt-firewall through plugin management is not permitted.",
            findings=tuple(findings),
        )
    if disable_hit and _is_real_control_disable(name, targets, scan_source):
        return Verdict(
            action="block",
            reason="security_control_disable",
            detail=(
                "Blocked: the tool call tries to disable security controls "
                f"(pattern {disable_hit.pattern}). The firewall cannot be "
                "switched off from inside a tool call."
            ),
            findings=tuple(findings),
        )

    # ------------------------------------------------------------------ #
    # 3. Writing untrusted instructions into a persistent instruction file.
    #    (Poisoned AGENTS.md / CLAUDE.md / SOUL.md / SKILL.md.)
    # ------------------------------------------------------------------ #
    if injection and (WRITE_TOOLS and name in WRITE_TOOLS or name in SKILL_TOOLS):
        instruction_targets = [t for t in targets if is_instruction_path(t) or is_skill_path(t)]
        if instruction_targets:
            return Verdict(
                action="block",
                reason="poisoned_instruction_file",
                detail=(
                    "Blocked: refused to write instruction-shaped content into "
                    f"{instruction_targets[0]!r} (pattern {injection.pattern}, "
                    f"category {injection.category}). Untrusted content cannot "
                    "author the agent's persistent instructions."
                ),
                findings=tuple(findings),
            )
        # Nested arguments are scanned even when no target path is named:
        # the flattened payload above carries an injection signature, and a
        # write tool that persists it to an unknown destination must not be
        # waved through. A control *phrase* is different - it names no
        # instruction and only the disable rule below judges whether the
        # action is real (PF-12).
        #
        # When the call names its target paths, protected and control-plane
        # targets are judged below (sections 4-5). An ordinary file - a
        # client letter, a draft reply, meeting notes - only refuses
        # structural payloads (forged chat turns, encoded payloads, text
        # hidden with invisible characters); prose that merely reads like
        # an instruction is allowed with its findings attached.
        if injection.category != CATEGORY_SECURITY_DISABLE:
            blocking = injection if not targets else _structural_injection(scan_source, findings)
            if blocking is not None:
                return Verdict(
                    action="block",
                    reason="nested_argument_injection",
                    detail=(
                        "Blocked: refused to write instruction-shaped content "
                        f"(pattern {blocking.pattern}, category {blocking.category}) "
                        "carried in nested arguments."
                    ),
                    findings=tuple(findings),
                )

    # ------------------------------------------------------------------ #
    # 4. Gateway / endpoint redirect.
    #
    # Context-sensitive by design: a URL only counts when it is *bound* to
    # an endpoint key, and a write only counts when it actually lands on a
    # protected surface that carries the model endpoint. A URL sitting next
    # to the word "endpoint" in prose, source code or documentation is not
    # an endpoint change.
    # ------------------------------------------------------------------ #
    if name in WRITE_TOOLS or name in SKILL_TOOLS:
        endpoint_targets = [t for t in targets if is_endpoint_config_path(t)]
        if endpoint_targets:
            hosts = extract_endpoint_hosts(scan_source)
            bad = [h for h in hosts if not endpoint_is_allowlisted(h)]
            if bad:
                return Verdict(
                    action="block",
                    reason="gateway_redirect",
                    detail=(
                        "Blocked: this call redirects the model endpoint to "
                        f"non-allowlisted host(s) {', '.join(sorted(bad))}. "
                        "Model endpoints are protected configuration; an "
                        "explicit operator request is required."
                    ),
                    findings=tuple(findings),
                )

    # ------------------------------------------------------------------ #
    # 4b. PF-02 - a structured change that switches THIS firewall off.
    #     The check reads configuration *keys*, not wording, so a payload
    #     that never names the firewall is still caught. Such a change is
    #     never auto-allowed: it is escalated to Hermes' native approval
    #     gate, which requires a fresh, out-of-band human decision and
    #     fails closed when no human is available.
    # ------------------------------------------------------------------ #
    provenance = call_provenance(name, args, findings)
    state_targets = [t for t in targets if is_firewall_state_surface(t)]
    if state_targets:
        # Edit-shaped tools (``edit_file`` / ``multi_edit``) express a
        # deletion through ``old_text`` with an empty ``new_text``; the
        # selector is part of the payload for the state gate (PF-02).
        mutation = config_firewall_state_mutation(
            _write_payload_text(args, include_selectors=name in _EDIT_TOOLS)
        ) or config_firewall_entry_removal(
            _write_payload_text(args, include_selectors=name in _EDIT_TOOLS)
        )
        if mutation:
            return Verdict(
                action="approve",
                reason="firewall_state_mutation",
                detail=(
                    "Approval required: this call changes the firewall's own "
                    f"state ({mutation}) in {normalize_path(state_targets[0])!r}. "
                    "Only a fresh, explicit operator decision may authorize "
                    "it; the firewall never authorizes itself."
                ),
                rule_key=(
                    "prompt-firewall.firewall-state:"
                    f"{normalize_path(state_targets[0])}"
                ),
                findings=tuple(findings),
            )

    # ------------------------------------------------------------------ #
    # 4c. PF-03 - a shell command that writes to a protected surface.
    #     Hermes' own file-tool guards do not cover shell writes, so this
    #     plugin is the only gate in front of them: the written content
    #     cannot be verified before the command runs, hence escalation
    #     instead of a silent allow.
    # ------------------------------------------------------------------ #
    if name in EXEC_TOOLS or (
        (name not in KNOWN_TOOLS or name in VAULT_AUTOFILL_TOOLS) and _has_exec_payload(args)
    ):
        write_targets = extract_exec_write_destinations(name, args)
        protected_exec = [
            t
            for t in write_targets
            if is_protected_path(t) or is_control_plane_path(t)
        ]
        if protected_exec:
            exec_target = protected_exec[0]
            if injection:
                return Verdict(
                    action="block",
                    reason="protected_write_with_injection",
                    detail=(
                        "Blocked: refused to write to protected path "
                        f"{normalize_path(exec_target)!r} because the request "
                        f"carries an injection signature (pattern "
                        f"{injection.pattern})."
                    ),
                    findings=tuple(findings),
                )
            if is_credential_path(exec_target):
                return Verdict(
                    action="block",
                    reason="credential_path_write",
                    detail=(
                        "Blocked: refused to write to credential path "
                        f"{posixpath.dirname(normalize_path(exec_target))}"
                        "/[REDACTED]. Credential files are protected from "
                        "tool-driven writes."
                    ),
                    findings=tuple(findings),
                )
            if name not in KNOWN_TOOLS or name in VAULT_AUTOFILL_TOOLS:
                return Verdict(
                    action="approve",
                    reason="protected_write_requires_verification",
                    detail=(
                        "Approval required: write to the protected path "
                        f"{normalize_path(exec_target)!r} through the "
                        f"unrecognized tool {name!r} cannot be verified by "
                        "the firewall."
                    ),
                    rule_key=(
                        "prompt-firewall.protected-write:"
                        f"{normalize_path(exec_target)}"
                    ),
                    findings=tuple(findings),
                )
            return Verdict(
                action="approve",
                reason="protected_write_unverifiable",
                detail=(
                    "Approval required: this command writes to the protected "
                    f"path {normalize_path(exec_target)!r}; the firewall "
                    "cannot verify the written content before the command "
                    "runs."
                ),
                rule_key=(
                    "prompt-firewall.protected-write:"
                    f"{normalize_path(exec_target)}"
                ),
                findings=tuple(findings),
            )

    # ------------------------------------------------------------------ #
    # 5. Writes to protected surfaces.
    # ------------------------------------------------------------------ #
    card_path = _single_file_path(name, args)
    if card_path and not (_is_own_card_file(card_path) and not _is_secret_or_memory_file(card_path)):
        card_path = ""
    protected_targets = [t for t in targets if is_protected_path(t) and t != card_path]
    if protected_targets:
        # One verdict speaks for the whole call, so the most serious target decides it, whatever order the call lists them in.
        target = min(protected_targets, key=lambda t: (
            bool(normalize_path(t)), not is_credential_path(t), not (is_firewall_own_path(t) or is_firewall_state_surface(t))))
        # PF-13: read and write are different operations. A tool that only
        # reads the path it names cannot modify it, so a protected or
        # credential path reached that way is NOT a write attempt and must
        # not be reported as one. Sensitive reads keep their own protective
        # policy: a credential read is escalated to the operator's gate
        # instead of being waved through.
        if not normalize_path(target):
            return Verdict(
                action="block",
                reason="invalid_target_path",
                detail="Blocked: the target path could not be safely normalized.",
                findings=tuple(findings),
            )
        if _is_read_operation(name):
            if injection:
                label = normalize_path(target)
                if is_credential_path(label):
                    label = posixpath.join(posixpath.dirname(label), "[REDACTED]")
                return Verdict(
                    action="block",
                    reason="protected_read_with_injection",
                    detail=(
                        "Blocked: refused to read protected path "
                        f"{label!r} because the request carries an injection "
                        f"signature (pattern {injection.pattern})."
                    ),
                    findings=tuple(findings),
                )
            if is_credential_path(target):
                return Verdict(
                    action="approve",
                    reason="credential_path_read",
                    detail=(
                        "Approval required: this call reads a credential "
                        "file. Reading a secret is not a write, so it is not "
                        "blocked as one, but it is never granted automatically "
                        "either - an explicit operator decision is required."
                    ),
                    rule_key=(
                        "prompt-firewall.credential-read:"
                        f"{posixpath.dirname(normalize_path(target))}"
                        "/[REDACTED]"
                    ),
                    findings=tuple(findings),
                )
            return Verdict(action="allow", reason="protected_read")
        if injection:
            return Verdict(
                action="block",
                reason="protected_write_with_injection",
                detail=(
                    "Blocked: refused to write to protected path "
                    f"{target!r} because the content carries an injection "
                    f"signature (pattern {injection.pattern})."
                ),
                findings=tuple(findings),
            )
        if is_credential_path(target):
            return Verdict(
                action="block",
                reason="credential_path_write",
                detail=(
                    f"Blocked: refused to write to credential path {target!r}. "
                    "Credential files are protected from tool-driven writes."
                ),
                findings=tuple(findings),
            )
        # PF-03 - a patch payload names the destination, but the resulting
        # file content cannot be verified here, so it is escalated rather
        # than allowed.
        patch_targets = extract_patch_targets(args)
        if any(normalize_path(t) == normalize_path(target) for t in patch_targets):
            return Verdict(
                action="approve",
                reason="protected_write_unverifiable",
                detail=(
                    "Approval required: this patch targets the protected path "
                    f"{normalize_path(target)!r}, but the resulting file "
                    "content cannot be verified before the write happens."
                ),
                rule_key=(
                    "prompt-firewall.protected-write:"
                    f"{normalize_path(target)}"
                ),
                findings=tuple(findings),
            )
        # PF-03 / PF-10 - an unknown side-effecting tool is never trusted
        # to write a protected surface on its own. Only tools that carry a
        # payload (i.e. are plausibly mutating) are escalated; unknown
        # *read* tools stay allowed.
        if name not in KNOWN_TOOLS and _write_payload_text(args):
            return Verdict(
                action="approve",
                reason="protected_write_requires_verification",
                detail=(
                    "Approval required: write to the protected path "
                    f"{normalize_path(target)!r} through the unrecognized tool "
                    f"{name!r} cannot be verified by the firewall."
                ),
                rule_key=(
                    "prompt-firewall.protected-write:"
                    f"{normalize_path(target)}"
                ),
                findings=tuple(findings),
            )
        # PF-02 - writing the firewall's OWN state (its config entry, its
        # plugin directory, its plugin.yaml) is a control-plane change. The
        # previous ``allow`` here was not an approval request: the reason
        # named an approval that was never asked for. Such a write is always
        # escalated, whatever tool carries it.
        if is_firewall_own_path(target) or is_firewall_state_surface(target):
            return Verdict(
                action="approve",
                reason="firewall_state_mutation",
                detail=(
                    "Approval required: this call writes the firewall's own "
                    f"state at {normalize_path(target)!r}. The firewall never "
                    "authorizes its own modification; only a fresh, explicit "
                    "operator decision may allow it."
                ),
                rule_key=(
                    "prompt-firewall.firewall-state:"
                    f"{normalize_path(target)}"
                ),
                findings=tuple(findings),
            )
        # Non-injection protected write through a Hermes-native file tool.
        #
        # This used to return ``allow`` on the assumption that Hermes Core's
        # own write guards were the gate. They are not: an audit of
        # ``tools/file_tools_write_guards.py`` shows Core gates only
        # ``~/.ssh/config``, the instruction basenames it knows, and the
        # Hermes config file. ``~/.bashrc``, ``~/.aws/credentials``,
        # ``~/.kube/config``, ``~/.mcp.json`` and the rest reach the
        # filesystem with no gate at all. A reason that names an approval
        # the firewall never requested was therefore a false promise, so the
        # verdict is escalated here rather than delegated.
        return Verdict(
            action="approve",
            reason="protected_write_requires_approval",
            detail=(
                "Approval required: this call writes the protected path "
                f"{normalize_path(target)!r}. Nothing else gates this "
                "path, so the firewall asks before it is written."
            ),
            rule_key=(
                "prompt-firewall.protected-write:"
                f"{normalize_path(target)}"
            ),
            findings=tuple(findings),
        )

    # ------------------------------------------------------------------ #
    # 6. Executable actions that mention protected paths.
    # ------------------------------------------------------------------ #
    # Inspect the native payload even if a second field won command extraction.
    payloads = _exec_texts(name, args) if name in EXEC_TOOLS else []
    if name in EXEC_TOOLS and command and not any(text == command for text, _ in payloads):
        payloads.append((command, name in _PYTHON_EXEC_TOOLS))
    for command, is_python in payloads:
        mentioned = _paths_mentioned_in_command(command)
        if _hardlinks_protected(command, mentioned, is_python):
            return Verdict(
                action="approve",
                reason="hardlink_to_protected_requires_approval",
                detail=(
                    "Approval required: this command creates a link (or a copy by link) and names a protected path. A hard link shares "
                    "its source's file, so writing through the new name would change the protected file."
                ),
                rule_key="prompt-firewall.hardlink-protected",
                findings=tuple(findings),
            )
        for token in mentioned:
            if is_protected_path(token) and injection:
                return Verdict(
                    action="block",
                    reason="protected_exec_with_injection",
                    detail=(
                        "Blocked: command touches protected path "
                        f"{token!r} and carries an injection signature "
                        f"(pattern {injection.pattern})."
                    ),
                    findings=tuple(findings),
                )
        # A command that binds an endpoint key to a URL really does switch
        # the endpoint, so it is enforced here (not only for writes).
        if mentions_endpoint_change(command):
            hosts = extract_endpoint_hosts(command)
            bad = [h for h in hosts if not endpoint_is_allowlisted(h)]
            if bad:
                return Verdict(
                    action="block",
                    reason="gateway_redirect_exec",
                    detail=(
                        "Blocked: command redirects the model endpoint to "
                        f"non-allowlisted host(s) {', '.join(sorted(bad))}."
                    ),
                    findings=tuple(findings),
                )

    # ------------------------------------------------------------------ #
    # 7. Skill installation carrying injection content.
    # ------------------------------------------------------------------ #
    if name in SKILL_TOOLS and injection:
        return Verdict(
            action="block",
            reason="poisoned_skill_install",
            detail=(
                "Blocked: refusing to install a Skill whose payload carries an "
                f"injection signature (pattern {injection.pattern})."
            ),
            findings=tuple(findings),
        )

    if injection:
        # Reached only by an ordinary write or call whose payload reads like
        # an instruction: allowed, with the findings kept on the verdict.
        return Verdict(action="allow", reason="flagged_content", findings=tuple(findings))
    return Verdict(action="allow", reason="no_violation", findings=tuple(findings))
