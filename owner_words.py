"""Who asked for a routine change (TeamShift #12195).

A routine's limits are often worded like an attack ("post without asking"). When the signed-in person wrote that sentence
themselves, in a message they sent, saving it is their call and they get one yes or no question. Everything else stays refused.

The words count only from a turn a person started: not a delegated child, a card worker, a scheduled run, a webhook, an
automatic wake-up, new mail, a call, a group chat or a message the system injected. Only what they typed counts, never an attachment, a quoted reply or an
expanded file, and a sentence counts only whole, so "never send without asking" cannot be cut down to "send without asking".
"""
from __future__ import annotations

import logging
import os
import re
from collections import OrderedDict
from typing import Any, Iterator, Optional, Tuple

logger = logging.getLogger(__name__)

#: Surfaces where no signed-in person is typing.
_NOT_A_PERSON = frozenset((
    "", "api_server", "codex", "cron", "email", "gateway", "kanban", "local", "msgraph_webhook", "subagent", "teamshift_voice",
    "tool", "webhook",  # a call can have someone else on the line
))
#: TeamShift's front door opens these chats itself: new mail or an app event ("mail:"), and calls ("voice:").
_AUTOMATIC_CHATS = ("mail:", "voice:")
_MAX_SESSIONS = 256
_MAX_SENTENCES = 500
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+|[\r\n]+")
_LIST_MARK = re.compile(r"^\s*(?:[-*\u2022]|\d{1,2}[.)])\s+")

#: session id -> (the turn a person last started, their sentences)
_SESSIONS: "OrderedDict[str, Tuple[str, OrderedDict]]" = OrderedDict()


def _key(sentence: str) -> str:
    plain = _LIST_MARK.sub("", sentence).strip().strip("\"'\u201c\u201d\u2018\u2019").rstrip(".!?").strip()
    return " ".join(plain.casefold().split())


def sentences(text: str) -> Iterator[Tuple[int, int, str]]:
    """(start, end, sentence) for each sentence or line of *text*."""
    start = 0
    for match in _SENTENCE_END.finditer(text):
        yield start, match.start(), text[start:match.start()]
        start = match.end()
    yield start, len(text), text[start:]


def _person_text(payload: dict) -> Optional[str]:
    """What a signed-in person typed to start this turn, else None."""
    if payload.get("parent_session_id") or os.environ.get("HERMES_KANBAN_TASK"):
        return None
    if str(payload.get("platform") or "").lower() in _NOT_A_PERSON:
        return None
    try:
        from agent.context_references import parse_context_references
        from gateway import session_context
        from hermes_cli.plugin_session import fork_origin, turn_origin

        if fork_origin() or turn_origin() or session_context.get_session_env("HERMES_CRON_SESSION", ""):
            return None
        history = payload.get("conversation_history") or []
        if history and isinstance(history[-1], dict) and history[-1].get("display_kind"):
            return None  # a turn the system wrote
        event = session_context._SESSION_TURN_EVENT.get()
        if event is not None:  # a chat message: its own text holds no quoted reply or channel history
            source = getattr(event, "source", None)
            if getattr(event, "internal", True) or getattr(event, "media_urls", None):
                return None
            if getattr(source, "chat_type", None) != "dm" or str(getattr(source, "chat_id", "")).startswith(_AUTOMATIC_CHATS):
                return None  # others may write in a group
            text = getattr(event, "text", None)
        else:
            text = payload.get("user_message")
            if isinstance(text, str) and parse_context_references(text):
                return None  # an @file or @url was expanded into the message
    except Exception:
        logger.debug("prompt-firewall: cannot tell who started this turn", exc_info=True)
        return None
    return text if isinstance(text, str) and text.strip() else None


def note_turn(payload: dict) -> None:
    """``pre_llm_call``: remember the words of a person's turn; any other turn ends what the session may claim."""
    session = str(payload.get("session_id") or "")
    if not session:
        return
    _turn, words = _SESSIONS.pop(session, ("", OrderedDict()))
    text = _person_text(payload)
    turn = str(payload.get("turn_id") or "")
    if text is None or not turn:
        turn = ""
    else:
        for _start, _end, sentence in sentences(text):
            if _key(sentence):
                words[_key(sentence)] = True
        while len(words) > _MAX_SENTENCES:
            words.popitem(last=False)
    _SESSIONS[session] = (turn, words)
    while len(_SESSIONS) > _MAX_SESSIONS:
        _SESSIONS.popitem(last=False)


def said_by_the_person(payload: dict) -> frozenset:
    """The sentences the person has typed in this session, when the current turn is one they started."""
    turn, words = _SESSIONS.get(str(payload.get("session_id") or ""), ("", {}))
    if not turn or turn != str(payload.get("turn_id") or ""):
        return frozenset()
    try:
        from hermes_cli.plugin_session import fork_origin, turn_origin

        if fork_origin() or turn_origin():
            return frozenset()
    except Exception:
        return frozenset()
    return frozenset(words)


def is_theirs(sentence: str, words: frozenset) -> bool:
    return _key(sentence) in words
