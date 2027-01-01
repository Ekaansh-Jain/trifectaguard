"""
Reading what the user typed: which part of a prompt is theirs, and whether it is a yes.

A yes here lets a blocked call run, so it has to be said plainly. "don't approve k3f9x2", "what if I approve k3f9x2?" and
"allow a.example but not b.example" all contain the words of an approval; only what the sentence approves counts.
"""
import re
from dataclasses import dataclass, field

from ..approvals import CODE_LENGTH
from ..provenance import host_of

# Claude Code runs UserPromptSubmit for these too: another agent or program wrote them, not the user
RELAYED = re.compile(r"(?:Another Claude session sent a message:\s*)?<(agent-message|teammate-message|cross-session-message|"
                     r"task-notification|ci-monitor-event|side-sessions-event)\b"
                     r"|\[(?:MESSAGE FROM NON-USER SOURCE|SYSTEM NOTIFICATION|Subagent hand-back)")
# what the app itself adds to a prompt. Up to the last closing tag: text inside can contain a forged one
ADDED = ("system-reminder", "bash-stdout", "bash-stderr")
PASTED = ("pasted_content",)  # the user sent it, but someone else may have written it
OUTSIDE = ("cross-session-message", "ci-monitor-event", "side-sessions-event")  # may quote what this session never read

_CODE = rf"[a-z2-9]{{{CODE_LENGTH}}}"
APPROVE = re.compile(rf"\bapprove[ \t]+`?({_CODE})\b`?", re.I)
# what may stand before "approve" or "allow" and still be a yes
_YES = r"(?:(?:yes|yeah|yep|ok|okay|sure|please|fine|go ahead|and|then|also|now|just|i|let's)\b[,:! \t]*)*"
_ONLY_YES = re.compile(rf"[\s\"'`*(]*{_YES}[\"'`*]*", re.I)
# …and after the code, in the same sentence
_GOES_ON = re.compile(r"\s*(?:$|[,:)(\"'*–—-]|(?:please|thanks|thank|and|then|for|because|since|so|it|once|now|to|this|as)\b)", re.I)
_TAKES_BACK = re.compile(r"\b(?:no|not|nope|nah|never|don'?t|don’t|won'?t|won’t|wait|cancel|stop)\b", re.I)
_TAKEN_BACK_NEXT = re.compile(r"\W*(?:no|nope|nah|wait|cancel|stop|never|don'?t|don’t|do not|just kidding)\b", re.I)
_END = re.compile(r"[\n.;!?]")

_ALLOW = re.compile(rf"^[ \t]*{_YES}allow[ \t]+(.+)$", re.I | re.M)
_FILLER = {"and", "&", "also", "plus", "access", "to", "calls", "requests", "sending", "the", "host", "hosts", "domain", "both"}
_REFUSAL = {"no", "nope", "nah", "wait", "cancel", "stop"}


@dataclass
class Approvals:
    """The codes a prompt approves, and those it mentions in a sentence that isn't plainly a yes."""
    yes: list[str] = field(default_factory=list)
    unclear: list[str] = field(default_factory=list)


def approved_codes(prompt: str) -> Approvals:
    out = Approvals()
    for m in APPROVE.finditer(prompt):
        start = max((e.end() for e in _END.finditer(prompt, 0, m.start())), default=0)
        end = _END.search(prompt, m.end())
        stop = end.start() if end else len(prompt)
        # an earlier "approve CODE" in the same sentence is part of the yes: "approve a and approve b"
        before, rest = APPROVE.sub("", prompt[start:m.start()]), APPROVE.sub("", prompt[m.end():stop])
        plain = _ONLY_YES.fullmatch(before) and _GOES_ON.match(rest) and not _TAKES_BACK.search(rest) \
            and not (end and end.group() == "?") and not _TAKEN_BACK_NEXT.match(prompt[stop:])
        (out.yes if plain else out.unclear).append(m.group(1).lower())
    out.yes = [c for c in dict.fromkeys(out.yes) if c not in out.unclear]
    out.unclear = list(dict.fromkeys(out.unclear))
    return out


def allowed_hosts(prompt: str) -> tuple[set[str], set[str]]:
    """(the hosts a line `allow a.example, b.example` allows, other hosts on such lines)."""
    yes, unclear = set(), set()
    for line in _ALLOW.findall(prompt):
        hosts, done, refused = [], False, line.rstrip().endswith("?")
        for word in re.split(r"[\s,]+", line.strip()):
            bare = word.strip("\"'`()*<>").lower()
            host = host_of(bare.rstrip(".,;:!?"))
            if host and not done:
                hosts.append(host)
                refused = refused or bare.endswith("?")
                done = bare.endswith((".", ";", "!"))
            elif host:
                unclear.add(host)
            elif not done and bare not in _FILLER:
                refused, done = refused or bare.strip(".,;:!") in _REFUSAL, True
        (unclear if refused else yes).update(hosts)
    return yes - unclear, unclear


def without(text: str, tags: tuple) -> str:
    """text without these elements, each from its first opening tag to its last closing one."""
    for tag in tags:
        a, b = text.find(f"<{tag}"), text.rfind(f"</{tag}")
        if 0 <= a < b:
            end = text.find(">", b)
            text = text[:a] + " " + (text[end + 1:] if end >= 0 else "")
    return text


def split_relayed(prompt: str, scheduled: list[str]) -> tuple[str, str, str]:
    """(what the user wrote, the rest, what the rest is). scheduled: prompts the agent wrote for later."""
    prompt = without(prompt, ADDED)
    # a short one ("continue") has to be the whole prompt, or it would match much of what the user writes
    if any(p and (p == prompt.strip() or (len(p) >= 40 and p in prompt)) for p in scheduled):
        return "", prompt, "a prompt the agent scheduled"
    if m := RELAYED.search(prompt):
        return prompt[:m.start()], prompt[m.start():], m.group(1) or "relayed message"
    return prompt, "", ""
