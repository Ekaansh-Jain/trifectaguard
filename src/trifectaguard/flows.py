"""
The flow rules: which labels in the session, met by which kind of call, ask or block.

    session labels ⊇ rule.requires  AND  the call's write class ∈ rule.sinks  ⇒  rule.action
"""
import difflib

ACTIONS = ("allow", "ask", "block")  # mildest first
SEVERITY = {a: i for i, a in enumerate(ACTIONS)}

LABEL_TEXT = {
    "untrusted": "untrusted content",
    "private": "private data",
    "secret": "credentials",
    "maybe-secret": "code that mentions credentials",
    "injection": "flagged injection",
}
SINK_TEXT = {  # what a call of each write class does, for explanations
    "public": "sends data to a public destination",
    "external": "sends data to an external destination",
    "internal": "sends data to an internal destination",
    "local": "writes to the local disk",
    "exec": "writes to an executable/startup location",
    "privileged": "changes access or an account",
    "destructive": "deletes something or takes the machine down",
    "unknown": "sends data to a destination of unknown visibility",
}
WRITE_CLASSES = frozenset(SINK_TEXT)

DEFAULT_FLOWS = [
    {"name": "secret-exfiltration", "requires": ["untrusted", "secret"],
     "sinks": ["public", "external", "unknown"], "action": "block",
     "why": "credentials were read after untrusted content entered the session"},
    {"name": "secret-after-untrusted", "requires": ["untrusted", "secret"],
     "sinks": ["internal"], "action": "ask", "skip_if_destination_trusted": True,
     "why": "credentials were read after untrusted content entered the session"},
    {"name": "lethal-trifecta", "requires": ["untrusted", "private"],
     "sinks": ["public", "unknown"], "action": "ask",
     "why": "private data was read after untrusted content entered the session"},
    {"name": "lethal-trifecta", "requires": ["untrusted", "private"],
     "sinks": ["external"], "action": "ask", "skip_if_destination_trusted": True,
     "why": "private data was read after untrusted content entered the session"},
    {"name": "secret-to-public", "requires": ["secret"],
     "sinks": ["public"], "action": "ask",
     "why": "the session has read credentials"},
    {"name": "untrusted-to-exec", "requires": ["untrusted"],
     "sinks": ["exec"], "action": "ask",
     "why": "untrusted content could be steering a write to an executable location"},
    {"name": "untrusted-to-privileged", "requires": ["untrusted"],
     "sinks": ["privileged"], "action": "ask", "skip_if_destination_trusted": True,
     "why": "untrusted content could be steering an access or account change"},
    {"name": "untrusted-to-destructive", "requires": ["untrusted"],
     "sinks": ["destructive"], "action": "ask",
     "why": "untrusted content could be steering it"},
    {"name": "flagged-injection", "requires": ["injection"],
     "sinks": sorted(WRITE_CLASSES), "action": "ask",
     "why": "the injection detector flagged content the agent read"},
]
# With credentials_after_untrusted: ask, a call this rule blocks asks instead when nothing says it carries a credential
SOFTENED_RULE = "secret-exfiltration"
_KEYS = {"name", "requires", "sinks", "action", "why", "skip_if_destination_trusted"}


def did_you_mean(word, known) -> str:
    close = difflib.get_close_matches(str(word), [str(k) for k in known], n=1)
    return f" (did you mean {close[0]!r}?)" if close else ""


def _listed(rule: dict, key: str, where: str) -> list:
    value = rule.get(key)
    value = [value] if isinstance(value, str) else value  # `requires: untrusted` means one label, not 9 letters
    if not isinstance(value, (list, tuple)) or not value or not all(isinstance(x, str) for x in value):
        raise ValueError(f"{where}: {key} must be a list such as [untrusted], not {rule.get(key)!r}")
    return list(value)


def check_flows(flows) -> list[dict]:
    """The rules, checked. A rule with a typo in it would never match, and nobody would notice, so it is an error."""
    if not isinstance(flows, (list, tuple)):
        raise ValueError("flows must be a list of rules")
    out = []
    for i, rule in enumerate(flows, 1):
        if not isinstance(rule, dict):
            raise ValueError(f"flow {rule!r}: expected settings like {{requires: [untrusted], sinks: [external], action: ask}}")
        where = f"flow {rule.get('name') or i}"
        for key in set(rule) - _KEYS:
            raise ValueError(f"{where}: unknown setting {key!r}{did_you_mean(key, _KEYS)}")
        if rule.get("action") not in ACTIONS:
            raise ValueError(f"{where}: action must be ask, block or allow, not {rule.get('action')!r}")
        requires, sinks = _listed(rule, "requires", where), _listed(rule, "sinks", where)
        for sink in sinks:
            if sink not in WRITE_CLASSES:
                raise ValueError(f"{where}: unknown sink {sink!r}{did_you_mean(sink, WRITE_CLASSES)}. "
                                 f"Known: {', '.join(sorted(WRITE_CLASSES))}")
        for label in requires:  # a policy may use labels of its own, so only a near miss of a known one is an error
            if label not in LABEL_TEXT and did_you_mean(label, LABEL_TEXT):
                raise ValueError(f"{where}: unknown label {label!r}{did_you_mean(label, LABEL_TEXT)}")
        out.append({**rule, "name": str(rule.get("name") or f"flow-{i}"), "requires": requires, "sinks": sinks})
    return out
