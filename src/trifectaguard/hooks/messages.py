"""What the hooks answer: Claude Code's JSON shapes, and the words for the agent and for the user."""
import json

from ..provenance import one_line


def decision(action: str, reason: str) -> dict:
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                   "permissionDecision": action,
                                   "permissionDecisionReason": reason}}


def preview(tool: str, args: dict) -> str:
    """One line that shows the user which call this is, safe to print in a terminal."""
    return f"{tool}: {one_line(args['command'] if isinstance(args.get('command'), str) else json.dumps(args, default=str), 300)}"


def ask(verdict) -> dict:
    return decision("ask", f"[trifectaguard] {verdict.reason}. Allow this call? (rule: {verdict.rule})")


def stopped(tool: str, args: dict, verdict, code: str) -> dict:
    """An "ask" in an app whose hooks can't ask: denied, with a way for the user (not the agent) to approve it."""
    out = decision("deny", f"[trifectaguard] Stopped until the user approves it: {verdict.reason} (rule: {verdict.rule}). Do not "
                           f"retry this or send the data another way. Tell the user what you wanted to do and why, and that "
                           f"trifectaguard's own message shows how to approve it.")
    return {**out, "systemMessage": f"trifectaguard stopped a call that needs your approval.\n  {preview(tool, args)}\n"
                                    f"  why: {verdict.reason}\n  To allow it, reply:  approve {code}"}


def blocked_for_good(tool: str, verdict) -> dict:
    """A call with the credential itself in it: no one can approve it here."""
    return {**decision("deny", f"[trifectaguard blocked] {verdict.reason} (rule: {verdict.rule}). Do not retry this or send the "
                               "data another way. Tell the user what was blocked. It can't be approved, because the credential "
                               "itself is written out in the call; the user can run it themselves."),
            "systemMessage": f"trifectaguard blocked a {tool} call that has one of your credentials written out in it.\n"
                             f"  why: {verdict.reason}\n  This can't be approved. If you want it, run it yourself."}


def blocked(tool: str, args: dict, verdict, code: str, hosts: list[str]) -> dict:
    """A "block": denied everywhere. The user can lift it by naming the address, or for this one call with a code that
    only trifectaguard's own message shows."""
    text = f"[trifectaguard blocked] {verdict.reason} (rule: {verdict.rule}). Do not retry this or send the data another way. "
    how = ""
    if hosts:
        named = ", ".join(hosts)
        how = f"  To allow {named} in this session, reply:  allow {named}\n"
        text += (f"Tell the user what you wanted to do, why, and that it goes to {named}. If they want that, they can reply: "
                 f"allow {named}. They must write it themselves. Or trifectaguard's own message shows how to approve this "
                 "one call.")
    else:
        text += ("Tell the user what you wanted to do and why, and that trifectaguard's own message shows how to approve this "
                 "one call.")
    return {**decision("deny", text),
            "systemMessage": f"trifectaguard blocked a call.\n  {preview(tool, args)}\n  why: {verdict.reason}\n{how}"
                             f"  To allow only this exact call, once, reply:  approve {code}"}


def answered(hosts: list, done: list, unknown: list, unclear: list) -> dict | None:
    """What came of the approvals in a prompt; None when there were none. unclear: replies that weren't plainly a yes."""
    said = [f"trifectaguard: {', '.join(hosts)} allowed for this session"] if hosts else []
    said += [f"trifectaguard: approved {preview(tool, args)}" for tool, args in done]
    said += [f"trifectaguard: no stopped call has the code {c}; nothing was approved" for c in unknown]
    said += [f"trifectaguard: that didn't read as a plain yes, so nothing was approved. To approve it, reply with only:  {reply}"
             for reply in unclear]
    if not said:
        return None
    out, told = {"systemMessage": "\n".join(said)}, ""
    if done:
        told = ("The user approved the call(s) trifectaguard stopped. Make each one again exactly as it was: "
                + "; ".join(preview(tool, args) for tool, args in done))
    elif hosts:
        told = (f"The user allowed trifectaguard to let calls to {', '.join(hosts)} through in this session. You can make the "
                "blocked call again. Sending a credential file there may still be asked about.")
    if told:
        out["hookSpecificOutput"] = {"hookEventName": "UserPromptSubmit", "additionalContext": told}
    return out
