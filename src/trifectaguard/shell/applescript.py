"""AppleScript given to osascript."""
import re

from . import reader  # a module, not its names: reader and this file need each other
from .effects import Analysis, fold

_APPLESCRIPT_SAFE = re.compile(r"^\s*(?:display\s+(?:notification|dialog|alert)|say|beep|set\s+volume|delay|return|"
                               r"output\s+volume|get\s+volume)\b", re.I)
# `tell application "Safari" to get URL of every tab`: looks at an app; what it shows may be someone else's text
_APPLESCRIPT_LOOKS = re.compile(r'^\s*(?:tell\s+app(?:lication)?\s+"[^"]+"\s+to\s+)?(?:get|count|exists|(?:id|version)\s+of\s+app)\b'
                                r'(?!.*\b(?:do|open|make|set|send|run|click|keystroke|delete|close|quit|execute)\b)[^&]*$', re.I)
_APPLESCRIPT_RISKY = re.compile(r"\b(?:Mail|Messages|Safari|Google Chrome|Firefox|Arc|Brave|Microsoft Outlook|Slack|"
                                r"System Events|Terminal|iTerm2?)\b|open location|https?://|keystroke|key code", re.I)
# `tell app "System Events" to restart` (or shut down, log out, sleep): takes the machine down, sends nothing
_APPLESCRIPT_POWER = re.compile(r'^\s*(?:tell\s+app(?:lication)?\s+"(?:System Events|Finder|loginwindow)"\s+to\s+)?'
                                r'(?:restart|shut\s*down|log\s*out|sleep)\s*$', re.I)
_APPLESCRIPT_FRAME = re.compile(r'^\s*(?:tell\s+app(?:lication)?\s+"(?:System Events|Finder|loginwindow)"|end\s+tell)\s*$', re.I)
_SHELL_STRING = re.compile(r'do shell script\s+("(?:[^"\\]|\\.)*")', re.I)


def applescript(code: str, v: dict, depth: int) -> Analysis:
    """AppleScript can do anything: its `do shell script "…"` strings are analyzed as shell commands; anything
    beyond showing a notification or a dialog is treated as a program of unknown reach."""
    out = Analysis({"private"}, None, [], [], False)
    for m in _SHELL_STRING.finditer(code):
        inner = m.group(1)[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        out = fold(out, reader.analyze(inner, v, depth))
    lines = [ln for ln in re.split(r"[\n;]", code) if ln.strip()]
    power = [ln for ln in lines if _APPLESCRIPT_POWER.search(ln)]
    if power:
        out = fold(out, Analysis({"private"}, "destructive", [], [], False))
        lines = [ln for ln in lines if ln not in power and not _APPLESCRIPT_FRAME.match(ln)]
    if any(_APPLESCRIPT_LOOKS.match(ln) for ln in lines):
        out = fold(out, Analysis({"private", "untrusted"}, None, [], [], False))
    if all(_APPLESCRIPT_SAFE.match(ln) or _APPLESCRIPT_LOOKS.match(ln) for ln in lines):
        return out
    carries = bool(_APPLESCRIPT_RISKY.search(code))
    return fold(out, Analysis({"private"}, "unknown", [], [], carries))
