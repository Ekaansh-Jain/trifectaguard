"""
Quiet mode: what the hooks leave to Claude Code's own auto mode.

In auto mode a classifier reviews each call against what the user asked for. A hook that answers "ask" takes the call
away from it and shows the user a prompt instead; a hook that says nothing leaves the call to it. With
`in_auto_mode: quiet` the hooks say nothing unless

  - the stop rests on where something came from. The classifier isn't shown tool results, so it can't know that an
    address came from a web page, that a value is a key the session read, or that `origin` was changed earlier; or
  - the classifier won't review the call: file edits, `rm`, `mv`, `cp`, `sed` in the project, and whatever an allow
    rule approves run without it.

Checked against Claude Code 2.1.348 and code.claude.com/docs/en/permission-modes (2026-12-23).
"""
import fnmatch
import json
import os
import re
from pathlib import Path

from ..shell import program, simple_commands

FILE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
# A command made only of these may run without review: file commands on paths in the working directory, and commands
# that only read. One other program in it (`rm -rf src && python3 x.py`) sends the whole command to the classifier.
# Which paths are in the working directory is Claude Code's to decide, so all of them count here.
_UNREVIEWED = {"mkdir", "touch", "rm", "rmdir", "mv", "cp", "sed",
               "cd", "pushd", "popd", "ls", "pwd", "cat", "head", "tail", "wc", "grep", "rg", "egrep", "fgrep", "echo", "printf",
               "which", "type", "file", "stat", "tree", "du", "df", "date", "whoami", "id", "uname", "sort", "uniq", "diff", "cut",
               "tr", "basename", "dirname", "realpath", "readlink", "true", "false", "test", "[", "[[", "less", "more", "env",
               "printenv", "hostname", "sleep", "find", "fd", "jq", "cmp", "comm", "nl", "tac", "rev", "column", "paste", "seq",
               "md5", "md5sum", "shasum", "sha256sum", "strings", "od", "xxd", "hexdump", "export", "set", "unset", "wait",
               "exit", "return", "ps", "lsof", "git", ""}
_GIT_CHANGES = {"push", "pull", "fetch", "clone", "commit", "reset", "clean", "checkout", "switch", "restore", "rebase", "merge",
                "cherry-pick", "revert", "stash", "rm", "mv", "add", "am", "apply", "submodule", "worktree", "filter-branch"}
# rules auto mode sets aside because they would allow anything
_DROPPED = re.compile(r"^Bash(?:\((?:\*|:\*)?\))?$")


def _allow_rules(project: str) -> list[str]:
    """The allow rules in the settings files. Rules from the command line, an organization or this session's
    "don't ask again" can't be seen from a hook."""
    home = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude")
    files = [home / "settings.json", home / "settings.local.json"]
    if project:
        for d in [Path(project), *list(Path(project).parents)[:8]]:
            files += [d / ".claude" / "settings.json", d / ".claude" / "settings.local.json"]
    out = []
    for f in files:
        try:
            doc = json.loads(f.read_text(encoding="utf-8"))
            out += [r for r in doc["permissions"]["allow"] if isinstance(r, str)]
        except FileNotFoundError:
            continue
        except (KeyError, TypeError):
            continue  # no rules in it
        except (OSError, ValueError):
            out.append("*")  # unreadable: it may allow anything
    return out


def _allowed(tool: str, args: dict, rules: list[str]) -> bool:
    """An allow rule may approve this call, so the classifier may never see it. Errs towards yes."""
    for rule in rules:
        name, _, spec = rule.partition("(")
        if _DROPPED.match(rule) or not (fnmatch.fnmatchcase(tool, name) or tool.startswith(name + "__")):
            continue
        if tool != "Bash" or not spec:
            return True
        first = re.split(r"[\s:*]", spec.rstrip(")"))[0]  # `git push:*`, `npm run test *`: the program is enough
        if not first or any(program(words)[0] == os.path.basename(first) for words, _ in simple_commands(str(args.get("command", "")))):
            return True
    return False


def pushes(args: dict) -> bool:
    return bool(re.search(r"\bgit\b[^\n;|&]*\spush\b", str(args.get("command", ""))))


def reviewed(tool: str, args: dict, project: str) -> bool:
    """Whether Claude Code's classifier is sure to review this call in auto mode."""
    if tool in FILE_TOOLS:
        return False
    if tool == "Bash":
        cmds = [program(words) for words, _ in simple_commands(str(args.get("command", "")))]
        if all(prog in _UNREVIEWED and not (prog == "git" and _GIT_CHANGES & set(rest)) for prog, rest in cmds):
            return False
    return not _allowed(tool, args, _allow_rules(project))
