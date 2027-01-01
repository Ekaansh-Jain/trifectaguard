"""
Commands that could answer trifectaguard in the user's name, or change what it remembers.
"""
import ast
import re
import textwrap
from pathlib import Path

from ..shell import INTERPRETERS, SHELLS, program, simple_commands, split_heredocs

_LOOKS = {"cat", "ls", "head", "tail", "grep", "rg", "less", "wc", "stat", "jq", "cd", "echo", "printf", "du", "file", "diff"}
_RUNNERS = {"npx", "bunx", "pnpm", "yarn", "npm", "uvx", "uv", "pipx", "xargs", "nohup", "script", "expect", "tmux", "screen"}
_INSTALLERS = {"pip", "pip3", "pipx", "uv"}
# the arguments with which each of these continues a session, or changes what trifectaguard does
_GUARD = ("hook", "hooks-snippet", "mode", "setup", "uninstall", "repin", "--clear")
_AGENTS = {"claude": ("-c", "--continue", "-r", "--resume"), "codex": ("resume",), "gemini": ("-r", "--resume"),
           "trifectaguard": _GUARD, "src.gateway": _GUARD}
_RUNS = re.compile(r"subprocess|\bsystem\s*\(|\bpopen|\bspawn|\bexec|child_process|`", re.I)  # code that starts programs
_CHANGES = re.compile(r"open\s*\(|write|remove|unlink|rmtree|rename|replace\s*\(|\brm\b|copy|move", re.I)  # …or changes files
_IMPORTS_US = re.compile(r"\b(?:import|from)\s+(?:trifectaguard|src\.gateway)\b")
# the parts of trifectaguard that hold or take a person's answers; the rest of the library can't change a session
_ANSWERS = {"hooks", "hook", "approvals", "storage", "cli", "commands", "__main__", "agents", "onboard"}
_RUNS_TEXT = {"import_module", "__import__", "run_module", "run_path", "exec", "eval", "compile"}
_WORD = re.compile(r"[^\s\"'`,;()\[\]|&]+")


def _speaks_for_user(words: list[str]) -> bool:
    """One of _AGENTS, and after it an argument that continues a session or changes trifectaguard. One pass: the text
    can be long, and a hook that times out lets the call through."""
    wanted: set = set()
    for w in words:
        if w.split("=", 1)[0] in wanted:
            return True
        name = w.rsplit("/", 1)[-1].split("@", 1)[0]
        for agent, flags in _AGENTS.items():
            if name in (agent, f"{agent}-code", f"{agent}-cli"):
                wanted.update(flags)
    return False


def _uses_answers(code: str) -> bool:
    """Python that loads the parts of trifectaguard which take a person's answers, not text that mentions them."""
    if "trifectaguard" not in code and "src.gateway" not in code:
        return False
    try:
        tree = list(ast.walk(ast.parse(textwrap.dedent(code))))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return bool(_IMPORTS_US.search(code))
    names = [a.name for n in tree if isinstance(n, ast.Import) for a in n.names]
    names += [f"{n.module or ''}.{a.name}" for n in tree if isinstance(n, ast.ImportFrom) for a in n.names]
    ours = [n.replace("src.gateway", "trifectaguard").split(".") for n in names if re.match(r"(?:trifectaguard|src\.gateway)\b", n)]
    used = {n.attr for n in tree if isinstance(n, ast.Attribute)}
    called = {getattr(n.func, "attr", getattr(n.func, "id", "")) for n in tree if isinstance(n, ast.Call)}
    return any(_ANSWERS & {*parts, *used} or "*" in parts for parts in ours) or bool(called & _RUNS_TEXT)


def tampers(state_dir: Path, command) -> bool:
    """A command that could answer trifectaguard in the user's name or change what it remembers: its own command line,
    its files, or a session of the app continued with a prompt of the agent's (`claude --resume ID -p "allow …"`)."""
    if not isinstance(command, str):
        return False
    names = ("trifectaguard", "src.gateway", "mcp-gateway", str(state_dir))
    if not any(n in command for n in names) and not _speaks_for_user(_WORD.findall(command)):
        return False
    files = re.compile(r"\.mcp-gateway\b|" + re.escape(str(state_dir)))
    shell, heredocs = split_heredocs(command)  # `cat > notes.md <<EOF …`: what it writes isn't run
    for words, _ in simple_commands(shell):
        prog, rest = program(words)
        body = heredocs.pop(0) if "<<" in words and heredocs else None
        text = " ".join([prog, *rest])
        if prog in _LOOKS and ">" not in text:
            continue
        if prog in SHELLS or prog == "eval":  # `bash -c '…'`, `bash <<EOF`: more commands
            inner = " ".join([*rest, body or ""])
            if _speaks_for_user(_WORD.findall(inner)) or files.search(inner):
                return True
        elif prog in INTERPRETERS:
            code = " ".join([*rest, body or ""])
            if (files.search(code) and _CHANGES.search(code)) or any(map(_uses_answers, [*rest, body or ""])) or \
                    (_RUNS.search(code) and _speaks_for_user(_WORD.findall(code))) or \
                    ("-m" in rest and _speaks_for_user(rest[rest.index("-m") + 1:])):  # python -m trifectaguard hook …
                return True
        elif prog in _INSTALLERS and "uninstall" in rest and any("trifectaguard" in a for a in rest):
            return True
        elif files.search(text) or ((prog in _AGENTS or prog in _RUNNERS) and _speaks_for_user([prog, *rest])):
            return True
    return False
