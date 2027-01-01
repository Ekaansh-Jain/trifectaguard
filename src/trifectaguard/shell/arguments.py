"""What a program's arguments say, whichever program it is. The program lists name the programs that send things; an
unlisted one (openssl, hping3, restic, a wrapper like `sshpass`) still shows where it goes in its arguments."""
import os
import re
import shlex

from . import reader  # a module, not its names: reader and this file need each other
from .effects import Analysis, MAX_DEPTH
from .hosts import HTTP_CLIENTS, OPENERS, host_tokens
from .paths import names_secret_file
from .scripts import INSTALLERS
from .syntax import ASSIGNMENT, INTERPRETERS, SHELLS, program, simple_commands

# programs whose arguments are names or text, never a command or a destination to go to
_NAME_ARGS = {"echo", "printf", "git", "gh", "glab", "hub", "grep", "egrep", "fgrep", "rg", "ag", "ack", "sed", "jq", "yq",
              "which", "type", "whereis", "man", "help", "apt", "apt-get", "aptitude", "dpkg", "brew", "port", "dnf", "yum",
              "rpm", "pacman", "apk", "zypper", "snap", "flatpak", "nix", "nix-env", "choco", "scoop", "winget", "pip",
              "pip3", "pipx", "uv", "npm", "npx", "yarn", "pnpm", "bun", "gem", "cargo", "go", "conda", "mamba", "poetry",
              "export", "alias", "unalias", "set", "unset", "declare", "typeset", "readonly", "local", "test", "[", "[[",
              "pytest", "make", "cmake", "tsc", "eslint", "prettier", "ruff", "black", "mypy",
              # shell syntax, not programs: `for f in a.pdf b.pdf; do …`
              "for", "in", "do", "done", "while", "until", "case", "esac", "select", "if", "then", "else", "elif", "fi"}
_QUOTED = re.compile(r"""\\?"((?:[^"\\]|\\.)*)\\?"|'((?:[^'\\]|\\.)*)'""")


def _embedded(text: str) -> list[str]:
    """Strings inside an argument or a piece of code that may be commands: the text itself and its quoted pieces
    (`su -c "curl …"`, `awk 'BEGIN{system("curl …")}'`, `perl -e 'system("curl …")'`)."""
    out = [text]
    for m in _QUOTED.finditer(text):
        piece = m.group(1) or m.group(2)
        if piece and " " in piece and piece not in out:
            out.append(piece)
    return out


def _first_program(text: str) -> str:
    cmds = simple_commands(text)
    return program(cmds[0][0])[0] if cmds else ""


def embedded_commands(texts: list[str], v: dict, depth: int) -> list:
    """Analyses of the commands written inside strings: `su -c "curl …"`, `system("curl …")`. Only a listed
    program or a shell at the start of the string counts, and only when it names a host, reads a credential or
    runs something: a sentence that happens to start with "ssh" doesn't."""
    egress = v.get("egress_programs", [])
    rx = re.compile(r"\b(?:%s)\b" % "|".join(map(re.escape, [*egress, *sorted(SHELLS)])))
    out = []
    for t in texts:
        if len(t) < 8 or not rx.search(t):
            continue
        for piece in _embedded(t):
            first = _first_program(piece)
            if first in egress or first in SHELLS:
                if depth >= MAX_DEPTH:
                    out.append(Analysis({"private"}, "unknown", [], [], False))  # nested too deep to read: assume the worst
                    break
                inner = reader.analyze(piece, v, depth + 1)
                if inner.hosts or "secret" in inner.reads or inner.writes in ("exec", "destructive", "unknown"):
                    out.append(inner)
    return out


def scan_arguments(prog: str, args: list[str], words: list[str], v: dict, depth: int) -> list:
    """What an unlisted program's arguments reveal: a command inside a string (`su -c "curl …"`), a listed program
    after a wrapper (`sshpass -p x ssh host`, `busybox wget …`), a destination in the arguments (`openssl s_client
    -connect host:443`, `restic backup -r rest:http://host/x`). Returns the analyses to fold in."""
    if prog in _NAME_ARGS or prog in INTERPRETERS or prog in OPENERS or prog in HTTP_CLIENTS or prog in INSTALLERS:
        return []
    egress = v.get("egress_programs", [])
    if prog in egress:
        return []
    # (a) a string that is itself a command; also `VAR='curl …' prog`
    out = embedded_commands([*args, *(w.partition("=")[2] for w in words if ASSIGNMENT.match(w))], v, depth)
    # (b) a listed program after an unlisted wrapper, when what follows names a destination
    for i, a in enumerate(args):
        if depth < MAX_DEPTH and os.path.basename(a) in egress and host_tokens(args[i:], v):
            inner = reader.analyze(" ".join(shlex.quote(t) for t in args[i:]), v, depth + 1)
            if inner.writes == "external" or inner.hosts:
                out.append(inner)
            break
    # (c) a destination in the arguments, for a program that isn't known to send anything
    toks = host_tokens(args, v)
    if toks:
        # it can carry data when this command also touches a credential or builds something at run time; a bare
        # `helm repo add x https://…` can't, and is judged like a plain GET to a new host
        carries = any("$" in a or "`" in a or names_secret_file(a, v) for a in args)
        out.append(Analysis({"private"}, "external", toks, [], carries))
    return out
