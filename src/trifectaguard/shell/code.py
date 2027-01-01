"""Source code inside a command or script: network use, code built at run time, credentials, files written."""
import ast
import os
import re
import shlex

from .paths import TEMPLATE_FILE, path_matches

DYNAMIC_MODULES = {"subprocess", "importlib", "ctypes", "marshal", "pty", "multiprocessing"}
# In a script that sits on disk (not a one-liner), running other programs and forking workers is
# ordinary; what the command line of those programs is gets analyzed instead.
SCRIPT_DYNAMIC_MODULES = DYNAMIC_MODULES - {"subprocess", "multiprocessing"}
_FORMAT_FIELD = re.compile(r"\{[^{}]*\}")


def _const_command(node, consts: dict | None = None) -> str | None:
    """The shell command line a call like subprocess.run(…) or os.system(…) is given, with every
    part that isn't a literal written as $x. None when even the program isn't a literal. `consts` are names
    the script binds once, to a literal (`Q = "query{…}"`)."""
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
        return " ".join(w if "$x" in w else shlex.quote(w) for w in words)
    return None


# parts of network libraries that only build or parse a value; sending it takes another call, which is seen
_INERT_CALLS = {"Headers", "URL", "QueryParams", "Cookies", "Timeout", "Limits"}


def _once_bound(tree) -> dict:
    """{name: text} for names a script binds exactly once anywhere, to a string literal."""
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


_OTHER_NET = re.compile(r"IO::Socket|\bLWP\b|HTTP::Tiny|Net::(?:HTTP|FTP|SMTP|Telnet)|\b(?:TCP|UDP)Socket\b|\bfsockopen\b|"
                        r"\bpfsockopen\b|\bstream_socket_client\b|\bcurl_init\b|open-uri|URI\.open|\bztcp\b|/inet/(?:tcp|udp)|"
                        r"require\s*\(?\s*['\"]socket['\"]|require\s*\(?\s*['\"]net/http['\"]|file_get_contents\(\s*['\"]https?:")
SCRIPT_SECRET = re.compile(r"load_dotenv|dotenv_values|[\"'/]\.env[\"'.\w]|id_rsa|id_ed25519|\.aws/|\.ssh/|\.netrc|"
                            r"credentials\.json|\.git-credentials|keychain|getpass|\.npmrc|\.pypirc", re.I)
_SCRIPT_EGRESS = re.compile(r"\b(?:curl|wget|nc|ncat|netcat|socat|ssh|scp|sftp|rsync)\s+[-\w./:@$\"'{]")
ENV_DUMP = re.compile(r"(?<!\bin )os\.environ(?!\s*\[)(?!\s*\.\s*(?:get|pop|setdefault|update|__contains__|__getitem__)\b)|\bgetenv\s*\(\s*\)|process\.env(?!\s*[.\[])|"
                       r"\bENV\.(?:to_h|each|to_a)\b|\$_ENV\b|\benviron\s*\(\s*\)")


def text_verdict(code: str, v: dict) -> str | None:
    """'dynamic' | 'network' | None for code that isn't Python, from text markers."""
    markers = [m for m in v.get("dynamic_code_markers", []) if m not in ("subprocess", "os.system", "os.popen",
                                                                          "child_process")]
    if dynamic_marker(code, markers):
        return "dynamic"
    if uses_network(code, v.get("network_modules", [])) or _SCRIPT_EGRESS.search(code):
        return "network"
    return None


_WRITE_TARGETS = [
    re.compile(r"""\bopen\(\s*r?['"]([^'"\n]{1,200})['"]\s*,\s*(?:mode\s*=\s*)?['"][^'"\n]*[wax][^'"\n]*['"]"""),
    re.compile(r"""\bPath\(\s*r?['"]([^'"\n]{1,200})['"]\s*\)\s*\.\s*(?:write_text|write_bytes)\("""),
    re.compile(r"""\bPath\(\s*r?['"]([^'"\n]{1,200})['"]\s*\)\s*\.\s*open\(\s*['"][^'"\n]*[wax]"""),
    re.compile(r"""\b(?:writeFile|appendFile)(?:Sync)?\(\s*['"]([^'"\n]{1,200})['"]"""),
]


def literal_writes(code: str) -> list[str]:
    """Paths that inline code writes to by name: `open("~/.bashrc", "w")`, `Path("x").write_text(…)`. A path that
    only appears somewhere in code that writes files (a string being patched into a config) isn't one."""
    out = []
    for rx in _WRITE_TARGETS:
        out += [os.path.normpath(os.path.expanduser(m.group(1))) for m in rx.finditer(code)]
    return out


_WRITES_FILES = re.compile(r"open\([^)]*['\"][wax]b?\+?['\"]|\.write_text\(|\.write_bytes\(|writeFile(?:Sync)?\(|"
                           r"appendFile(?:Sync)?\(|shutil\.(?:copy\w*|move)\(|os\.(?:rename|replace)\(")
_PATH_LITERAL = re.compile(r"""['"]([^'"\s]{1,200})['"]""")


def code_writes(code: str) -> list[str]:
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


# `process.env.PORT` is one setting, not a dotenv file; `process.env.API_KEY` is still a credential
_JS_ENV = re.compile(r"\b(?:process|import\.meta|Deno|Bun)\.env\b(?!\s*(?:\.\s*|\[\s*['\"])\w*(?:key|token|secret|passw|pwd|cred|auth))",
                     re.I)


def has_marker(code: str, markers) -> bool:
    """A credential marker in code, as a whole name: `.env` is a dotenv file, `.environ` and `process.env.PORT` aren't."""
    code = _JS_ENV.sub("process", code)
    return any(re.search(re.escape(m) + (r"(?![A-Za-z0-9_])" if m[-1:].isalnum() else ""), code, re.I) for m in markers)


def _without_long_strings(code: str) -> str:
    """Python source without its string constants of more than one line: text the script writes or replaces, not
    code it runs (a command given to subprocess is judged on its own). Anything else is returned as it is."""
    if "\'\'\'" not in code and '"""' not in code and "\\n" not in code:
        return code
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


def surely_secret(code: str, v: dict) -> bool:
    """The code names a credential file as a path, loads a dotenv file, asks a keychain or dumps the environment,
    rather than only containing such a word (a script that has `keychain` in a message, an edit to a README)."""
    code = _without_long_strings(code)
    return bool(ENV_DUMP.search(code) or re.search(r"\b(?:load_dotenv|dotenv_values)\s*\(|dotenv['\"]?\)?\.config\s*\(|"
                                                    r"find-(?:generic|internet)-password|get_password\s*\(", code)
                or any(path_matches(os.path.expanduser(m.group(1)), v.get("secret_paths", [])) and not TEMPLATE_FILE.search(m.group(1))
                       and re.search(r"[./~]", m.group(1)) for m in _PATH_LITERAL.finditer(code)))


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


def dynamic_marker(code: str, markers: list[str]) -> bool:
    return any(_calls_function_constructor(code) if m == "Function(" else m in code for m in markers)


VALUE_OPTS = {"-W", "-X", "-r", "--require", "-I", "-M", "-o", "-O", "--rcfile", "--import", "--env-file",
               "--loader", "--check-hash-based-pycs", "-C"}
# ---- what a command's arguments say, whichever program it is -------------------------------------------
# The program lists name the programs that send things; an unlisted program (openssl, hping3, restic, a
# wrapper like `sshpass` or `busybox`) still shows where it goes and what it carries in its arguments.
_SHELL_C = re.compile(r"^-[A-Za-z]*c[A-Za-z]*$")  # -c, -lc, -ec …
_SHELL_VALUE_OPTS = {"-o", "+o", "-O", "+O", "--rcfile", "--init-file"}


def shell_command_string(args: list[str]) -> str | None:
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


def inline_code(prog: str, args: list[str]) -> str | None:
    """The code of `perl -MIO::Socket::INET -e '…'` or `python3 -u -c '…'`: the flag need not come first."""
    flags = _INLINE_BY_PROG.get(prog)
    if not flags:
        return None
    i = 0
    while i < len(args):
        a = args[i]
        if a in flags:
            return " ".join(args[i + 1:])
        if a in VALUE_OPTS or a in ("-W", "-X", "-I", "-M", "-d", "-C"):
            i += 2
            continue
        if a.startswith("-") and a not in ("-", "--"):
            i += 1
            continue
        return None
    return None
