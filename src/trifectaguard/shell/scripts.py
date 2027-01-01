"""What a command would run from files: scripts, Makefile targets, npm scripts, packages installed from a URL."""
import json
import os
import posixpath
import re

from . import reader  # a module, not its names: reader and this file need each other
from .code import SCRIPT_SECRET, VALUE_OPTS, inspect_python, surely_secret, text_verdict
from .effects import Analysis, fold, scoped
from .hosts import LOOPBACK, literal_hosts, url_host
from .paths import matches, read_file, resolve, worth_reading
from .syntax import INLINE_FLAGS, SHELLS, program_as_typed


def code_effects(text: str, lang: str, args: list[str], v: dict, depth: int) -> Analysis:
    """What a script's text does: a shell script is analyzed like a command; other languages by what
    they import and call, the programs they run, and the hosts they name."""
    if lang == "shell":
        return reader.analyze(text, v, depth)
    nets = v.get("network_modules", [])
    commands: list[str] = []
    verdict = inspect_python(text, nets, commands) if lang == "python" else "unparsed"
    if verdict == "unparsed":
        verdict = text_verdict(text, v)
    reads, writes, hosts, trusted, carries = {"private"}, None, [], [], False
    if SCRIPT_SECRET.search(text):
        reads.add("secret")
    literal = literal_hosts(text)
    if verdict == "dynamic":
        writes = "unknown"
        carries = "secret" in reads  # opaque code that also reads credentials: nothing says where they go
    elif verdict == "network":
        given = [a for a in args if "://" in a or "$" in a]  # a URL passed in on the command line
        own_machine = literal and all(LOOPBACK.match(h) for h in literal) and not any(
            "$" in a or not LOOPBACK.match(url_host(a) or "") for a in given)
        if own_machine:
            trusted += literal  # an integration test against localhost
        else:
            writes, hosts = "external", literal
    out = Analysis(reads, writes, hosts, trusted, carries, sure="secret" in reads and surely_secret(text, v))
    for c in commands:
        out = fold(out, reader.analyze(c, v, depth))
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
                i += 2 if a in VALUE_OPTS else 1
                continue
            return a, ("shell" if prog in SHELLS else _INTERP_LANG[prog])
        return None
    head = program_as_typed(words)
    if "/" in head and not head.startswith("-"):
        return head, None  # ./run.sh, /opt/tools/sync
    return None


def script_run(words, prog, args, written, v, depth, proxies=frozenset()) -> Analysis | None:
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
            return scoped("script", resolve(path, v) or path, code_effects(text, "other", args, v, depth + 1))
    else:
        if not worth_reading(path, v):
            return None
        text = read_file(path, v)
        if text is None:
            return None  # no such file (it will fail) or nothing to resolve it against
    return scoped("script", resolve(path, v) or path,
                   code_effects(text, lang or _shebang_lang(text, path), args, v, depth + 1))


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
        text = read_file(path, v) if worth_reading(path, v) else None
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


def make_effects(args: list[str], v: dict, depth: int) -> Analysis | None:
    recipes = _make_recipes(args, v)
    if not recipes:
        return None
    return scoped("make", os.path.join(v.get("cwd") or "", "Makefile"), reader.analyze(recipes, v, depth + 1))


def package_scripts(prog: str, args: list[str], v: dict) -> list[str]:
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
    text = read_file("package.json", v) if worth_reading("package.json", v) else None
    if text is None:
        return []
    try:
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


_REDIRECT = re.compile(r"^(?:\d*>>?\|?|&>>?)$")


def written_files(prog: str, args: list[str], body: str | None) -> list[tuple[str, str | None]]:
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


# installers that run code from wherever they're pointed (a git URL, a tarball, a custom index)
INSTALLERS = {"pip": {"install"}, "pip3": {"install"}, "pipx": {"install", "run"}, "uv": {"pip", "tool", "add", "run"},
              "npm": {"install", "i", "add", "exec", "x"}, "yarn": {"add", "install", "dlx"},
              "pnpm": {"add", "install", "i", "dlx"}, "bun": {"add", "install", "x"}, "npx": set(), "uvx": set(),
              "bunx": set(), "cargo": {"install", "add"}, "gem": {"install"}, "go": {"get", "install"},
              "brew": {"install"}}
_INDEX_FLAGS = {"--index-url", "-i", "--extra-index-url", "--registry", "--find-links", "-f", "--git", "--index",
                "--default-index", "--repository"}
_REMOTE_SPEC = re.compile(r"^(?:(?:git|hg|svn|bzr)\+|[a-z][a-z0-9+.-]*://|(?:github|gitlab|bitbucket|gist):)", re.I)


def installs_remote_code(prog: str, args: list[str], v: dict) -> tuple[bool, list[str]]:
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
            host = url_host(value) if "://" in value else None
            if host and not matches(host, v.get("trusted_hosts", [])):
                remote, hosts = True, hosts + [host]
            elif prog == "cargo" and flag == "--git":
                remote = True
    for a in specs:
        shorthand = prog in ("npm", "yarn", "pnpm", "bun", "npx", "bunx") and not a.startswith((".", "/", "~", "@")) \
            and re.fullmatch(r"[\w.-]+/[\w.-]+(?:#\S*)?", a)
        if _REMOTE_SPEC.match(a) or shorthand:
            remote = True
            host = url_host(re.sub(r"^(?:git|hg|svn|bzr)\+", "", a)) if "://" in a else None
            if host:
                hosts.append(host)
    return remote, hosts
