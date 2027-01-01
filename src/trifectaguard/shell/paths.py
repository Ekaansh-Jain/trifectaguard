"""Files and directories a command names: what they resolve to, and which are temporary or worth reading."""
import fnmatch
import os
import re
import tempfile

from .syntax import expand

MAX_FILE = 400_000
TEMPLATE_FILE = re.compile(r"\.(?:example|sample|template|dist)$", re.I)  # `.env.example`: names, not values


def pathlike(arg: str) -> bool:
    if "\n" in arg or len(arg.split()) > 2:
        return False  # a commit message or an echoed sentence that mentions a path, not a path
    return "/" in arg or arg.startswith(".") or "." in os.path.basename(arg)


def path_matches(path: str, globs) -> bool:
    """A file path (relative, ~/…, $HOME/…, absolute) against policy globs, with or without a directory."""
    p = path.lower().replace("\\", "/")  # policy globs use "/"; Windows paths use "\\"
    p = p[2:] if p.startswith("./") else p
    return any(fnmatch.fnmatchcase(p, g.lower()) or fnmatch.fnmatchcase("/" + p, g.lower()) for g in globs)


def matches(text: str, globs) -> bool:
    """Lower-case text against policy globs."""
    return any(fnmatch.fnmatchcase(text, str(g).lower()) for g in globs)


def names_secret_file(arg: str, v: dict) -> bool:
    """An argument that is a path to a credential file; `.env.example` holds names, not values."""
    # not path_matches(): a backslash in an argument is more often a pattern (`grep "\\.env$"`) than a Windows path
    globs, arg_ = v.get("secret_paths", []), arg.lower()
    return pathlike(arg) and not TEMPLATE_FILE.search(arg) and (matches(arg_, globs) or matches("/" + arg_, globs))


def is_absolute(path: str) -> bool:
    """Absolute in the shell's sense: a leading `/` counts on Windows too, where Python 3.13+ no longer says so."""
    return path.startswith("/") or os.path.isabs(path)


def temp_roots() -> list[str]:
    roots = {"/tmp", "/private/tmp", "/var/folders", "/private/var/folders", tempfile.gettempdir(), os.environ.get("TMPDIR", "")}
    return sorted({canonical(r) for r in roots if r and is_absolute(r)})


def is_disposable(args: list[str], v: dict, assigns: dict) -> bool:
    """An `rm -rf` that only touches temp directories or rebuildable output (build/, dist/,
    __pycache__, node_modules …): not worth stopping. Anything it cannot place is not disposable."""
    targets = [a for a in args if not a.startswith("-")]
    if not targets:
        return False
    names = [n.lower() for n in v.get("disposable_paths", [])]
    for raw in targets:
        t = expand(raw, assigns)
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
        if not is_absolute(path) and v.get("in_temp"):
            path = os.path.join(v["cwd"], path)  # `cd /tmp/x && rm -rf out`
        if is_absolute(path):
            real = canonical(path)
            if any(real.startswith(r + os.sep) for r in temp_roots()):
                continue  # strictly inside a temp directory (not the directory itself)
            cwd = v.get("cwd") or ""
            if not (cwd and real.startswith(canonical(cwd) + os.sep)):
                return False  # outside the project and not temp
        if parts[-1].lower() and any(fnmatch.fnmatchcase(parts[-1].lower(), n) for n in names):
            continue
        return False
    return True


def lands_in_temp(target: str, base: str, command: str) -> bool:
    """After this `cd`, relative paths are certainly inside a temp directory. If the directory might not exist, a
    failed `cd` would leave a later `rm -rf src` in the project, so it must exist (or `set -e` / one `&&` chain)."""
    if not any((canonical(base) + os.sep).startswith(r + os.sep) for r in temp_roots()):
        return False
    return os.path.isdir(base) or bool(re.match(r"\s*set -e", command)) or not re.search(r"[;\n|]|(?<!&)&(?!&)", command)


def resolve(path: str, v: dict) -> str | None:
    """An absolute path for a file named in a command, or None when it isn't a plain literal
    or there is no working directory to resolve it against."""
    if not path or re.search(r"[$`*?\[\]{}\\\x00]", path):
        return None
    path = os.path.expanduser(path)
    if is_absolute(path):
        return path
    cwd = v.get("cwd") or ""
    return os.path.join(cwd, path) if cwd else None


def read_file(path: str, v: dict) -> str | None:
    full = resolve(path, v)
    try:
        if not full or not os.path.isfile(full) or os.path.getsize(full) > MAX_FILE:
            return None
        with open(full, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def canonical(path: str) -> str:
    try:
        return os.path.realpath(os.path.expanduser(path))
    except (ValueError, OSError):  # an embedded NUL, a path too long to resolve
        return path


def worth_reading(path: str, v: dict) -> bool:
    """Whether the contents of a file a command runs are worth reading. With the session's record of what the
    agent wrote (v["tainted_files"], set by the engine) only files written after untrusted content entered, or
    kept where other people's code lives, are: a script you wrote yourself isn't re-judged on every run.
    Without that record (a bare analyze() call) every file is read."""
    if "tainted_files" not in v:
        return True
    full = resolve(path, v)
    if not full:
        return False
    real = canonical(full)
    return any(real == t or real.startswith(t.rstrip("/\\") + os.sep) or real.startswith(t.rstrip("/\\") + "/")
               for t in v["tainted_files"]) \
        or path_matches(full, v.get("untrusted_paths", []))


_TOPLEVEL = "git rev-parse --show-toplevel"


def enter_directory(target: str, v: dict, command: str) -> dict:
    """The policy vars after a `cd`. When where it leads can't be told (`cd "$D"`, `cd -`) they are marked `lost`:
    `origin` there may be anyone's, and nothing says a relative `rm -rf` is in a temp directory. The last known
    directory is kept for finding the scripts the command runs."""
    if target.strip("$() ") == _TOPLEVEL:
        return v  # the same repository
    if not re.search(r"\bHOME=", command):
        target = re.sub(r"^\$(?:HOME\b|\{HOME\})", "~", target)
    if re.match(r"^[A-Za-z]:\\", target):
        target = target.replace("\\", "/")
    base = resolve(target, v)
    if not base or (v.get("lost") and not is_absolute(os.path.expanduser(target))):
        return {**v, "lost": True, "in_temp": False}
    return {**v, "cwd": os.path.normpath(base), "lost": False, "in_temp": lands_in_temp(target, base, command)}
