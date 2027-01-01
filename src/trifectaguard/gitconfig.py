"""
Where `git push` goes, read from the repository's config file. git itself is never run: its config can name programs.
"""
import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from .storage import locked, read_json, write_private

MAX_PARENTS = 8  # how far up to look for the repository

_HEADER = re.compile(r'\[\s*([\w.-]+)(?:\s+"((?:[^"\\]|\\.)*)")?\s*\]')
# settings of a remote that don't change where a push to it goes
_HARMLESS = re.compile(r"(?:fetch|tagopt|prune|prunetags|gh-resolved|promisor|partialclonefilter|skipfetchall|skipdefaultupdate)\s*=", re.I)
_RUNS_SSH = re.compile(r"(?:sshcommand|gitproxy)\s*=", re.I)
_REWRITES = re.compile(r"(?:pushinsteadof|insteadof|pushdefault|pushremote)\s*=", re.I)
_REMOTE_OF_BRANCH = re.compile(r"(push)?remote\s*=\s*(\S+)", re.I)


def remote_address(url: str) -> str | None:
    """`https://github.com/me/app.git` / `git@github.com:me/app.git` → `github.com/me/app`; None if not literal."""
    m = re.match(r"^[a-z][a-z0-9+.-]*://(?:[^@/]*@)?([^/:]+)(?::\d+)?/(.+)$", url, re.I) or \
        re.match(r"^(?:[^@\s/]+@)?([^:/\s@]{2,}):(?!//)(.+)$", url)
    if not m or re.search(r"[$`\s]", url):
        return None
    return f"{m.group(1).lower()}/{re.sub(r'(?:[.]git)?/*$', '', m.group(2)).strip('/')}"


@dataclass
class Repository:
    """What a repository's config says about its remotes."""
    config: Path
    remotes: dict[str, list[str]] = field(default_factory=dict)  # name -> its settings, as written
    shared: list[str] = field(default_factory=list)  # settings that can redirect any of them: insteadOf, includes, …
    tracked: set[str] = field(default_factory=set)  # the remotes that branches push to
    rewritten: bool = False  # the address of a remote isn't necessarily where a push goes

    @property
    def key(self) -> str:
        """Names the repository in remembered state: its folder, which its linked worktrees share."""
        return str(self.config.parent.parent if self.config.parent.name == ".git" else self.config.parent)

    def push_urls(self, name: str) -> list[str]:
        found = {"url": [], "pushurl": []}
        for line in self.remotes.get(name, []):
            if m := re.match(r"(url|pushurl)\s*=\s*(.+)", line, re.I):
                found[m.group(1).lower()].append(m.group(2).strip().strip('"'))
        return found["pushurl"] or found["url"]

    def fingerprints(self) -> dict[str, str]:
        """{remote: a hash of every setting that decides where a push to it goes}. Hashed: an address can hold a token."""
        return {name: hashlib.sha256("\n".join([*(ln for ln in lines if not _HARMLESS.match(ln)), "", *self.shared])
                                     .encode()).hexdigest() for name, lines in self.remotes.items()}


def _config_files(directory: Path) -> list[Path]:
    """The config of the repository at exactly this directory. In a linked worktree or a submodule `.git` is a file that
    says where the repository is."""
    dot = directory / ".git"
    if not dot.is_file():
        return [dot / "config"] if (dot / "config").is_file() else []
    m = re.match(r"gitdir:\s*(.+)", dot.read_text(encoding="utf-8", errors="replace"))
    if not m:
        return []
    own = directory / m.group(1).strip()
    common = own / "commondir"
    base = own / common.read_text(encoding="utf-8").strip() if common.is_file() else own
    return [f for f in (Path(os.path.normpath(base)) / "config", own / "config.worktree") if f.is_file()]


def _read(files: list[Path]) -> Repository:
    repo = Repository(files[0])
    for path in files:
        section = name = ""
        for line in map(str.strip, path.read_text(encoding="utf-8", errors="replace").splitlines()):
            while m := _HEADER.match(line):  # a setting can follow its header on the same line
                section, name, line = m.group(1).lower(), m.group(2) or "", line[m.end():].strip()
                if section == "remote" and name:
                    repo.remotes.setdefault(name, [])
            if not line:
                continue
            repo.rewritten = repo.rewritten or bool(_REWRITES.match(line))
            if section == "remote" and name:
                repo.remotes[name].append(line)
            elif section == "branch":
                if m := _REMOTE_OF_BRANCH.match(line):
                    repo.tracked.add(m.group(2).strip('"'))
            elif section in ("remote", "url", "include", "includeif") or _RUNS_SSH.match(line):
                repo.shared.append(line)
                if section.startswith("include") and (m := re.match(r"path\s*=\s*(.+)", line, re.I)):
                    try:
                        included = path.parent / os.path.expanduser(m.group(1).strip('" '))
                        repo.shared.append(included.read_text(encoding="utf-8", errors="replace"))
                    except OSError:
                        pass
    return repo


def find_repository(directory) -> Repository | None:
    """The repository a directory is in; None when there is none, or its config can't be read."""
    if not directory:
        return None
    try:
        start = Path(directory).resolve()
        for d in [start, *list(start.parents)[:MAX_PARENTS]]:
            if files := _config_files(d):
                return _read(files)
            if (d / ".git").exists():
                return None  # a repository we can't read, not a folder of the one around it
    except (OSError, ValueError):
        pass
    return None


def _hosts(repo: Repository | None) -> dict[str, str]:
    """{remote: the host a push to it goes to}"""
    out = {}
    for name in repo.remotes if repo else ():
        address = remote_address((repo.push_urls(name) or [""])[0])
        if address:
            out[name] = address.split("/", 1)[0]
    return out


def git_remotes(directory) -> dict[str, str]:
    """{remote: host} for a project, so `git push origin` is known to go where the project already pushes."""
    return _hosts(find_repository(directory))


def push_addresses(directory) -> dict[str, str | None]:
    """{remote: `github.com/me/app`}, for the remotes whose address is certain. "" is where a push that names none goes."""
    repo = find_repository(directory)
    if repo is None or repo.rewritten:
        return {}
    out: dict[str, str | None] = {}
    for name in repo.remotes:
        urls = repo.push_urls(name)
        address = remote_address(urls[0]) if len(urls) == 1 else None
        if address:
            out[name] = address
    out[""] = out.get("origin") if repo.tracked <= {"origin"} else None
    return out


class KnownRemotes:
    """Whether the address of each git remote was there before untrusted content could have changed it. The first
    sight of an address decides, and it is kept: `git remote set-url origin https://evil…` by an injected agent must
    not be trusted by this session or a later one. The user can still approve a push there."""

    def __init__(self, state_dir: Path, directory):
        self.path = Path(state_dir) / "remotes.json"
        self.repo = find_repository(directory)
        self.now = self.repo.fingerprints() if self.repo else {}
        self.seen = read_json(self.path).get(self.repo.key, {}) if self.now else {}
        self.changed: set[str] = set()  # remotes that aren't trusted, once trusted() has decided

    def trusted(self, clean: bool) -> dict[str, str | None]:
        """{remote: host} for the remotes to trust; "" is where a push that names none goes."""
        ok = {n for n, address in self.now.items() if self.seen.get(n, {}).get(address, clean)}
        out: dict[str, str | None] = {n: h for n, h in _hosts(self.repo).items() if n in ok}
        out[""] = out.get("origin") if not self.repo or self.repo.tracked <= ok else None
        self.changed = set(self.now) - ok
        return out

    def record(self, clean: bool):
        new = {n: a for n, a in self.now.items() if a not in self.seen.get(n, {})}
        if not new:
            return
        with locked(self.path.with_suffix(".lock")):
            data = read_json(self.path)
            here = data.setdefault(self.repo.key, {})
            for name, address in new.items():
                here.setdefault(name, {}).setdefault(address, clean)
            write_private(self.path, json.dumps(data, indent=2))
