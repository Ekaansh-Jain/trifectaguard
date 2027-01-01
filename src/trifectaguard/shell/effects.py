"""What a command was found to do, and how two findings combine."""
from typing import NamedTuple

from .paths import canonical

# code that can be read off a script, an AppleScript or a Makefile before it runs
MAX_DEPTH = 3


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


RANK = {"local": 0, "destructive": 1, "exec": 2, "external": 3, "unknown": 4}


def fold(base: Analysis, inner: Analysis | None) -> Analysis:
    """base and inner as one command: all labels, the worse write class, every host."""
    if inner is None:
        return base
    writes = base.writes
    if inner.writes and (writes is None or RANK[inner.writes] > RANK[writes]):
        writes = inner.writes
    return Analysis(base.reads | inner.reads, writes, base.hosts + inner.hosts, base.trusted + inner.trusted,
                    base.carries or inner.carries, base.written + inner.written, base.scripts + inner.scripts,
                    base.sure or inner.sure, sends_unnamed(base) or sends_unnamed(inner))


def sends_unnamed(a: Analysis) -> bool:
    return a.unnamed or (a.writes in ("external", "unknown") and not a.hosts)


def guarded_list(fn, *args) -> list:
    """Reading arguments must never take the hook down either: on an error, nothing is added."""
    try:
        return fn(*args)
    except Exception:  # noqa: BLE001
        return []


def guarded(fn, *args) -> Analysis | None:
    """Reading a file or a Makefile must never take the hook down: when it fails, the command is of unknown reach."""
    try:
        return fn(*args)
    except Exception:  # noqa: BLE001
        return Analysis({"private"}, "unknown", [], [], False)


def scoped(kind: str, path: str, inner: Analysis) -> Analysis:
    """inner, tagged with what an approval of running this file covers: the file and what it does (its write
    class, hosts, whether it reads credentials), so an edit that doesn't change that stays approved and one that
    adds a destination or a credential read asks again."""
    tag = f"{kind}:{canonical(path)}|{inner.writes or ''}|{','.join(sorted(set(inner.hosts)))}|" \
          f"{'secret' if 'secret' in inner.reads else ''}"
    return inner._replace(scripts=inner.scripts + (tag,))
