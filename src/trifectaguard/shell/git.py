"""git and gh command lines: where a push goes, what repoints a remote, which calls only read."""
import re

from .hosts import url_host

GIT_REMOTE_VERBS = {"push", "pull", "fetch", "ls-remote"}
GIT_CONFIG_READS = {"--get", "--get-all", "--get-regexp", "--list", "-l", "--show-origin", "--get-urlmatch"}


def is_forced(args: list[str]) -> bool:
    """`git push` flags and refspecs that overwrite remote history: -f, --force*, +branch, --delete."""
    return any(a in ("-f", "--delete", "-d") or a.startswith("--force") or (not a.startswith("-") and a.startswith("+"))
               for a in args)


def remote_target(args: list[str], remotes: dict) -> str | None:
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


def repoints_remote(args: list[str]) -> bool:
    """`git config <key> <value>` or `git remote rename` that changes where a later push in the same command goes."""
    if args[:2] == ["remote", "rename"]:
        return True
    if args[:1] != ["config"] or any(a.startswith(("--get", "--list")) or a in ("-l", "get", "list") for a in args[1:3]):
        return False
    words = [a for a in args[1:] if not a.startswith("-")]
    return any(_GIT_REPOINTS.match(a) for a in words[:-1])  # a key with nothing after it is being read


_GIT_VALUE_OPTS = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env"}
# settings that run a program or send a push somewhere else, given for one command: `git -c core.sshCommand=… fetch`
GIT_RUNS = re.compile(r"^(?:core\.(?:sshcommand|hookspath|fsmonitor|pager|editor|askpass)|alias\.|credential\.|gpg\.|"
                       r"url\.|remote\.|protocol\.|http\.proxy|filter\.|diff\.external|sequence\.editor|pager\.)", re.I)


def split_globals(args: list[str]) -> tuple[list[str], list[str], list[str]]:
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
GIT_ENV = re.compile(r"\bGIT_(?:DIR|COMMON_DIR|CONFIG\w*)=")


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
    host = url_host(endpoint) if "://" in endpoint else None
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


def gh_reads(args: list[str]) -> bool:
    """`gh api` that only reads, `gh pr view`, `gh repo list`, `gh search …`: reading GitHub, not changing it."""
    words = [a for a in args if not a.startswith("-")]
    if not words:
        return False
    if words[0] == "api":
        return _gh_api_reads(args[args.index("api") + 1:])
    if words[0] in ("search", "status"):
        return True
    return len(words) > 1 and words[1] in _GH_READ_VERBS
