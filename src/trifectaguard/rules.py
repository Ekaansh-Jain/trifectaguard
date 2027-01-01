"""
Declarative tool policies: which tools bring labelled data INTO the session
(`reads`) and which send data OUT of it (`writes`, a destination class).

A policy is a YAML file, either a bundled preset (trifectaguard/policies/<name>.yaml)
or a path. Each tool entry is one variant or an ordered list of variants; the
first variant whose `when` conditions hold decides the tool's role:

    tools:
      get_file_contents:
        - when: {"{owner}/{repo}": $public_repos}   # template over the call args
          reads: [untrusted]
        - reads: [untrusted, private]                # fallback: assume private
      add_issue_comment:
        - when: {"{owner}/{repo}": $private_repos}
          writes: internal
        - writes: public

Condition values are glob patterns (case-insensitive); `$name` expands to a list
from the policy's `vars`, which the gateway config can override per server. A
list-valued argument (e.g. `paths`) matches if any element does; "" matches an
absent or empty argument.

Labels are free-form, but the default flow rules understand:
  untrusted — content a third party could have written (issues, web pages)
  private   — data the user would not publish (private repos, local files)
  secret    — credentials (set by the engine when it sees secret values)
Write classes: public | external | internal | local | exec | privileged
(grants access / changes an account) | destructive (deletes) | unknown.

A sink can name its `destination` args (recipients, IBAN, URL, …) so the engine
can check where the destination came from: the user, trusted data, or text an
attacker could have written. Set `destination_carries_data: true` for fetch-like
tools whose destination (a URL) can itself smuggle data out.

A policy can borrow from a bundled one: `extends: claude-code` takes over its `vars`
(your own `vars` win), and a tool entry `{like: Bash}` is judged exactly as that
policy's `Bash`. Tools you don't list are not inherited.

`vars` replace a list. To add to it instead, put a + in front: `"+trusted_hosts": [git.corp.example]`.

A tool that runs shell commands: `{classifier: shell}`. The command is read from the argument `command` (or `cmd`,
`script`, or the only text it is given); name another with `argument:`.

This module knows nothing about MCP, so the same policies can guard any agent's
tool calls.
"""
import fnmatch
import functools
import shlex
import string
from dataclasses import dataclass
from pathlib import Path

import yaml

from .flows import WRITE_CLASSES, did_you_mean
from .shell import analyze

PRESET_DIR = Path(__file__).parent / "policies"
VARIANT_KEYS = {"when", "unless", "reads", "writes", "destination", "destination_carries_data", "approve_by", "classifier",
                "argument"}
SHELL_PRESET = "claude-code"  # whose `vars` hold the lists of programs and paths that reading a command needs
COMMAND_ARGS = ("command", "cmd", "script")


@dataclass(frozen=True)
class Role:
    reads: frozenset = frozenset()
    writes: str | None = None  # destination class, or None if not a sink
    rule: str = ""  # which policy entry matched, for the audit log
    conditional: bool = False  # the entry has several variants (role depends on args)
    destination: tuple = ()  # arg names naming where the data/action goes
    destination_carries_data: bool = False  # e.g. a URL that can encode data
    dest_values: tuple = ()  # destinations found by parsing the call itself (hosts in a Bash command)
    trusted_dests: tuple = ()  # the subset the policy vouches for (a configured git remote)
    # An unclassified or Bash call whose text shows no way to smuggle data past the leak check. With
    # soften_session_secret such a call asks instead of blocking once the session has read credentials.
    softenable: bool = False
    written: tuple = ()  # files a Bash command writes, as far as its text shows
    secret_mention: bool = False  # a Bash call counted as reading credentials only because code it runs mentions them
    scope: tuple = ()  # what an approval covers besides the destinations: `approve_by`, and the files read to judge a command
    unnamed: bool = False  # part of a Bash command sends data somewhere it doesn't say: see Analysis.unnamed
    shell: bool = False  # judged by reading a command, which can do anything: see FlowEngine.approve
    command: str = ""  # the command it was judged by

    @property
    def unclassified(self) -> bool:
        return self.rule == "unclassified"


# A tool no policy mentions: its output could say anything and it could send
# data anywhere, so assume the worst on both sides.
UNCLASSIFIED = Role(frozenset({"untrusted"}), "unknown", "unclassified", softenable=True)


class _Args(string.Formatter):
    """str.format over tool args that renders missing keys as ''."""

    def get_value(self, key, args, kwargs):
        return kwargs.get(key, "")


_FMT = _Args()


def _argument(key: str, args: dict):
    """An argument by name, or several joined as the policy writes them ("{owner}/{repo}")."""
    return _FMT.format(key, **args) if "{" in key else args.get(key, "")


def _glob_any(value, patterns) -> bool:
    values = value if isinstance(value, (list, tuple)) else [value]
    # an absent/empty argument matches the pattern "" (e.g. no participants)
    values = ["" if v is None else str(v) for v in values] or [""]
    # policy globs are written with "/": a Windows path (C:\Users\me\.ssh\id_rsa) must match them too
    values += [v.replace("\\", "/") for v in values if "\\" in v]
    return any(
        fnmatch.fnmatchcase(v.lower(), str(p).lower())
        for v in values
        for p in patterns
    )


@functools.lru_cache(maxsize=64)
def _read_policy(path: str) -> dict:
    return yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}


def _policy_path(spec: str) -> Path:
    path = Path(spec).expanduser()
    if not path.suffix:
        path = PRESET_DIR / f"{spec}.yaml"
    if not path.exists():
        presets = sorted(p.stem for p in PRESET_DIR.glob("*.yaml"))
        raise FileNotFoundError(f"no policy {spec!r} (presets: {', '.join(presets)})")
    return path


def _extended(doc: dict) -> dict:
    """Resolve `extends: <policy>` and `{like: <its tool>}` entries into a plain policy document."""
    if "extends" not in doc:
        return doc
    base = _extended(_read_policy(str(_policy_path(doc["extends"]))))
    tools = {}
    for name, entry in (doc.get("tools") or {}).items():
        if isinstance(entry, dict) and "like" in entry:
            if set(entry) != {"like"} or entry["like"] not in base["tools"]:
                raise ValueError(f"tool {name}: `like` stands alone and names a tool of {doc['extends']}, got {entry!r}")
            entry = base["tools"][entry["like"]]
        tools[name] = entry
    return {**{k: v for k, v in doc.items() if k != "extends"},
            "vars": merge_vars(base.get("vars") or {}, doc.get("vars") or {}), "tools": tools}


def _labels(value) -> list:
    """`reads: untrusted` means one label, not 9 letters."""
    return [value] if isinstance(value, str) else list(value or ())


def _check_writes(writes, where: str):
    if writes is not None and writes not in WRITE_CLASSES:
        raise ValueError(f"{where}: unknown writes class {writes!r}{did_you_mean(writes, WRITE_CLASSES)} "
                         f"(known: {', '.join(sorted(WRITE_CLASSES))})")


def merge_vars(base: dict, own: dict) -> dict:
    """own over base; `+name` adds to a list instead of replacing it."""
    out = dict(base)
    for name, value in own.items():
        if str(name).startswith("+"):
            value = [*(out.get(name[1:]) or []), *_labels(value)]
        out[str(name).removeprefix("+")] = value
    return out


def command_text(args: dict, argument: str | None = None) -> str | None:
    """The shell command in a call's arguments; None when it can't be told which one that is. A command given as a list
    of words (`["bash", "-lc", "…"]`) is joined the way a shell would write it."""
    names = [argument] if argument else [n for n in COMMAND_ARGS if args.get(n)]
    if not names:
        names = [k for k, v in args.items() if v and isinstance(v, (str, list, tuple))]
        if len(names) != 1:
            return None if names else ""
    command = args.get(names[0])
    if isinstance(command, (list, tuple)):
        return shlex.join(map(str, command))
    return str(command or "")


class ServerPolicy:
    def __init__(self, name: str, tools: dict, variables: dict, default: Role = UNCLASSIFIED):
        self.name = name
        self.default = default
        self._exact: dict[str, list] = {}
        self._globs: list[tuple[str, list]] = []  # (pattern, variants), in file order
        for key, entry in (tools or {}).items():
            variants = [self._variant(f"policy {name}: tool {key}", v) for v in (entry if isinstance(entry, list) else [entry])]
            if any(c in key for c in "*?["):
                self._globs.append((key, variants))
            else:
                self._exact[key] = variants
        reads_commands = any(v.get("classifier") for _, vs in self.entries() for v in vs)
        # without the lists of programs and paths every command would look harmless
        self.vars = merge_vars(_read_policy(str(_policy_path(SHELL_PRESET)))["vars"] if reads_commands else {}, variables or {})
        for key, variants in self.entries():
            for name_ in _var_names(variants):
                if name_ not in self.vars:
                    raise ValueError(f"policy {name}: tool {key}: ${name_} isn't in vars{did_you_mean(name_, self.vars)}")

    @staticmethod
    def _variant(where: str, v) -> dict:
        if not isinstance(v, dict):
            raise ValueError(f"{where}: expected settings like {{reads: [untrusted]}}, got {v!r}")
        for key in sorted(set(v) - VARIANT_KEYS, key=str):
            raise ValueError(f"{where}: unknown setting {key!r}{did_you_mean(key, VARIANT_KEYS)} "
                             f"(known: {', '.join(sorted(VARIANT_KEYS))})")
        _check_writes(v.get("writes"), where)
        if v.get("classifier") not in (None, "shell"):
            raise ValueError(f"{where}: unknown classifier {v['classifier']!r} (known: shell)")
        return {**v, **{key: _labels(v[key]) for key in ("reads", "destination", "approve_by") if key in v}}

    @classmethod
    def load(cls, spec: str, variables: dict | None = None) -> "ServerPolicy":
        path = _policy_path(spec)
        return cls.from_dict(_read_policy(str(path)), variables, default_name=path.stem)

    @classmethod
    def from_dict(cls, doc: dict, variables: dict | None = None, default_name: str = "policy") -> "ServerPolicy":
        """A policy given inline, in the same shape as a policy file."""
        doc = _extended(doc)
        name, default = doc.get("name", default_name), UNCLASSIFIED
        if "unclassified" in doc:
            u = doc["unclassified"] or {}
            _check_writes(u.get("writes"), f"policy {name}: unclassified")
            default = Role(frozenset(_labels(u.get("reads"))), u.get("writes"), UNCLASSIFIED.rule, softenable=True)
        return cls(name, doc.get("tools"), merge_vars(doc.get("vars") or {}, variables or {}), default)

    def entries(self) -> list[tuple[str, list]]:
        """(tool name or pattern, its variants), in the order they are tried."""
        return [*self._exact.items(), *self._globs]

    def variants(self, tool: str) -> tuple[str, list] | None:
        """(the entry that covers a tool, its variants); None when nothing in the policy does."""
        if tool in self._exact:
            return tool, self._exact[tool]
        return next(((p, vs) for p, vs in self._globs if fnmatch.fnmatchcase(tool, p)), None)

    def classified(self, tool: str) -> bool:
        return self.variants(tool) is not None

    def role(self, tool: str, args: dict, context: dict | None = None) -> Role:
        """context: session facts the Bash classifier may use (which files the agent wrote after untrusted content)."""
        found = self.variants(tool)
        if found is None:
            return self.default
        key, variants = found
        if variants and variants[0].get("classifier") == "shell":  # read the command instead of matching its text
            return self._shell_role(f"{self.name}:{key}[shell]", command_text(args, variants[0].get("argument")), context)
        for i, v in enumerate(variants):
            if self._holds(v.get("when"), args) and not self._holds(v.get("unless"), args, empty=False):
                return Role(
                    frozenset(v.get("reads", [])),
                    v.get("writes"),
                    f"{self.name}:{key}" + (f"#{i}" if len(variants) > 1 else ""),
                    len(variants) > 1,
                    tuple(v.get("destination", ())),
                    bool(v.get("destination_carries_data", False)),
                    scope=tuple(_argument(a, args) for a in v.get("approve_by", ())),
                )
        # every variant was conditional and none matched: fall back to the
        # conservative default rather than silently treating it as harmless
        d = self.default
        return Role(d.reads, d.writes, f"{self.name}:{key}:no-variant", True, softenable=d.softenable)

    def _shell_role(self, rule: str, command: str | None, context: dict | None) -> Role:
        if command is None:  # several arguments, none known to be the command: it could be anything
            return Role(frozenset({"private", "untrusted"}), "unknown", rule, True, unnamed=True, shell=True)
        a = analyze(command, {**self.vars, **(context or {})})
        return Role(frozenset(a.reads), a.writes, rule, True, dest_values=tuple(a.hosts), trusted_dests=tuple(a.trusted),
                    softenable=not a.carries, written=tuple(a.written), scope=tuple(a.scripts),
                    secret_mention="secret" in a.reads and not a.sure, unnamed=a.unnamed, shell=True, command=command)

    def _holds(self, cond: dict | None, args: dict, empty: bool = True) -> bool:
        if not cond:
            return empty
        for key, patterns in cond.items():
            if not _glob_any(_argument(key, args), self._expand(patterns)):
                return False
        return True

    def _expand(self, patterns) -> list:
        patterns = patterns if isinstance(patterns, list) else [patterns]
        out = []
        for p in patterns:
            if isinstance(p, str) and p.startswith("$"):
                value = self.vars.get(p[1:]) or []
                out.extend([value] if isinstance(value, str) else value)  # `public_repos: me/site` means one
            else:
                out.append(p)
        return out


def _var_names(variants: list) -> set[str]:
    """The $names that the conditions of a tool entry use."""
    return {p[1:] for v in variants for cond in (v.get("when"), v.get("unless")) for patterns in (cond or {}).values()
            for p in (patterns if isinstance(patterns, list) else [patterns]) if isinstance(p, str) and p.startswith("$")}
