"""
CLI for the MCP flow-control gateway.

  python -m src.gateway run -c gateway.yaml             # serve (point your MCP client here)
  python -m src.gateway run --policy github -- npx -y @modelcontextprotocol/server-github
  python -m src.gateway inspect -c gateway.yaml         # how is every tool classified?
  python -m src.gateway repin -c gateway.yaml [--server github]

Audit this machine (read-only; no config needed):
  python -m src.gateway scan [--json]
  python -m src.gateway replay [--all] [--since DAYS] [--share] [--json]   # how often would it have stepped in on past Claude Code sessions?

A server with no preset policy:
  python -m src.gateway draft-policy -c gateway.yaml [--server NAME]   # or: draft-policy -- npx -y some-server
  python -m src.gateway draft-policy --tools tools.json                # OpenAI/MCP-style tool definitions

Fewer prompts:
  python -m src.gateway suggest -c config.yaml            # config ideas from the audit log
  python -m src.gateway approvals -c config.yaml [--clear] [--project PATH]

Claude Code hook mode (no proxy; sees your request and Claude Code's own tools):
  python -m src.gateway hooks-snippet -c gateway.yaml   # settings.json block to paste
  python -m src.gateway hooks-snippet -c gateway.yaml --write [SETTINGS]   # or merge it in for you
  python -m src.gateway hook -c gateway.yaml            # what the hooks run (reads JSON on stdin)
"""
import argparse
import contextlib
import json
import os
import re
import sys
from contextlib import AsyncExitStack
from pathlib import Path

from .config import Config, ConfigError

ROOT = Path(__file__).resolve().parents[2]  # the checkout, when run as src.gateway


def load(args) -> Config:
    if args.config:
        return Config.load_checked(args.config)
    if not args.command:
        sys.exit("need -c CONFIG, or an upstream command after --")
    spec = {"command": args.command[0], "args": args.command[1:]}
    if args.policy:
        spec["policy"] = args.policy
    return Config(servers={"upstream": spec})


def _shell_path(path) -> str:
    """A path as one shell word. Claude Code runs hook commands through a shell,
    so a space ("My Project", "C:\\Users\\John Smith") would split it and the hook
    would fail as a non-blocking error: unprotected without anyone noticing.
    Double quotes work in bash, zsh and cmd.exe; Windows paths use forward
    slashes, which Python accepts and no shell treats as an escape."""
    p = str(path)
    if os.name == "nt":
        p = p.replace("\\", "/")
    if re.fullmatch(r"[A-Za-z0-9_@%+=:,./-]+", p):
        return p
    return '"' + re.sub(r'(["$`\\])', r"\\\1", p) + '"'


def hooks_snippet(config_path: str) -> dict:
    """The settings.json "hooks" block that runs hook mode for every tool."""
    config_path = Path(config_path).expanduser().resolve()
    package = __package__ or "src.gateway"
    command = f"{_shell_path(sys.executable)} -m {package} hook -c {_shell_path(config_path)}"
    if package.startswith("src."):  # running from a checkout rather than an installed package
        command = f"cd {_shell_path(ROOT)} && {command}"
    handler = [{"type": "command", "command": command, "timeout": 30}]
    return {"hooks": {
        "UserPromptSubmit": [{"hooks": handler}],
        "PreToolUse": [{"matcher": "*", "hooks": handler}],
        "PostToolUse": [{"matcher": "*", "hooks": handler}],
    }}


def _ours(handler: dict) -> bool:
    cmd = str(handler.get("command", ""))
    return " hook -c " in cmd and ("trifectaguard" in cmd or "src.gateway" in cmd)


def write_hooks(settings: Path, snippet: dict) -> str:
    """Merge trifectaguard's hooks into a Claude Code settings file: other
    settings and other hooks stay, an earlier trifectaguard entry is replaced
    (so running this twice changes nothing), and the old file is kept as .bak."""
    doc = {}
    if settings.exists():
        text = settings.read_text(encoding="utf-8-sig")
        try:
            doc = json.loads(text) if text.strip() else {}
        except ValueError as e:
            raise ConfigError(f"{settings} isn't valid JSON ({e}); fix it first, or paste the output of "
                              f"`hooks-snippet` without --write by hand") from None
        if not isinstance(doc, dict) or not isinstance(doc.get("hooks", {}), dict):
            raise ConfigError(f"{settings}: unexpected layout; paste the output of `hooks-snippet` by hand")
        settings.with_name(settings.name + ".bak").write_text(text, encoding="utf-8")
    hooks = doc.setdefault("hooks", {})
    for event, groups in snippet["hooks"].items():
        kept = []
        for g in hooks.get(event) or []:
            if isinstance(g, dict) and isinstance(g.get("hooks"), list):
                g = {**g, "hooks": [h for h in g["hooks"] if not (isinstance(h, dict) and _ours(h))]}
                if not g["hooks"]:
                    continue
            kept.append(g)
        hooks[event] = kept + groups
    settings.parent.mkdir(parents=True, exist_ok=True)
    tmp = settings.with_name(settings.name + ".tmp")
    tmp.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    tmp.replace(settings)
    backup = " (previous version: " + settings.name + ".bak)" if settings.with_name(settings.name + ".bak").exists() else ""
    return (f"trifectaguard hooks written to {settings}{backup}.\n"
            f"Restart Claude Code (or open /hooks) to load them.")


async def server_tools(cfg: Config, only: str | None) -> list:
    """[(server, [{name, params}])] for the servers to draft a policy for."""
    from .draft import params_of
    from .gateway import Gateway, field
    names = [only] if only else [n for n, s in cfg.servers.items() if not s.get("policy")]
    if only and only not in cfg.servers:
        raise ConfigError(f"no server {only!r} in the config (have: {', '.join(cfg.servers)})")
    if not names:
        raise ConfigError("every server already has a policy; pick one with --server NAME")
    cfg.servers = {n: cfg.servers[n] for n in names}
    gw = Gateway(cfg)
    out = []
    async with AsyncExitStack() as stack:
        await gw.connect(stack)
        for name in names:
            if name not in gw.upstreams:
                raise ConfigError(f"server {name!r} didn't start (see the message above)")
            tools = await gw.upstream_tools(name)
            out.append((name, [{"name": t.name, "params": params_of({"inputSchema": field(t, "inputSchema") or {}})}
                               for t in tools]))
    return out


async def inspect(cfg: Config):
    from .gateway import Gateway, field
    from .pins import fingerprint
    gw = Gateway(cfg)
    async with AsyncExitStack() as stack:
        await gw.connect(stack)
        unclassified = 0
        for name in gw.upstreams:
            policy = gw.engine.policies.get(name)
            tools = await gw.upstream_tools(name)
            fps = {t.name: fingerprint(t.name, t.description, field(t, "inputSchema")) for t in tools}
            changed, new = gw.pins.diff(name, fps)
            print(f"\n{name}  (policy: {policy.name if policy else 'none'}, {len(tools)} tools)")
            print(f"  {'tool':38s} {'reads':28s} {'writes':10s} note")
            for t in tools:
                role = gw.engine.role(name, t.name, {})
                note = []
                if not (policy and policy.classified(t.name)):
                    note.append("UNCLASSIFIED (treated as untrusted + unknown sink)")
                    unclassified += 1
                if role.conditional:
                    note.append("depends on args")
                if t.name in changed:
                    note.append("DEFINITION CHANGED since pinned")
                elif t.name in new:
                    note.append("not pinned yet")
                reads = ",".join(sorted(role.reads)) or "-"
                print(f"  {t.name:38s} {reads:28s} {role.writes or '-':10s} {'; '.join(note)}")
        if unclassified:
            print(f"\n{unclassified} unclassified tool(s): add them to the server's policy "
                  f"to avoid unnecessary prompts.")


def main():
    try:
        _main()
    except ConfigError as e:
        sys.exit(f"trifectaguard: {e}")


def _main():
    for stream in (sys.stdout, sys.stderr):
        # Always write UTF-8: on Windows, piped output otherwise defaults to cp1252,
        # which garbles →, ✓, • for whatever reads it (and can't encode some at all)
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(prog="trifectaguard" if not (__package__ or "").startswith("src.") else "python -m src.gateway")
    sub = ap.add_subparsers(dest="cmd", required=True)
    scan = sub.add_parser("scan", help="read-only audit of the AI apps on this machine")
    scan.add_argument("--json", action="store_true")
    rp = sub.add_parser("replay", help="run past Claude Code sessions through the hooks (read-only)")
    rp.add_argument("transcripts", nargs="*", help="session .jsonl files (default: this directory's sessions)")
    rp.add_argument("-c", "--config", help="hooks config (default: Claude Code built-in tools only)")
    rp.add_argument("--all", action="store_true", help="every project's sessions under ~/.claude/projects")
    rp.add_argument("--since", type=float, metavar="DAYS", help="only sessions touched in the last DAYS (with --all)")
    rp.add_argument("--exclude", action="append", default=[], metavar="SESSION_ID",
                    help="skip a session (repeatable); e.g. the one you are in now")
    rp.add_argument("--json", action="store_true", help="machine-readable output")
    rp.add_argument("--share", action="store_true",
                    help="counts only (no commands, paths, project or server names): safe to paste in an issue")
    for name in ("run", "inspect", "repin", "hook", "hooks-snippet", "suggest", "approvals", "draft-policy"):
        p = sub.add_parser(name)
        p.add_argument("-c", "--config")
        p.add_argument("--policy", help="policy preset/path for a single upstream given after --")
        if name == "repin":
            p.add_argument("--server", help="only re-pin this server (default: all)")
        if name == "draft-policy":
            p.add_argument("--server", help="server in the config to draft for (default: those without a policy)")
            p.add_argument("--tools", help="JSON file of tool definitions instead of a running server")
        if name == "hooks-snippet":
            p.add_argument("--write", nargs="?", const="~/.claude/settings.json", metavar="SETTINGS",
                           help="merge into a Claude Code settings file (default ~/.claude/settings.json; "
                                "use .claude/settings.json for one project), keeping a .bak copy")
        if name == "approvals":
            p.add_argument("--clear", action="store_true")
            p.add_argument("--project", help="only this project directory")
    argv = sys.argv[1:]
    command = []
    if "--" in argv:
        i = argv.index("--")
        argv, command = argv[:i], argv[i + 1:]
    args = ap.parse_args(argv)
    args.command = command

    if args.cmd == "scan":
        from .scan import main as scan_main
        sys.exit(scan_main(as_json=args.json))
    if args.cmd == "replay":
        from .replay import all_transcripts, default_transcripts, render, replay, to_json, tty_progress
        if args.transcripts:
            paths = [Path(t) for t in args.transcripts]
        elif args.all:
            paths = all_transcripts(args.since, args.exclude)
        else:
            paths = default_transcripts(Path.cwd())
        paths = [p for p in paths if p.stem not in set(args.exclude)]
        if not paths:
            sys.exit("no Claude Code sessions found" + ("" if args.all or args.transcripts else " for this directory")
                     + "; try --all, or pass transcript paths (~/.claude/projects/<project>/*.jsonl)")
        cfg = Config.load_checked(args.config) if args.config else Config(servers={}, builtin={"policy": "claude-code"})
        stats = replay(paths, cfg, progress=tty_progress)
        print(to_json(stats, args.share) if args.json else render(stats, share=args.share))
        return

    if args.cmd in ("hook", "hooks-snippet"):
        path = args.config or os.environ.get("MCP_GATEWAY_CONFIG")
        if not path:
            sys.exit("need -c CONFIG (or MCP_GATEWAY_CONFIG)")
        if args.cmd == "hook":
            from .hook import main as hook_main
            hook_main(path)
        else:
            Config.load_checked(path)  # fail now, not on the first tool call
            if args.write:
                print(write_hooks(Path(args.write).expanduser(), hooks_snippet(path)))
            else:
                print(json.dumps(hooks_snippet(path), indent=2))
        return

    if args.cmd == "draft-policy":
        from .draft import draft, render
        if args.tools:
            from .draft import tools_from_file
            try:
                tools = tools_from_file(args.tools)
            except (OSError, ValueError, KeyError, AttributeError, TypeError) as e:
                raise ConfigError(f"{args.tools}: expected a JSON list of tools ({type(e).__name__}: {e})") from None
            print(render(*draft(tools, Path(args.tools).stem)), end="")
            return
        import anyio
        cfg = load(args)
        for name, tools in anyio.run(server_tools, cfg, args.server):
            print(render(*draft(tools, name)), end="")
        return

    cfg = load(args)
    if args.cmd == "suggest":
        from .suggest import report
        print(report(cfg))
        return
    if args.cmd == "approvals":
        from .hook import ProjectApprovals
        store = ProjectApprovals(cfg)
        if args.clear:
            store.clear(args.project)
            print(f"cleared remembered approvals for {args.project or 'all projects'}")
            return
        data = store.load()
        for project, items in data.items():
            if args.project and project != args.project:
                continue
            print(project)
            for server, tool, dests in items:
                print(f"  {server}/{tool} → {', '.join(dests)}")
        if not data:
            print("no remembered approvals (set remember_approvals: project to keep them across sessions)")
        return
    if args.cmd == "run":
        import anyio
        from .gateway import Gateway
        with contextlib.suppress(KeyboardInterrupt):
            anyio.run(Gateway(cfg).serve)
    elif args.cmd == "inspect":
        import anyio
        anyio.run(inspect, cfg)
    elif args.cmd == "repin":
        from .pins import PinStore
        PinStore(cfg.state_dir / "pins.json").repin(args.server)
        print(f"cleared pins for {args.server or 'all servers'}; they re-pin on next start")


if __name__ == "__main__":
    main()
