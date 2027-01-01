"""
The `trifectaguard` command.

Try it (offline, no keys, nothing real runs):
  trifectaguard demo

Protect Claude Code (or Codex, Gemini CLI), and undo it:
  trifectaguard setup [--app codex|gemini] [--enforce] [--project]
  trifectaguard uninstall [--app codex|gemini] [--project]

Audit this machine (read-only; no config needed):
  trifectaguard scan [--json]
  trifectaguard replay [--all] [--since DAYS] [--share] [--json]   # how often would it have stepped in so far?

Protect any MCP app (point its MCP client at `run`):
  trifectaguard run -c gateway.yaml
  trifectaguard run --policy github -- npx -y @modelcontextprotocol/server-github
  trifectaguard inspect -c gateway.yaml         # how is every tool classified?
  trifectaguard repin -c gateway.yaml [--server github]

A server with no preset policy:
  trifectaguard draft-policy -c gateway.yaml [--server NAME]   # or: draft-policy -- npx -y some-server
  trifectaguard draft-policy --tools tools.json                # OpenAI/MCP-style tool definitions

Fewer prompts:
  trifectaguard suggest -c config.yaml            # config ideas from the audit log
  trifectaguard approvals -c config.yaml [--clear] [--project PATH]

The hooks by hand:
  trifectaguard hooks-snippet -c hooks.yaml [--write [SETTINGS]]
  trifectaguard hook -c hooks.yaml                # what the hooks run (reads JSON on stdin)
"""
import argparse
import contextlib
import json
import os
import sys
from pathlib import Path

from . import __version__
from .approvals import ProjectApprovals
from .config import Config, ConfigError
from .hooks.agents import APPS

# Each command imports what it needs when it runs: `hook` is a fresh process per tool call and has to start fast.


def _config(args) -> Config:
    """The config a command was given, or one for a single server given after --."""
    if args.config:
        cfg = Config.load_checked(args.config)
        for warning in cfg.warnings:
            print(f"trifectaguard: warning: {warning}", file=sys.stderr)
        return cfg
    if not args.command:
        raise ConfigError("need -c CONFIG, or an upstream command after --")
    return Config(servers={"upstream": {"command": args.command[0], "args": args.command[1:],
                                        **({"policy": args.policy} if args.policy else {})}})


def _needs_mcp():
    try:
        import anyio
        import mcp  # noqa: F401
    except ImportError:
        raise ConfigError('this needs the MCP extra: pip install "trifectaguard[mcp]"') from None
    return anyio


def _app(args):
    return APPS.get(args.app)  # None: Claude Code


# ---- the commands -------------------------------------------------------------------
def demo(args):
    from .commands.demo import run
    text, good = run(color=sys.stdout.isatty())
    print(text)
    return 0 if good else 1


def setup(args):
    from .commands.setup import setup as run
    run(args.mode, args.project, args.config, _app(args))


def uninstall(args):
    from .hooks.install import remove_hooks, settings_file
    app, settings = _app(args), settings_file(args.project, _app(args))
    if remove_hooks(settings):
        print(f"removed trifectaguard's hooks from {settings} (previous version: {settings.name}.bak). "
              f"Restart {app.label if app else 'Claude Code'}.")
    else:
        print(f"no trifectaguard hooks in {settings}")


def scan(args):
    from .commands.scan import main as run
    return run(as_json=args.json)


def replay(args):
    from .commands import replay as r
    if args.transcripts:
        paths = [Path(t) for t in args.transcripts]
        missing = [str(p) for p in paths if not p.is_file()]
        if missing:
            raise ConfigError(f"{', '.join(missing)}: no such file")
    else:
        paths = r.all_transcripts(args.since, args.exclude) if args.all else r.default_transcripts(Path.cwd())
    paths = [p for p in paths if p.stem not in set(args.exclude)]
    if not paths:
        raise ConfigError("no Claude Code sessions found" + ("" if args.all or args.transcripts else " for this directory")
                          + "; try --all, or pass transcript paths (~/.claude/projects/<project>/*.jsonl)")
    cfg = Config.load_checked(args.config) if args.config else Config(servers={}, builtin={"policy": "claude-code"})
    stats = r.replay(paths, cfg, progress=r.tty_progress)
    print(r.to_json(stats, args.share) if args.json else r.render(stats, share=args.share))


def _hook_config(args) -> str:
    path = args.config or os.environ.get("MCP_GATEWAY_CONFIG")
    if not path:
        raise ConfigError("need -c CONFIG (or MCP_GATEWAY_CONFIG)")
    return path


def hook(args):
    path, app = _hook_config(args), _app(args)
    if app:
        from .hooks.agents import main as run
        run(path, app)
    else:
        from .hooks import main as run
        run(path)


def hooks_snippet(args):
    from .hooks import install
    path, app = _hook_config(args), _app(args)
    Config.load_checked(path)  # fail now, not on the first tool call
    snippet = install.hooks_snippet(path, app)
    if args.write is None:
        print(json.dumps(snippet, indent=2))
        return
    target = Path(args.write).expanduser() if args.write else install.settings_file(False, app)
    print(install.write_hooks(target, snippet, *([app.reload] if app else [])))


def draft_policy(args):
    from .commands import draft
    if args.tools:
        try:
            tools = draft.tools_from_file(args.tools)
        except (OSError, ValueError, KeyError, AttributeError, TypeError) as e:
            raise ConfigError(f"{args.tools}: expected a JSON list of tools ({type(e).__name__}: {e})") from None
        found = [(Path(args.tools).stem, tools)]
    else:
        cfg, anyio = _config(args), _needs_mcp()
        from .commands.inspect import server_tools
        found = anyio.run(server_tools, cfg, args.server)
    for name, tools in found:
        print(draft.render(*draft.draft(tools, name)), end="")


def suggest(args):
    from .commands.suggest import report
    print(report(_config(args)))


def approvals(args):
    from .hooks import preview
    cfg = _config(args)
    store = ProjectApprovals(cfg.state_dir)
    if args.clear:
        store.clear(args.project)
        print(f"cleared remembered approvals for {args.project or 'all projects'}")
        return
    for path in sorted((cfg.state_dir / "sessions").glob("*.json"), key=lambda p: p.stat().st_mtime):
        try:
            asks = json.loads(path.read_text(encoding="utf-8")).get("asks") or {}
        except (OSError, ValueError, AttributeError):
            continue
        for code, (server, tool, call, _) in asks.items():
            print(f"stopped, to allow it reply in that session:  approve {code}   ({server}, session {path.stem})\n"
                  f"  {preview(tool, call)}")
    data = store.load()
    for project, items in data.items():
        if args.project and project != args.project:
            continue
        print(project)
        for server, tool, dests in items:
            print(f"  {server}/{tool} → {', '.join(dests)}")
    if not data:
        print("no remembered approvals (set remember_approvals: project to keep them across sessions)")


def run(args):
    cfg, anyio = _config(args), _needs_mcp()
    from .proxy.gateway import Gateway
    with contextlib.suppress(KeyboardInterrupt):
        anyio.run(Gateway(cfg).serve)


def inspect(args):
    cfg, anyio = _config(args), _needs_mcp()
    from .commands.inspect import inspect as show
    return 0 if anyio.run(show, cfg) else 1


def repin(args):
    from .proxy.pins import PinStore
    cfg = _config(args)
    pins = PinStore(cfg.state_dir / "pins.json")
    if args.server and args.server not in pins.pins:
        raise ConfigError(f"no pinned tools for {args.server!r} (have: {', '.join(sorted(pins.pins)) or 'none'})")
    pins.repin(args.server)
    print(f"cleared pins for {args.server or 'all servers'}; they re-pin on next start")


# ---- the command line -----------------------------------------------------------------
def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="trifectaguard", description=__doc__.split("\n", 2)[2],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version=f"trifectaguard {__version__}")
    sub = ap.add_subparsers(metavar="COMMAND")

    def command(name, run, help, *, config="", upstream=False, app=False):  # noqa: A002
        p = sub.add_parser(name, help=help)
        p.set_defaults(run=run)
        if config or upstream:
            p.add_argument("-c", "--config", help=config or "config file")
        if upstream:
            p.add_argument("--policy", help="policy preset/path for a single upstream given after --")
        if app:
            p.add_argument("--app", choices=["claude", *APPS], default="claude", help="which app (default: claude, for Claude Code)")
        return p

    command("demo", demo, "see it stop three injections (offline, nothing real runs)")
    p = command("setup", setup, "protect Claude Code, Codex or Gemini CLI: writes a config and adds the hooks", app=True,
                config="config file (default ~/.mcp-gateway/hooks.yaml, or codex.yaml / gemini.yaml; an existing one is kept)")
    how = p.add_mutually_exclusive_group()
    how.add_argument("--enforce", dest="mode", action="store_const", const="enforce", help="block and ask")
    how.add_argument("--monitor", dest="mode", action="store_const", const="monitor",
                     help="only log what it would stop (the default for a new config)")
    p.add_argument("--project", action="store_true", help="only this project (.claude/settings.json here)")
    p = command("uninstall", uninstall, "take the hooks out again (your config and logs stay)", app=True)
    p.add_argument("--project", action="store_true", help="only this project (.claude/settings.json here)")
    p = command("scan", scan, "read-only audit of the AI apps on this machine")
    p.add_argument("--json", action="store_true")
    p = command("replay", replay, "run past Claude Code sessions through the hooks (read-only)",
                config="hooks config (default: Claude Code built-in tools only)")
    p.add_argument("transcripts", nargs="*", help="session .jsonl files (default: this directory's sessions)")
    p.add_argument("--all", action="store_true", help="every project's sessions under ~/.claude/projects")
    p.add_argument("--since", type=float, metavar="DAYS", help="only sessions touched in the last DAYS (with --all)")
    p.add_argument("--exclude", action="append", default=[], metavar="SESSION_ID",
                   help="skip a session (repeatable); e.g. the one you are in now")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--share", action="store_true",
                   help="counts only (no commands, paths, project or server names): safe to paste in an issue")
    command("run", run, "the MCP proxy: serve the configured servers through the guard", upstream=True)
    command("inspect", inspect, "how every tool of your servers is classified", upstream=True)
    p = command("repin", repin, "accept changed tool definitions", upstream=True)
    p.add_argument("--server", help="only re-pin this server (default: all)")
    p = command("draft-policy", draft_policy, "propose a policy for a server that has none", upstream=True)
    p.add_argument("--server", help="server in the config to draft for (default: those without a policy)")
    p.add_argument("--tools", help="JSON file of tool definitions instead of a running server")
    command("suggest", suggest, "config ideas from the audit log", upstream=True)
    p = command("approvals", approvals, "stopped calls and remembered approvals", upstream=True)
    p.add_argument("--clear", action="store_true")
    p.add_argument("--project", help="only this project directory")
    p = command("hooks-snippet", hooks_snippet, "the hooks settings block, to paste or --write", config="hooks config", app=True)
    p.add_argument("--write", nargs="?", const="", metavar="SETTINGS",
                   help="merge into a settings file (default: the app's own, such as ~/.claude/settings.json; "
                        "use .claude/settings.json for one project), keeping a .bak copy")
    command("hook", hook, "what the hooks run: one event as JSON on stdin", config="hooks config", app=True)
    return ap


def main(argv: list[str] | None = None):
    for stream in (sys.stdout, sys.stderr):
        # Always write UTF-8: on Windows, piped output otherwise defaults to cp1252,
        # which garbles →, ✓, • for whatever reads it (and can't encode some at all)
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    argv = list(sys.argv[1:] if argv is None else argv)
    cut = argv.index("--") if "--" in argv else len(argv)
    parser = _parser()
    args = parser.parse_args(argv[:cut])
    args.command = argv[cut + 1:]
    if not hasattr(args, "run"):
        parser.print_help()
        sys.exit(2)
    try:
        sys.exit(args.run(args) or 0)
    except ConfigError as e:
        sys.exit(f"trifectaguard: {e}")
