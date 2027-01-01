"""`trifectaguard inspect`: how every tool of the configured servers is classified. Also starts servers for draft-policy."""
from contextlib import AsyncExitStack

from ..config import Config, ConfigError
from ..proxy.gateway import Gateway, field
from ..proxy.pins import fingerprint
from .draft import params_of


async def server_tools(cfg: Config, only: str | None) -> list:
    """[(server, [{name, params}])] for the servers to draft a policy for."""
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


async def inspect(cfg: Config) -> bool:
    """Print the classification; False when a server didn't start."""
    gw = Gateway(cfg)
    async with AsyncExitStack() as stack:
        await gw.connect(stack)
        unclassified = 0
        for name in gw.upstreams:
            policy = gw.engine.policies.get(name)
            tools = await gw.upstream_tools(name)
            changed, new = gw.pins.diff(name, {t.name: fingerprint(t.name, t.description, field(t, "inputSchema")) for t in tools})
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
        down = [n for n in cfg.servers if n not in gw.upstreams]
        if down:
            print(f"\ndidn't start: {', '.join(down)} (see the messages above)")
        return not down
