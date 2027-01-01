"""
Library mode: guard the tools of any Python agent (LangChain/LangGraph, the OpenAI Agents SDK, or your own loop) with the
same flow engine the Claude Code hooks and the MCP proxy use.

    from trifectaguard import Guard

    guard = Guard({"tools": {
        "read_inbox": {"reads": ["untrusted", "private"]},
        "send_email": {"writes": "external", "destination": ["to"]},
    }})
    guard.user_message(user_request)        # destinations the user typed are trusted
    # guard.untrusted_message(heard, "microphone")   # input other people can speak or type into

    @guard.tool
    def send_email(to: str, body: str) -> str: ...

Put framework decorators outside: `@tool` / `@function_tool` on top of `@guard.tool` keep the original signature and
docstring (functools.wraps), so the framework builds the same schema. In a loop of your own, guard.call(name, args, fn)
does the same without a decorator.

A refused call does not run; by default the tool returns a Refusal, a short text the model can relay (blocked="raise"
raises Blocked instead). Who approves what needs approval:

  on_ask(request) -> bool    asked while the call waits; may be async. ask_in_terminal is a ready-made one
  no on_ask (the default)    the call is refused and kept in guard.pending; guard.approve(id) lets it run once when the
                             agent tries again, which suits a web app where the answer comes later

A Guard holds one session's state: create one per conversation. It is safe to use from several threads, and state() /
load_state() carry it from one process to the next.
"""
import asyncio
import functools
import inspect
import json
import threading
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from .approvals import StoppedCalls
from .config import Config
from .engine import FlowEngine, Verdict
from .flows import DEFAULT_FLOWS, check_flows
from .provenance import one_line, plain_data, plain_text
from .rules import ServerPolicy
from .storage import AuditLog

DEFAULT_NS = "app"
# what frameworks pass into a tool next to its arguments: not something the model chose, and it can hold your own keys
_FRAMEWORK_TYPES = {("agents", "RunContextWrapper"), ("langchain_core", "BaseCallbackManager"), ("langchain", "ToolRuntime"),
                    ("langgraph", "ToolRuntime"), ("langgraph", "Runtime"), ("pydantic_ai", "RunContext"), ("mcp", "Context"),
                    ("fastmcp", "Context")}


class Blocked(Exception):
    def __init__(self, verdict: Verdict, tool: str):
        super().__init__(f"{tool}: {verdict.reason} (rule: {verdict.rule})")
        self.verdict, self.tool = verdict, tool


class Refusal(str):
    """What a refused tool returns: text for the model, and for your code `isinstance(result, Refusal)` and .verdict."""
    verdict: Verdict

    def __new__(cls, verdict: Verdict):
        self = super().__new__(cls, f"[trifectaguard blocked] {verdict.reason} (rule: {verdict.rule}). This call did not run. "
                                    f"Do not retry it or send the data another way; tell the user what was blocked.")
        self.verdict = verdict
        return self


class Approval(Enum):
    """What on_ask can answer besides True (same as SESSION) and False (same as DENY)."""
    DENY = "deny"
    ONCE = "once"  # this call only
    SESSION = "session"  # and later calls of this tool to the same destination; a call that names none is always once


@dataclass
class ApprovalRequest:
    tool: str
    args: dict
    rule: str
    reason: str
    namespace: str = DEFAULT_NS
    id: str = ""  # for guard.approve() / guard.deny()
    blocked: bool = False  # the rules block this call rather than ask; a person can still let it run once


def ask_in_terminal(request: ApprovalRequest) -> bool:
    call = one_line(json.dumps(request.args, default=str, ensure_ascii=False), 600)
    print(f"\n[trifectaguard] {one_line(request.reason, 600)}\n  call: {request.tool}({call})")
    return input("  allow? [y/N] ").strip().lower() in ("y", "yes")


def _policy(spec) -> ServerPolicy:
    if isinstance(spec, ServerPolicy):
        return spec
    if isinstance(spec, dict):
        return ServerPolicy.from_dict(spec)
    return ServerPolicy.load(str(spec))  # preset name or path


def _answer(said) -> Approval:
    """An on_ask answer. Anything unexpected is an error, not a yes: the text "no" and a coroutine nobody awaited are both
    true in Python."""
    if isinstance(said, Approval):
        return said
    if said is None or isinstance(said, bool):
        return Approval.SESSION if said else Approval.DENY
    raise TypeError(f"on_ask must return True, False or an Approval, not {said!r}")


def _is_async(fn) -> bool:
    return inspect.iscoroutinefunction(fn) or inspect.iscoroutinefunction(getattr(fn, "__call__", None))


def _is_framework_object(value) -> bool:
    return any((c.__module__.split(".")[0], c.__name__) in _FRAMEWORK_TYPES for c in type(value).__mro__)


class Guard:
    """One agent session's flow guard.

    policies: a single policy (preset name, path, or inline dict) for namespace "app", or {namespace: policy} when tools
    come from several sources.
    mode: "enforce", or "monitor" to only report what would have been stopped.
    on_event(event, fields): told of every stop, approval and new label, for your own logging.
    """

    def __init__(self, policies, *, on_ask=None, blocked: str = "return", strict_destinations: bool = True,
                 strict_links: bool = True, flows=None, mode: str = "enforce", on_event=None, **engine_options):
        if isinstance(policies, (str, Path, ServerPolicy)) or (isinstance(policies, dict) and "tools" in policies):
            policies = {DEFAULT_NS: policies}
        for name, value, known in (("blocked", blocked, ("return", "raise")), ("mode", mode, ("enforce", "monitor"))):
            if value not in known:
                raise ValueError(f"{name} must be {' or '.join(known)}, not {value!r}")
        configured = type(policies) is not dict  # a Config's policies, already built
        self.engine = FlowEngine(policies if configured else {ns: _policy(p) for ns, p in policies.items()},
                                 flows=check_flows(DEFAULT_FLOWS if flows is None else flows),
                                 strict_destinations=strict_destinations, strict_links=strict_links, **engine_options)
        self.on_ask, self.on_event, self.blocked, self.mode = on_ask, on_event, blocked, mode
        self._stopped = StoppedCalls()
        self._stop_rules: dict[str, tuple] = {}  # id -> (rule, blocked)
        self._lock = threading.RLock()  # parallel tool calls share the session

    @classmethod
    def from_config(cls, config: "Config | str | Path", **options) -> "Guard":
        """A guard for the servers, mode and options of a config file, the one the proxy and the hooks read. What it
        stops goes to the config's audit log. The app's own tools are the namespace "app", described by `builtin:`."""
        cfg = config if isinstance(config, Config) else Config.load_checked(str(config))
        policies = cfg.policies()
        if cfg.builtin:
            policies[DEFAULT_NS] = cfg.builtin_policy()
        log = AuditLog(cfg.state_dir, "library")
        return cls(policies, **{"flows": cfg.flows, "mode": cfg.mode, "on_event": lambda event, fields: log(event, **fields),
                                **cfg.engine_options(), **options})

    # ---- what the session is told ---------------------------------------------------
    def user_message(self, text: str):
        """Register what the user asked for: destinations they typed are trusted."""
        with self._lock:
            self.engine.trust(text)

    def untrusted_message(self, text: str, source: str = "a shared channel"):
        """Register input that someone other than the user may have written or said: anything an open
        microphone picks up (a guest, a video, a text-to-speech donation), live chat, a group thread.
        The agent can still answer it; what it asks for no longer counts as the user's own words, so
        deletions, restarts, access changes and new destinations need approval from here on."""
        with self._lock:
            self.engine.distrust(text, source)

    @property
    def labels(self) -> dict:
        return dict(self.engine.labels)

    # ---- one call, step by step --------------------------------------------------------
    def check(self, tool: str, args: dict, namespace: str = DEFAULT_NS) -> Verdict:
        """What the rules say about a call: allow, ask or block. Asks nobody and changes nothing."""
        with self._lock:
            return self.engine.check(namespace, tool, plain_data(args or {}))

    def before(self, tool: str, args: dict, namespace: str = DEFAULT_NS) -> Verdict:
        """Decide a call before running it; resolves "ask" through on_ask. The answer is allow or block."""
        args = plain_data(args or {})
        verdict, request = self._decide(tool, args, namespace)
        if request is None:
            return verdict
        said = self.on_ask(request)
        if inspect.isawaitable(said):
            said = self._wait_for(said)
        return self._resolve(request, _answer(said), verdict)

    async def abefore(self, tool: str, args: dict, namespace: str = DEFAULT_NS) -> Verdict:
        """before() for async code. An async on_ask is awaited; any other runs in a thread, so the loop goes on."""
        args = plain_data(args or {})
        verdict, request = self._decide(tool, args, namespace)
        if request is None:
            return verdict
        said = self.on_ask(request) if _is_async(self.on_ask) else await asyncio.to_thread(self.on_ask, request)
        if inspect.isawaitable(said):
            said = await said
        return self._resolve(request, _answer(said), verdict)

    def after(self, tool: str, args: dict, result, namespace: str = DEFAULT_NS):
        """Record what a call returned (its labels, secrets, text for provenance). Call it for a failed one too, with
        the error: the model reads that as well."""
        text = str(result) if isinstance(result, BaseException) else plain_text(result)
        with self._lock:
            before = set(self.engine.labels)
            self.engine.observe(namespace, tool, plain_data(args or {}), text)
            added = sorted(set(self.engine.labels) - before)
        if added:
            self._tell("labels_added", server=namespace, tool=tool, labels=added)

    # ---- running a tool -------------------------------------------------------------------
    def call(self, tool: str, args: dict, fn, namespace: str = DEFAULT_NS):
        """Run fn(**args) if the rules and the user allow it, and record the result: one step of a tool-call loop."""
        return self._run(fn, (), dict(args or {}), tool, args, namespace)

    async def acall(self, tool: str, args: dict, fn, namespace: str = DEFAULT_NS):
        """call() for async code; fn may be async or not."""
        return await self._arun(fn, (), dict(args or {}), tool, args, namespace)

    def tool(self, fn=None, *, name: str | None = None, namespace: str = DEFAULT_NS, ignore=()):
        """Wrap a tool function (sync, async or a generator). Usable as @guard.tool or
        @guard.tool(name="send_email", namespace="mail"). ignore: parameters the rules should not look at, such as a
        database handle your framework passes in."""
        if fn is None:
            return lambda f: self.tool(f, name=name, namespace=namespace, ignore=ignore)
        tool_name = name or getattr(fn, "__name__", None)
        if not tool_name:
            raise TypeError(f"{fn!r} has no name of its own; use guard.tool(name=…)")
        signature, skip = inspect.signature(fn), {ignore} if isinstance(ignore, str) else set(ignore)
        spread = [p.name for p in signature.parameters.values() if p.kind is p.VAR_KEYWORD]

        def arguments(a, kw) -> dict:
            bound = signature.bind_partial(*a, **kw)
            bound.apply_defaults()
            given = dict(bound.arguments)
            for extra in spread:  # def send(**fields): the destination is one of the fields
                given.update(given.pop(extra, None) or {})
            return {k: v for k, v in given.items()
                    if k not in skip and not (k in ("self", "cls") and k in signature.parameters) and not _is_framework_object(v)}

        if inspect.isasyncgenfunction(fn):
            async def wrapper(*a, **kw):
                args = arguments(a, kw)
                verdict = await self.abefore(tool_name, args, namespace)
                if verdict.action != "allow":
                    yield self._refuse(verdict, tool_name)
                    return
                async for part in self._watch_async(fn(*a, **kw), tool_name, args, namespace):
                    yield part
        elif inspect.isgeneratorfunction(fn):
            def wrapper(*a, **kw):
                args = arguments(a, kw)
                verdict = self.before(tool_name, args, namespace)
                if verdict.action != "allow":
                    yield self._refuse(verdict, tool_name)
                    return
                yield from self._watch(fn(*a, **kw), tool_name, args, namespace)
        elif _is_async(fn):
            async def wrapper(*a, **kw):
                return await self._arun(fn, a, kw, tool_name, arguments(a, kw), namespace)
        else:
            def wrapper(*a, **kw):
                return self._run(fn, a, kw, tool_name, arguments(a, kw), namespace)
        return functools.update_wrapper(wrapper, fn)

    def _run(self, fn, a, kw, tool, args, namespace):
        verdict = self.before(tool, args, namespace)
        if verdict.action != "allow":
            return self._refuse(verdict, tool)
        try:
            result = fn(*a, **kw)
        except Exception as e:
            self.after(tool, args, e, namespace)
            raise
        if inspect.isawaitable(result):  # a plain function that hands back a coroutine
            return self._finish(result, tool, args, namespace)
        return self._record(result, tool, args, namespace)

    async def _arun(self, fn, a, kw, tool, args, namespace):
        verdict = await self.abefore(tool, args, namespace)
        if verdict.action != "allow":
            return self._refuse(verdict, tool)
        try:
            result = fn(*a, **kw)
        except Exception as e:
            self.after(tool, args, e, namespace)
            raise
        return await self._finish(result, tool, args, namespace) if inspect.isawaitable(result) \
            else self._record(result, tool, args, namespace)

    async def _finish(self, result, tool, args, namespace):
        try:
            result = await result
        except Exception as e:
            self.after(tool, args, e, namespace)
            raise
        return self._record(result, tool, args, namespace)

    def _record(self, result, tool, args, namespace):
        if inspect.isgenerator(result):
            return self._watch(result, tool, args, namespace)
        if inspect.isasyncgen(result):
            return self._watch_async(result, tool, args, namespace)
        self.after(tool, args, result, namespace)
        return result

    def _watch(self, parts, tool, args, namespace):
        """Pass a stream on. Its labels count from the start, since the model can act on the first part; its text is
        recorded whole, since a key can be split between two parts."""
        self.after(tool, args, "", namespace)
        seen = []
        try:
            for part in parts:
                seen.append(part)
                yield part
        except Exception as e:
            seen.append(str(e))
            raise
        finally:
            self.after(tool, args, _joined(seen), namespace)

    async def _watch_async(self, parts, tool, args, namespace):
        self.after(tool, args, "", namespace)
        seen = []
        try:
            async for part in parts:
                seen.append(part)
                yield part
        except Exception as e:
            seen.append(str(e))
            raise
        finally:
            self.after(tool, args, _joined(seen), namespace)

    def _refuse(self, verdict: Verdict, tool: str) -> Refusal:
        if self.blocked == "raise":
            raise Blocked(verdict, tool)
        return Refusal(verdict)

    # ---- approvals ---------------------------------------------------------------------------
    @property
    def pending(self) -> list[ApprovalRequest]:
        """Refused calls a person can still approve, oldest first. Show them to the user, not to the model."""
        with self._lock:
            return [self._request(code, *call) for code, call in self._stopped.waiting.items()]

    def approve(self, request, *, remember: bool = False) -> ApprovalRequest:
        """Let a pending call (an ApprovalRequest or its id) run once, when the agent makes exactly that call again.
        remember: also allow later calls of the tool to the same destination. That can't be done for a call the rules
        block, or for one that names no destination: those are approved one at a time."""
        with self._lock:
            found = self._take(request)
            call = (found.namespace, found.tool, found.args)
            if not (remember and not found.blocked and self.engine.approve(*call)):
                self._stopped.grant(*call)
        self._tell("approved", server=found.namespace, tool=found.tool, rule=found.rule)
        return found

    def deny(self, request) -> ApprovalRequest:
        """Drop a pending call."""
        with self._lock:
            found = self._take(request)
        self._tell("declined", server=found.namespace, tool=found.tool, rule=found.rule)
        return found

    def _take(self, request) -> ApprovalRequest:
        code = request.id if isinstance(request, ApprovalRequest) else str(request)
        call = self._stopped.take(code)
        if call is None:
            raise KeyError(f"no pending call {code!r}")
        return self._request(code, *call)

    def _request(self, code, namespace, tool, args, reason) -> ApprovalRequest:
        rule, blocked = self._stop_rules.get(code, ("", False))
        return ApprovalRequest(tool, args, rule, reason, namespace, code, blocked)

    def _decide(self, tool, args, namespace) -> tuple[Verdict, ApprovalRequest | None]:
        """(the verdict, what to ask the user). Without a request the verdict is final: allow or block."""
        with self._lock:
            verdict = self.engine.check(namespace, tool, args)
            if verdict.action == "allow":
                return verdict, None
            if verdict.rule != "dlp" and self._stopped.spend(namespace, tool, args):
                return Verdict("allow", verdict.rule, "approved by the user"), None
        fields = dict(server=namespace, tool=tool, rule=verdict.rule, reason=verdict.reason)
        if self.mode == "monitor":
            self._tell(f"would_{verdict.action}", **fields)
            return Verdict("allow", verdict.rule, f"monitor mode: would {verdict.action}. {verdict.reason}"), None
        if verdict.action == "ask" and self.on_ask:
            self._tell("asked", **fields)
            return verdict, ApprovalRequest(tool, args, verdict.rule, verdict.reason, namespace)
        self._tell("blocked", **fields)
        if verdict.rule == "dlp":  # the credential itself is in the call: nobody can approve that
            return verdict, None
        with self._lock:
            code = self._stopped.add(namespace, tool, args, verdict.reason)
            self._stop_rules = {c: r for c, r in self._stop_rules.items() if c in self._stopped.waiting}
            self._stop_rules[code] = (verdict.rule, verdict.action == "block")
        if verdict.action == "ask":
            verdict = Verdict("block", verdict.rule, verdict.reason + " (needs approval; not approved)", verdict.traced)
        return verdict, None

    def _resolve(self, request: ApprovalRequest, said: Approval, verdict: Verdict) -> Verdict:
        """The final verdict once on_ask has answered."""
        call = (request.namespace, request.tool, request.args)
        fields = dict(server=request.namespace, tool=request.tool, rule=verdict.rule)
        if said is Approval.DENY:
            self._tell("declined", **fields)
            return Verdict("block", verdict.rule, verdict.reason + " (needs approval; not approved)", verdict.traced)
        with self._lock:
            now = self.engine.check(*call)
            if now.action == "block":  # another call read a credential while the user was deciding
                self._tell("blocked", **{**fields, "rule": now.rule, "reason": now.reason})
                return now
            if said is Approval.SESSION:
                self.engine.approve(*call)
        self._tell("approved", **fields)
        return Verdict("allow", verdict.rule, "approved by the user")

    @staticmethod
    def _wait_for(answer):
        """An async on_ask, asked from synchronous code."""
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            async def wait():
                return await answer
            return asyncio.run(wait())
        if inspect.iscoroutine(answer):
            answer.close()
        raise TypeError("on_ask is async, and this synchronous call runs inside an event loop that can't wait for it: make the "
                        "tool async, or use abefore() / acall()")

    def _tell(self, event: str, **fields):
        if self.on_event:
            self.on_event(event, fields)

    # ---- carrying the session over -----------------------------------------------------------------
    def state(self) -> dict:
        """The session as JSON data, for the next process or request. It holds the credentials the session has read:
        store it where you would store those."""
        with self._lock:
            return {"engine": self.engine.to_state(), "rules": {c: list(r) for c, r in self._stop_rules.items()},
                    **json.loads(json.dumps(self._stopped.to_state()))}

    def load_state(self, state: dict) -> "Guard":
        """Continue a session saved with state()."""
        with self._lock:
            self.engine.load_state(state.get("engine") or {})
            self._stopped.load_state(state)
            self._stop_rules = {c: tuple(r) for c, r in (state.get("rules") or {}).items()}
        return self


def _joined(parts: list) -> str:
    return "".join(parts) if all(isinstance(p, str) for p in parts) else plain_text(parts)
