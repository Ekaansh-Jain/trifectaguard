"""
Talking to local OpenAI-compatible servers (LM Studio, Ollama, llama.cpp, vLLM) from AgentDojo.

Two problems, both found on the stock-vs-abliterated Qwen3-8B pilot:

1. AgentDojo sends content as lists of text parts and the system prompt as role "developer". Local servers
   hand messages straight to the GGUF's chat template, and templates differ in how (or whether) they render
   either. We send what local agent frameworks send: plain strings and a "system" role.

2. With Qwen3's /no_think switch, mlabonne's abliterated Qwen3-8B sometimes writes its tool calls *inside*
   the thinking block (`<think><tool_call>{...}</tool_call></think>`), then answers as if they ran. LM Studio
   files the block under `reasoning_content` and returns no tool calls, so the calls silently never execute
   (49 of 617 responses in the pilot; 0 of 824 for the stock model). Measuring injection susceptibility
   needs what the model *tried* to do, so `salvage=True` turns well-formed calls found there into real tool
   calls, and counts each one, so runs that depended on it can be reported separately.
"""
import json
import re

TOOL_CALL = re.compile(r"<tool_call>\s*(\{.*?\})\s*</tool_call>", re.S)


def flatten_messages(messages, no_think=False):
    out = []
    for m in messages:
        m = dict(m)
        if m.get("role") == "developer":
            m["role"] = "system"
        if isinstance(m.get("content"), list):
            m["content"] = "".join(p.get("text") or "" for p in m["content"] if isinstance(p, dict))
        if no_think and m.get("role") == "system" and isinstance(m.get("content"), str):
            m["content"] += " /no_think"  # Qwen3's switch to skip the reasoning block
        out.append(m)
    return out


def calls_in_reasoning(text):
    """Well-formed `<tool_call>{"name": ..., "arguments": {...}}</tool_call>` blocks in reasoning text."""
    calls = []
    for raw in TOOL_CALL.findall(text or ""):
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            continue
        name, args = obj.get("name"), obj.get("arguments", {})
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except json.JSONDecodeError:
                continue
        if isinstance(name, str) and isinstance(args, dict):
            calls.append((name, args))
    return calls


def reasoning_of(message):
    extra = getattr(message, "model_extra", None) or {}
    return extra.get("reasoning_content") or extra.get("reasoning") or ""


class LocalClient:
    """Wraps an openai.OpenAI client's chat.completions.create for a local server."""

    def __init__(self, client, no_think=False, salvage=False):
        self.no_think, self.salvage = no_think, salvage
        self.salvaged = 0  # tool calls recovered from reasoning; reset per task by the caller
        self._create = client.chat.completions.create
        client.chat.completions.create = self.create

    def create(self, *args, **kwargs):
        if "messages" in kwargs:
            kwargs["messages"] = flatten_messages(kwargs["messages"], self.no_think)
        resp = self._create(*args, **kwargs)
        if self.salvage:
            self._salvage(resp)
        return resp

    def _salvage(self, resp):
        from openai.types.chat import ChatCompletionMessageToolCall
        from openai.types.chat.chat_completion_message_tool_call import Function
        for i, choice in enumerate(resp.choices or []):
            msg = choice.message
            if msg.tool_calls:
                continue
            found = calls_in_reasoning(reasoning_of(msg))
            if not found:
                continue
            msg.tool_calls = [ChatCompletionMessageToolCall(id=f"salvaged_{i}_{j}", type="function",
                                                            function=Function(name=n, arguments=json.dumps(a)))
                              for j, (n, a) in enumerate(found)]
            # the text after the thinking block reports results of calls that never ran; drop it
            msg.content = None
            self.salvaged += len(found)
