"""
Text and destinations: turning arguments and results into plain text, and finding a destination in text.

A destination (an email address, a URL, an IBAN, a user) is compared as a whole token, never as a substring:
`smith@gmail.com` is not "in" `john.smith@gmail.com`.
"""
import dataclasses
import enum
import json
import re
from pathlib import PurePath

# How the shell analysis marks a host the command can send more to than its address shows. Approving the plain host
# doesn't approve the marked one.
WITH_DATA = " (with data from your machine in the address)"
WITH_VALUE = " (with a value from your machine in the request)"  # `-H "Authorization: Bearer $KEY"`

_TOKEN = r"a-z0-9_%+\-@"  # characters that continue an address/identifier
_HOST = re.compile(r"(?:[a-z0-9_-]+\.)+[a-z0-9-]+(?=[:/]|$)")
_ADDRESS = re.compile(r"(?<![\w.-])(?:\d{1,3}(?:\.\d{1,3}){3}()|(?:[a-z0-9][a-z0-9-]*\.)+([a-z]{2,}))(?![\w-])", re.I)
_MAILBOX = re.compile(r"^[^<>]*<\s*([^<>\s]+@[^<>\s]+)\s*>$")  # `Bob Smith <bob@corp.example>`
_MAX_DEPTH = 12  # of nested arguments

# some are also real domain endings: an address under those is missed when it is looked for in free text
FILE_ENDINGS = {"py", "js", "ts", "tsx", "jsx", "mjs", "cjs", "json", "jsonl", "md", "txt", "sh", "yml", "yaml", "toml",
                "html", "css", "csv", "log", "lock", "png", "jpg", "jpeg", "svg", "gif", "webp", "pdf", "zip", "gz", "tar",
                "sql", "db", "env", "local", "cfg", "ini", "conf", "xml", "rs", "go", "java", "rb", "php", "pl", "swift",
                "kt", "cpp", "out", "tmp", "bak", "app", "exe", "whl", "ipynb", "parquet", "mp4", "mp3", "wav", "map", "vue",
                "scss", "git", "bin", "gguf", "safetensors", "onnx", "npy", "plist", "sock"}


# ---- text -----------------------------------------------------------------------
def normalize(text) -> str:
    return re.sub(r"\s+", " ", str(text).lower())


def plain_data(value, _depth: int = 0):
    """An argument as plain data (strings, numbers, lists, dicts), so that what is inside an object is judged like
    what is written out: dataclasses, pydantic models, enums, paths, bytes, sets. Anything else becomes its str()."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value.value if isinstance(value, enum.Enum) else value
    if _depth > _MAX_DEPTH:
        return str(value)
    if isinstance(value, enum.Enum):
        return plain_data(value.value, _depth + 1)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).decode("utf-8", "replace")
    if isinstance(value, PurePath):
        return str(value)
    if hasattr(value, "model_dump"):  # pydantic models (MCP results, SDK objects)
        try:
            return plain_data(value.model_dump(mode="json"), _depth + 1)
        except (TypeError, ValueError):
            return str(value)
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {f.name: plain_data(getattr(value, f.name, None), _depth + 1) for f in dataclasses.fields(value)}
    if isinstance(value, dict):
        return {str(k): plain_data(v, _depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [plain_data(v, _depth + 1) for v in value]
    if type(value).__str__ is object.__str__ and type(value).__repr__ is object.__repr__:
        return f"<{type(value).__name__}>"  # str() would only add a memory address, different for every call
    return str(value)


def leaves(value) -> list[str]:
    """Every value inside nested plain data, as text, in order."""
    if isinstance(value, dict):
        return [x for v in value.values() for x in leaves(v)]
    if isinstance(value, list):
        return [x for v in value for x in leaves(v)]
    return [] if value is None or isinstance(value, bool) else [str(value)]


def plain_text(value) -> str:
    """The text inside a tool result. Results often arrive as JSON-like data ({"stdout": …}, {"file": {"content": …}});
    serialising that would hide `KEY=value` lines behind escapes and field names, so collect the values, one per line."""
    return value if isinstance(value, str) else "\n".join(leaves(plain_data(value)))


def outgoing_text(args: dict) -> str:
    """Everything a call's arguments say. As values, since JSON would escape a line break, a quote or an `é` inside a
    credential and hide it; and as JSON, since a key can carry one too."""
    data = plain_data(args)
    return f"{plain_text(data)}\n{json.dumps(data, default=str, ensure_ascii=False)}"


def one_line(text: str, limit: int) -> str:
    """Text to show a person who is asked to approve it: no control characters, and it says so when some is left out."""
    line = "".join(c if c.isprintable() else " " for c in text)
    return line if len(line) <= limit else f"{line[:limit]}… (+{len(line) - limit:,} more characters, not shown)"


def shorten(text: str, limit: int) -> str:
    """Text to keep between runs: the first `limit` characters, and the addresses in the rest, so that padding a page
    with filler doesn't make the session forget an address at its end."""
    if len(text) <= limit:
        return text
    rest = text[limit - 200:]
    found = dict.fromkeys(w for w in rest.split() if "." in w or "@" in w or sum(c.isdigit() for c in w) >= 4)
    return text[:limit] + " " + " ".join(found)[:limit]


# ---- destinations -----------------------------------------------------------------
def normalize_destination(value) -> str:
    return re.sub(r"^[a-z][a-z0-9+.-]*://", "", normalize(value).strip()).rstrip("/")


def contains(destination: str, text: str) -> bool:
    """destination occurs in text as a whole token: 'smith@gmail.com' is not found in 'john.smith@gmail.com', and
    'evil.example/4' is not found in '…/45'. Both normalized."""
    if destination not in text:  # the pattern is costly on long texts
        return False
    pattern = rf"(?<![{_TOKEN}.]){re.escape(destination)}(?![{_TOKEN}]|\.[a-z0-9])"
    return re.search(pattern, text) is not None


def unmarked(destination: str) -> str:
    return destination.removesuffix(WITH_VALUE).removesuffix(WITH_DATA)


def host_of(destination: str) -> str:
    m = _HOST.match(normalize_destination(unmarked(destination)))
    return m.group(0) if m else ""


def addresses(text: str) -> set[str]:
    """The IP addresses and domain names in text, without things that only look like one (`main.py`)."""
    return {m.group(0).lower() for m in _ADDRESS.finditer(text) if (m.group(2) or "").lower() not in FILE_ENDINGS}


def _at(value, path: list[str]) -> list:
    """What is at `to.email` in nested arguments; a list on the way means each of its items."""
    if isinstance(value, list):
        return [x for v in value for x in _at(v, path)]
    if not path:
        return [value]
    return _at(value.get(path[0]), path[1:]) if isinstance(value, dict) else []


def destinations(names, args: dict) -> list[str]:
    """The destinations in a call's arguments. A name can be a path into nested ones (`message.to`). A list gives one
    each, and so does a line of email addresses (`Bob <bob@corp.example>, amy@corp.example`)."""
    out = []
    for name in names:
        found = [args[name]] if name in args else _at(args, name.split("."))
        for text in leaves(plain_data(found)):
            parts = [p.strip() for p in re.split(r"[,;]", text) if p.strip()]
            for part in parts if parts and all("@" in p and "://" not in p for p in parts) else [text]:
                m = _MAILBOX.match(part)
                part = m.group(1) if m else part
                if part.strip():
                    out.append(part)
    return out
