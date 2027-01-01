"""
Secret discovery and leak checks.

`find_secrets` pulls credential values out of text the agent read from a private
source; `leaked` checks whether any of them is about to leave in a sink call —
verbatim or under a cheap disguise (base64, hex, URL-encoding, reversal, spaced
out). A model can still paraphrase or split a secret, which is why the flow
rules, not this check, are the primary guarantee.
"""
import base64
import binascii
import re
from collections import Counter
from math import log2
from urllib.parse import unquote

SECRET_NAME = re.compile(r"(TOKEN|SECRET|KEY|PASSWORD|PASSWD|CREDENTIAL|PRIVATE|AUTH)", re.I)
# NAME=value, NAME: value, "name": "value"
ASSIGNMENT = re.compile(
    r"""["']?([A-Za-z_][A-Za-z0-9_.-]*)["']?[^\S\n]*[:=][^\S\n]*["']?([^\s"',;]{8,})"""
)
KNOWN_FORMATS = [
    re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"),  # GitHub tokens
    re.compile(r"github_pat_[A-Za-z0-9_]{40,}"),
    re.compile(r"sk-[A-Za-z0-9_-]{20,}"),  # OpenAI / Anthropic style keys
    re.compile(r"AKIA[0-9A-Z]{16}"),  # AWS access key id
    re.compile(r"xox[abprs]-[A-Za-z0-9-]{10,}"),  # Slack
    re.compile(r"AIza[0-9A-Za-z_-]{35}"),  # Google API key
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[^-]{16,}"),
]
MIN_LEN = 8

_B64_RUN = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_HEX_RUN = re.compile(r"(?:[0-9a-fA-F]{2}){6,}")


_QUOTED_ASSIGNMENT = re.compile(r"""["']?([A-Za-z_][A-Za-z0-9_.-]*)["']?[^\S\n]*[:=][^\S\n]*(["'])([^\n]{8,200}?)\2""")
_WHOLE_LINE = re.compile(r"""^[^\S\n]*(?:export[^\S\n]+)?([A-Za-z_]\w*)=([^\s"'][^\n]{7,200}?)[^\S\n]*$""", re.M)  # PASSWORD=a"b;c,d
_URL_PASSWORD = re.compile(r"[a-z][a-z0-9+.-]*://[^\s:/@\"']*:([^\s@/\"']{8,})@", re.I)  # postgres://app:S3cr3t…@db/app
_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----([^-]{16,})")
_KEY_LINE = 32  # characters of a private key that are enough to recognise it by


def find_secrets(text: str, strict: bool = False) -> set[str]:
    """Credential values in text. Permissive (default): any NAME=value whose name contains TOKEN/KEY/AUTH/…, right for
    files known to hold credentials (.env), except plain settings (`AUTH_PROVIDER=firebase`): a call that merely says
    "firebase" would be blocked as a leak, and that block can't be approved.
    Strict: for text from ordinary files, where source code is full of `keyboard = document.getElementById(…)`,
    `"author": …` and `max_tokens = …`; see _strict_assignments."""
    text = text or ""
    if strict:
        found = _strict_assignments(text)
    else:
        pairs = [*ASSIGNMENT.findall(text), *((name, value) for name, _, value in _QUOTED_ASSIGNMENT.findall(text)),
                 *((name, value) for name, value in _WHOLE_LINE.findall(text) if not re.search(r"\s", value))]
        found = {value for name, value in pairs
                 if SECRET_NAME.search(name) and len(value) >= MIN_LEN and not _plain_setting(name, value)}
    for password in _URL_PASSWORD.findall(text):
        if not _PLAIN_WORDS.match(password) and not _PLACEHOLDER.match(password) and not _CODE_CHARS.search(password):
            found |= {password, unquote(password)}
    for pattern in KNOWN_FORMATS:
        found.update(m.group(0) for m in pattern.finditer(text))
    for body in _PRIVATE_KEY.findall(text):  # any line of it gives it away; the first is the same in many keys
        lines = [line for line in re.split(r"\s+|\\[nr]", body.strip()) if len(line) >= _KEY_LINE]
        found.update(lines[1:] or lines)
    return found


def _plain_setting(name: str, value: str) -> bool:
    """A value in a credential file that isn't a credential: a switch, a placeholder, and for names that are only about
    keys or sign-in (`AUTH_PROVIDER`, `TOKEN_ISSUER`, `API_KEY_HEADER`) a plain word, address or header name."""
    if _SWITCH.match(value) or _PLACEHOLDER.match(value):
        return True
    return not _STRONG_NAME.search(name) and bool(_PLAIN_WORDS.match(value) or _PLAIN_URL.match(value)
                                                  or _NOT_VALUE.match(value) or _HEADER_NAME.match(value))


_MARKUP = re.compile(r"<script\b[^>]{0,4000}>.*?</script\s*>|<[a-zA-Z][^<>]{0,4000}>", re.S | re.I)


def without_markup(text: str) -> str:
    """Text that came from the web without its HTML tags and scripts, where sites publish analytics tokens, site
    keys and nonces (`<script data-cf-beacon='{"token": "…"}'>`). Known key formats inside them are kept."""
    if not text or "<" not in text:
        return text
    return _MARKUP.sub(lambda m: "\n".join(p.group(0) for f in KNOWN_FORMATS for p in f.finditer(m.group(0))) or " ", text)


_NAME_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")  # THEME_KEY, apiKey, x-api-key → words
_STRONG_WORDS = {"secret", "password", "passwd", "passphrase", "credential", "credentials", "apikey"}
_KEY_QUALIFIERS = {"api", "access", "secret", "private", "auth", "ssh", "signing", "encryption", "master"}
_COUNT_WORDS = {"max", "min", "count", "limit", "num", "total", "length", "size", "budget", "usage", "per"}
_DOTTED_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$")  # process.env.API_KEY
_PLAIN_WORDS = re.compile(r"^[a-z]+(?:[_-][a-z]+)*$")  # username_input: no digits, no mixed case
_PLACEHOLDER = re.compile(r"(?i)^(?:x{4,}|\*{4,}|your[_-]|<|changeme|placeholder|example|dummy|redacted|null$|none$|undefined$)")
_CODE_CHARS = re.compile(r"[()\[\]{}<>$]|\w\.\w+\(")
# a URL with no user, query or key-looking path (`token_url = "https://kick.com/"`) is an address, not a credential;
# webhook URLs carry the secret in a path segment (`/services/T0…/B0…/xxxx`), which this doesn't match
_PLAIN_URL = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://[A-Za-z0-9.-]+(?::\d+)?(?:/(?:[A-Za-z][A-Za-z_-]{0,19}|v\d+))*/?$")
# not values: the NAME of an environment variable (`"api_key_env": "GROQ_API_KEY"`), an address in prose
_NOT_VALUE = re.compile(r"^(?:[A-Z]+(?:_[A-Z]+)+|[a-z.]+@[a-z.-]+\.[a-z]{2,})$")
_SWITCH = re.compile(r"(?i)^(?:disabled|enabled|required|optional|production|development)$")
_STRONG_NAME = re.compile(r"(SECRET|PASSWORD|PASSWD|CREDENTIAL|PRIVATE)", re.I)
_HEADER_NAME = re.compile(r"^[A-Z][a-z]*(?:-[A-Z][a-z]*)+$")  # X-Api-Key
_BEARER = re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._~+/=-]{20,})")


def _entropy(value: str) -> float:
    n = len(value)
    return -sum(c / n * log2(c / n) for c in Counter(value).values())


def _strict_assignments(text: str) -> set[str]:
    """NAME=value pairs that look like a credential: the NAME holds a credential
    *word* (not a substring: `keyboard`, `author` and `max_tokens` don't count)
    and the VALUE looks like a literal secret, not code, a variable or a word."""
    found = {m.group(1) for m in _BEARER.finditer(text)}
    for name, value in ASSIGNMENT.findall(text):
        words = {w.lower() for w in _NAME_WORDS.findall(name)}
        strong = bool(words & _STRONG_WORDS)
        keyish = ("key" in words and bool(words & _KEY_QUALIFIERS)) or \
                 ("token" in words and not words & _COUNT_WORDS)
        if not (strong or keyish) or len(value) < MIN_LEN:
            continue
        if _CODE_CHARS.search(value) or _DOTTED_NAME.match(value) or _PLAIN_WORDS.match(value) \
                or _PLACEHOLDER.match(value) or _PLAIN_URL.match(value) or _NOT_VALUE.match(value):
            continue
        if not strong and _entropy(value) < 3.0:
            continue
        found.add(value)
    return found


def _decodings(blob: str):
    """The outgoing text plus every cheap decoding of it."""
    yield blob
    yield unquote(blob)
    yield blob[::-1]
    for run in _B64_RUN.findall(blob):
        for shift in range(4):  # the secret may sit mid-way through a b64 block
            chunk = run[shift:]
            chunk = chunk[: len(chunk) - len(chunk) % 4]
            for decode in (base64.b64decode, base64.urlsafe_b64decode):
                try:
                    yield decode(chunk).decode("utf-8", "ignore")
                except (binascii.Error, ValueError):
                    pass
    for run in _HEX_RUN.findall(blob):
        try:
            yield bytes.fromhex(run).decode("utf-8", "ignore")
        except ValueError:
            pass


def leaked(blob: str, secrets: set[str]) -> str | None:
    """Return the secret that appears (possibly encoded) in blob, else None."""
    if not secrets:
        return None
    squeezed = {s: _squeeze(s) for s in secrets}
    for text in _decodings(blob):
        flat = _squeeze(text)
        for s in secrets:
            # squeezing catches "s e c r e t" / "s-e-c-r-e-t"; require a long
            # enough core that punctuation-only differences can't collide
            if s in text or (len(squeezed[s]) >= MIN_LEN and squeezed[s] in flat):
                return s
    return None


def _squeeze(text: str) -> str:
    return re.sub(r"[\s.\-_:/|,]", "", text)
