"""Where a command sends requests: hosts in URLs, arguments and code."""
import re

from ..provenance import WITH_DATA, WITH_VALUE
from .paths import matches

HTTP_CLIENTS = {"curl", "wget", "http", "https", "xh", "aria2c", "lynx", "w3m", "links", "elinks", "curlie"}
# flags that take a value (so the value isn't mistaken for a host) and flags that send a request body
_VALUE_FLAGS = {"-H", "--header", "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "-X",
                "--request", "-o", "--output", "-u", "--user", "-A", "--user-agent", "-e", "--referer",
                "-b", "--cookie", "-c", "--cookie-jar", "-F", "--form", "-m", "--max-time", "--connect-timeout",
                "-w", "--write-out", "-T", "--upload-file", "--retry", "--json", "-O", "-P", "--post-data",
                "--post-file", "--body-data", "--header-file", "-t", "--tries", "-T", "--timeout", "-a", "-U"}
_BODY_FLAGS = {"-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "-F", "--form", "-T",
               "--upload-file", "--json", "--post-data", "--post-file", "--body-data", "--form-string"}
# flags that can send the request somewhere other than the URL on the command line
_REDIRECT_FLAGS = {"--resolve", "--connect-to", "-x", "--proxy", "-K", "--config", "--preproxy", "--socks5",
                   "--proxy-header", "-e", "--referer"}
_QUIET_VALUES = {"-o", "--output", "-w", "--write-out", "-m", "--max-time", "--connect-timeout", "--retry", "-c",
                 "--cookie-jar", "-P", "-O", "-t", "--tries", "--timeout", "-X", "--request"}  # stay on this machine
LOOPBACK = re.compile(r"^(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[?::1\]?)$", re.I)
_URL_HOST = re.compile(r"^[a-z][a-z0-9+.-]*://(?:[^@/?#]*@)?(\[[^\]]+\]|[^/:?#]+)(?::\d+)?", re.I)
_BARE_LOCAL = re.compile(r"^(localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[::1\])(?::\d+)?(?:[/?#]|$)", re.I)
# programs that send only a name or address that's already in the command line, unless it is built at run time
DNS_LOOKUPS = {"dig", "host", "nslookup", "ping", "ping6", "traceroute", "traceroute6", "tracepath", "mtr", "nmap",
               "whois", "finger", "dscacheutil", "getent", "drill", "resolvectl", "ntpdate", "sntp"}
OPENERS = {"open", "xdg-open"}  # open a URL in the browser or another app (a request, with data in the URL)
OPEN_URL = re.compile(r"^(?:[a-z][a-z0-9+.-]*://|(?:mailto|sms|tel|facetime|imessage):)", re.I)


def url_host(arg: str) -> str | None:
    """The literal host of a URL-ish argument, or None. `$` or a backtick in the port or path is
    fine here; in the host itself it means the destination is only known at run time."""
    m = re.match(r"^(?:[a-z][a-z0-9+.-]*://)?(?:[^@/?#]*@)?(\[[^\]]+\]|[^/:?#]+)", arg, re.I)
    if not m:
        return None
    host = m.group(1).lower().strip("[]")
    return None if re.search(r"[$`(){}\\*]", host) else host


def http_targets(args: list[str]) -> tuple[list[str] | None, bool, bool]:
    """(hosts, sends_body, redirected) for an HTTP client's arguments. hosts is None
    when a destination can't be read (variables, command substitution, a bare
    word that might be a host), so callers must not relax anything for it."""
    hosts, body, redirected, skip, value = [], False, False, 0, False
    for i, a in enumerate(args):
        if skip:
            skip -= 1
            continue
        if re.fullmatch(r"[<>&]+|\d*[<>]+&?", a):  # `>`, `2>`, `>&`, `<`: the next word is a file or fd
            skip = 1
            continue
        if a.isdigit():  # the `2` of `2>&1`
            continue
        flag = a.split("=", 1)[0] if a.startswith("--") else a
        if re.fullmatch(r"-[sSfLgkIiv#]+[oAmwH]", a):  # `-sfLo out`: the last letter takes the value
            flag = "-" + a[-1]
        if a.startswith("-") and flag not in _QUIET_VALUES:
            given = a.split("=", 1)[1] if "=" in a and a.startswith("--") else \
                args[i + 1] if flag in _VALUE_FLAGS and i + 1 < len(args) else a[2:] if not a.startswith("--") else ""
            if "$(" in given or "`" in given or (given.startswith("@") and flag in ("-H", "--header")) or (
                    flag in ("-b", "--cookie") and given and "=" not in given):
                body = True  # a command's output or a file, sent along in a header, a cookie or the user agent
            elif "$" in given:
                value = True
        if flag in _REDIRECT_FLAGS or a.startswith("--proxy") or a.startswith("--socks"):
            redirected = True
        method = None
        if flag in ("-X", "--request"):
            method = a.split("=", 1)[1] if "=" in a else (args[i + 1] if i + 1 < len(args) else "")
        elif a.startswith("-X") and len(a) > 2:  # -XPOST
            method = a[2:]
        if flag in _BODY_FLAGS or (method is not None and method.upper() not in ("GET", "HEAD")):
            body = True
        if a.startswith("-"):
            if flag in _VALUE_FLAGS and "=" not in a:
                skip = 1
            continue
        host = url_host(a) if ("://" in a or _BARE_LOCAL.match(a)) else None
        if host is None:
            return None, body, redirected  # a bare word (maybe a host: curl evil.example) or a run-time host
        if ("$" in a or "`" in a) and not LOOPBACK.match(host):
            # data could ride in the path or query. Naming it lets an approval stick, and naming it apart from the
            # bare host means approving a plain GET never covers this
            hosts.append(host + WITH_DATA)
            continue
        hosts.append(host)
    if value:  # named apart, so approving a plain GET doesn't cover sending it a key
        hosts = [h if h.endswith(WITH_DATA) or LOOPBACK.match(h) else h + WITH_VALUE for h in hosts]
    return hosts, body, redirected


def names_remote(args: list[str]) -> bool:
    """True if an rsync command line names a remote (host:path, user@host:path, rsync://) or a remote shell."""
    for a in args:
        if a in ("-e", "--rsh") or a.startswith("--rsh="):
            return True
        # rsync's own rule: a colon before the first slash makes it a remote (`host:path`, `a.b.c:/x`, `host::module`)
        if not a.startswith("-") and ("://" in a or "@" in a or re.match(r"^[^/]*:", a)):
            return True
    return False


def literal_hosts(text: str) -> list[str]:
    out = []
    for m in re.finditer(r"https?://([^\s/\"'`)<>\\]+)", text):
        host = url_host("http://" + m.group(1))
        if host and "{" not in host and "%" not in host and host not in out:
            out.append(host)
    return out


# the services these libraries talk to by default, for code that never writes the address out
_SDK_HOSTS = {"openai": "api.openai.com", "langchain_openai": "api.openai.com", "anthropic": "api.anthropic.com",
              "langchain_anthropic": "api.anthropic.com", "groq": "api.groq.com", "langchain_groq": "api.groq.com",
              "mistralai": "api.mistral.ai", "cohere": "api.cohere.com", "together": "api.together.xyz",
              "replicate": "api.replicate.com", "google.generativeai": "generativelanguage.googleapis.com",
              "google.genai": "generativelanguage.googleapis.com"}


def sdk_hosts(code: str) -> list[str]:
    out = []
    for m in re.finditer(r"(?:^|[;:])[ \t]*(?:from|import)[ \t]+([\w.]+(?:[ \t]*,[ \t]*[\w.]+)*)", code, re.M):
        for name in re.split(r"\s*,\s*", m.group(1)):
            for mod, host in _SDK_HOSTS.items():
                if (name == mod or name.startswith(mod + ".")) and host not in out:
                    out.append(host)
    return out


_URL_IN = re.compile(r"""(?:^|[=,:'"(\s])[a-z][a-z0-9+.-]*://(?:[^@/\s'"]*@)?(\[[^\]]+\]|[^/:?#\s'"\\)]+)""", re.I)
_UNC_HOST = re.compile(r"^\\\\+([^\\\s]+)\\")
_SCP_HOST = re.compile(r"^(?:[\w.-]+@)?((?:[a-z0-9-]+\.)+[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3}):", re.I)
_USER_HOST = re.compile(r"^[\w.-]+@((?:[a-z0-9-]+\.)+[a-z]{2,})$", re.I)
_BARE_HOST = re.compile(r"^((?:[a-z0-9-]+\.)+([a-z]{2,24}))(?::\d+)?$")
# a bare name only counts as a host under a top-level domain people use for hosts: `setup.py`, `main.rs`
# and `notes.final` are files
_TLDS = {"com", "net", "org", "io", "dev", "ai", "app", "co", "us", "uk", "de", "fr", "ru", "cn", "in", "jp", "br", "info",
         "biz", "me", "tv", "cc", "cloud", "example", "invalid", "onion"}
# (with a scheme, `user@` or a port any name is a host; the cheap TLDs people also use for files are left to those)
_HOSTNAME = re.compile(r"^(?:[a-z0-9_-]+(?:\.[a-z0-9_-]+)*|[0-9a-f:]+)$")  # not a regex, a glob or a variable
_PRIVATE_IP = re.compile(r"^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|127\.|0\.)")


def host_tokens(args: list[str], v: dict) -> list[str]:
    """Hosts named in arguments, whichever program they are for: URLs, `user@host:path`, `\\\\host\\share`,
    `host:port`, and bare names under a TLD people use for hosts. Loopback, LAN addresses and trusted hosts are left out."""
    trusted = v.get("trusted_hosts", [])
    out: list[str] = []
    for a in args:
        raw = a.strip("'\"")
        cands = []
        m = re.match(r"^-{1,2}[\w-]+=(.+)$", raw)
        for piece in (m.group(1), raw) if m else (raw,):
            for part in piece.split(","):
                u = _URL_IN.search(part)
                if u:
                    cands.append(u.group(1))
                    continue
                for rx in (_UNC_HOST, _SCP_HOST, _USER_HOST):
                    h = rx.match(part)
                    if h:
                        if (rx is _SCP_HOST and "@" not in part.split(":", 1)[0] and not h.group(1)[-1].isdigit()
                                and h.group(1).rsplit(".", 1)[-1].lower() not in _TLDS):
                            continue  # `tools.cmake:cmake_program`, `pkg.mod:attr`: a name and a value, not host:path
                        cands.append(h.group(1))
                        break
                else:
                    b = _BARE_HOST.match(part)
                    if b and (b.group(2) in _TLDS or re.search(r":\d+$", part)):
                        cands.append(b.group(1))
        for h in cands:
            h = h.lower().strip("[]")
            if (not h or not _HOSTNAME.match(h) or LOOPBACK.match(h) or _PRIVATE_IP.match(h) or h in out
                    or matches(h, trusted)):
                continue
            out.append(h)
    return out
