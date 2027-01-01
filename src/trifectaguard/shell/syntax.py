"""Shell text → simple commands: quoting, heredocs, wrappers (sudo, env, xargs), loops and variables."""
import os
import re
import shlex


WRAPPERS = {"sudo", "env", "command", "builtin", "exec", "nohup", "time", "nice", "timeout", "stdbuf",
            "xargs", "caffeinate", "doas",
            # shell keywords in front of the real command: `for f in *; do curl -T $f …; done`
            "do", "then", "else", "elif", "while", "until", "if", "!", "{"}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish"}
INTERPRETERS = SHELLS | {"python", "python2", "python3", "node", "deno", "bun", "ruby", "perl", "php", "lua", "luajit",
                         "Rscript", "julia"}
INLINE_FLAGS = {"-c", "-e", "--eval", "-p"}
SEPARATORS = {";", "&&", "||", "|", "&", ";;", "|&"}
SUBSTITUTION = re.compile(r"\$\(([^()]*)\)|`([^`]*)`")
HEREDOC = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")
SINGLE_QUOTED = re.compile(r"'[^'\n]*'")


def split_heredocs(command: str) -> tuple[str, list[str]]:
    """Remove heredoc bodies (data fed to a program, not commands) and return
    them in order, so `python - <<'EOF' … EOF` can be checked like inline code."""
    lines, out, bodies = command.split("\n"), [], []
    i = 0
    while i < len(lines):
        line = lines[i]
        out.append(line)
        for m in HEREDOC.finditer(line):
            end, body = m.group(2), []
            i += 1
            while i < len(lines) and lines[i].strip() != end:
                body.append(lines[i])
                i += 1
            bodies.append("\n".join(body))
        i += 1
    return "\n".join(out), bodies


ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def _tokens(text: str) -> list[str]:
    try:
        lexer = shlex.shlex(text, posix=True, punctuation_chars=";&|<>()")
        lexer.whitespace_split = True
        return list(lexer)
    except ValueError:  # unbalanced quotes (often an apostrophe in text): split roughly instead
        return re.findall(r"\|\||&&|[;&|<>()]|[^\s;&|<>()]+", text.replace('"', " ").replace("'", " "))


def _lines(text: str) -> list[str]:
    """Split on newlines that end a command, not the ones inside a quoted string (`python -c "…\n…"`).
    Falls back to every newline when the quotes don't balance (an apostrophe in a message)."""
    out, cur, quote, i = [], [], None, 0
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\" and quote == '"' and i + 1 < len(text):
                cur.append(c + text[i + 1])
                i += 2
                continue
            if c == quote:
                quote = None
        elif c == "\\" and i + 1 < len(text):
            cur.append(c + text[i + 1])
            i += 2
            continue
        elif c in "'\"":
            quote = c
        elif c == "\n":
            out.append("".join(cur))
            cur = []
            i += 1
            continue
        cur.append(c)
        i += 1
    out.append("".join(cur))
    return text.splitlines() if quote else out


def simple_commands(command: str) -> list[tuple[list[str], bool]]:
    """[(words, fed_by_pipe)] for every simple command, including $(…) and `…` contents."""
    out = []
    unquoted = SINGLE_QUOTED.sub("''", command)  # `…` or $(…) inside '…' is just text
    pieces = [command] + [a or b for a, b in SUBSTITUTION.findall(unquoted)]
    for piece in pieces:
        for line in _lines(piece.replace("\\\n", " ")):
            toks = _tokens(line)
            words, piped, in_case, label_next = [], False, False, False
            for t in toks:
                if t in SEPARATORS:
                    if words:
                        out.append((words, piped))
                    words, piped = [], t in ("|", "|&")
                    label_next = in_case and t == ";;"
                elif t in ("(", ")"):
                    # `case x in a) cmd ;; b) cmd ;; esac`: what comes before `)` is a pattern, not a command
                    if t == ")" and in_case and ((words[:1] == ["case"] and "in" in words) or label_next):
                        words, label_next = [], False
                    continue
                elif t and set(t) <= set(";&|()") and set(t) & set(";()"):
                    # shlex glues punctuation together: `);` `);;` `;)` end the command like a `;` does
                    if t.replace("(", "").replace(")", ""):
                        if words:
                            out.append((words, piped))
                        words, piped = [], False
                        label_next = in_case and ";;" in t
                else:
                    if t == "esac":
                        in_case = False
                    if not words and t == "case":
                        in_case = True
                    words.append(t)
            if words:
                out.append((words, piped))
    return out


# wrapper options that take a separate value: in `sudo -u root reboot`, `root` is not the program
_WRAPPER_VALUES = {
    "sudo": ("ughpCTUDrtR", {"--user", "--group", "--host", "--prompt", "--close-from", "--command-timeout",
                             "--other-user", "--chdir", "--role", "--type", "--chroot"}),
    "doas": ("uC", set()), "env": ("uC", {"--unset", "--chdir"}), "nice": ("n", {"--adjustment"}),
    "timeout": ("sk", {"--signal", "--kill-after"}), "stdbuf": ("ioe", {"--input", "--output", "--error"}),
    "xargs": ("nIPLsdEaJR", {"--max-args", "--max-procs", "--max-lines", "--max-chars", "--delimiter", "--arg-file"}),
    "caffeinate": ("tw", set()), "exec": ("a", set()), "time": ("fo", {"--format", "--output"}),
}


def _takes_value(head: str, opt: str) -> bool:
    """The option's value is the next word (`-u root`), not part of this one (`-uroot`, `--user=root`)."""
    short, long = _WRAPPER_VALUES.get(head, ("", set()))
    if opt.startswith("--"):
        return opt in long
    first = next((i for i, ch in enumerate(opt[1:], 1) if ch in short), None)
    return first is not None and first == len(opt) - 1


def _unwrap(words: list[str]) -> list[str]:
    """Drop leading env assignments and wrappers (sudo, env, timeout, xargs, …) with their options."""
    w = list(words)
    while w and (ASSIGNMENT.match(w[0]) or os.path.basename(w[0]) in WRAPPERS):
        head = os.path.basename(w.pop(0))
        while head in WRAPPERS and w and w[0].startswith("-"):
            if _takes_value(head, w.pop(0)) and w:
                w.pop(0)
        if head == "timeout" and w and w[0][:1].isdigit():
            w.pop(0)
    return w


def program(words: list[str]) -> tuple[str, list[str]]:
    """Strip env assignments, wrappers (and their options) and directory prefixes."""
    w = _unwrap(words)
    if len(w) > 1 and os.path.basename(w[0]) in ("uv", "poetry", "pipenv", "pdm", "rye", "hatch") and w[1] == "run":
        w = w[2:]  # `uv run python x.py` runs python
        while w and w[0].startswith("-"):
            w.pop(0)
    if not w:
        return "", []
    return os.path.basename(w[0]).lstrip("\\"), w[1:]


def program_as_typed(words: list[str]) -> str:
    """The program word as typed (`./run.sh`, `/opt/x/bin/tool`), after env assignments and wrappers."""
    w = _unwrap(words)
    return w[0] if w else ""


def starts_with(prog: str, args: list[str], entries) -> bool:
    """entries like 'git push' or 'gh pr create': program plus leading subcommand words."""
    for e in entries:
        parts = e.split()
        if parts[0] == prog and args[:len(parts) - 1] == parts[1:]:
            return True
    return False


def certain_variables(command: str, assigns: dict) -> dict:
    """The variables whose value is certain: assigned once, literally, and named nowhere else in a way that could
    change them (`then U=…`, `for U in`, `read U`), in a command that runs no other code in this shell."""
    if re.search(r"(?:^|[\s;&|(])(?:eval|source|\.)\s", command):
        return {}
    return {k: val for k, val in assigns.items() if len(re.findall(rf"(?<![\w${{]){re.escape(k)}(?!\w)", command)) == 1}


def fill_in(arg: str, known: dict) -> str:
    return re.sub(r"\$\{(\w+)\}|\$(\w+)", lambda m: known.get(m.group(1) or m.group(2), m.group(0)), arg) if "$" in arg else arg


def expand(text: str, assigns: dict) -> str | None:
    """`$S/venv` with S=/tmp/x set earlier in the same command; None when anything stays unknown."""
    out = re.sub(r"\$\{(\w+)\}|\$(\w+)", lambda m: assigns.get(m.group(1) or m.group(2)) or m.group(0), text)
    return None if re.search(r"[$`]", out) else out


# an innermost loop: no other loop starts inside it
_FOR = re.compile(r"\bfor\s+([A-Za-z_]\w*)\s+in\s+([^;\n]*?)\s*(?:;|\n)\s*do\b"
                  r"((?:(?!\b(?:for|while|until)\s).)*?)(?:;|\n)\s*done\b", re.S)


def _loop_words(spec: str) -> list[str] | None:
    """The words a `for x in …` loop goes through, when they are all written out; None otherwise."""
    m = re.fullmatch(r"\$\(\s*seq\s+(\d+)\s+(\d+)\s*\)", spec.strip())
    if not m:
        m = re.fullmatch(r"\{(\d+)\.\.(\d+)\}", spec.strip())
    if m:
        a, b = int(m.group(1)), int(m.group(2))
        return [str(a), str(b)] if b - a > 1 else [str(i) for i in range(a, b + 1)]  # a number only changes a path
    try:
        words = shlex.split(spec)
    except ValueError:
        return None
    # In a URL `?`, `*` and `&` are part of the address, not a pattern of file names, and `$c` is left for the loop
    # around this one to fill in (or, if nothing does, for the command itself to be judged with it)
    if not words or len(words) > 20 or any(re.search(r"\$(?!\w)|[`\[\]{}()<>|\\\s'\"]" if "://" in w else
                                                     r"[$`*?\[\]{}()<>|&\\\s'\"]", w) for w in words):
        return None
    return words


def unroll_loops(command: str) -> str:
    """`for h in a.example b.example; do curl https://$h/x; done` as the two commands it runs, so the
    hosts are visible instead of `$h` making the whole call look like it can carry anything."""
    if " do" not in command or "for " not in command:
        return command

    def expand(m):
        name, spec, body = m.group(1), m.group(2), m.group(3)
        words = _loop_words(spec)
        if words is None:
            return m.group(0)
        var = re.compile(r"\$\{%s\}|\$%s\b" % (name, name))
        return "; ".join(var.sub(lambda _: w, body).strip().strip(";").strip() for w in words)

    command = re.sub(r"(\bfor\s+\w+\s+in\b(?:[^;\n\\]|\\\n)*)", lambda m: m.group(1).replace("\\\n", " "), command)
    for _ in range(3):  # the innermost loops first, then the ones around them
        flat = _FOR.sub(expand, command)
        if flat == command or len(flat) > 200_000:
            break
        command = flat
    return command
