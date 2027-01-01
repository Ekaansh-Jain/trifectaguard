"""Reading a shell command: what it runs, reads, writes and talks to. Nothing is executed."""
from .code import inspect_python
from .effects import Analysis
from .paths import canonical
from .reader import MAX_COMMAND, analyze, classify
from .syntax import INTERPRETERS, SHELLS, program, simple_commands, split_heredocs

__all__ = ["Analysis", "INTERPRETERS", "MAX_COMMAND", "SHELLS", "analyze", "canonical", "classify", "inspect_python",
           "program", "simple_commands", "split_heredocs"]
