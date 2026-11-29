#!/usr/bin/env python3
"""
Usage:
    python3 9bites_framework.py
        Start the interactive console.

    python3 9bites_framework.py list
        List available modules.

    python3 9bites_framework.py run <module/path> [key=value ...]
        Run a module once.

Console commands:
    run <module/path> [key=value ...]    Run a module.
    list                                 List modules.
    help                                 Show commands.
    exit (or quit, Ctrl-C, Ctrl-D)       Leave the console.

Contacts:
    Twitter/X:  @Coiffeur0x90
    GitHub:     therealcoiffeur
    Mail:       coiffeur0x90@protonmail.com
    Website:    https://therealcoiffeur.com/
"""

import os
import pwd
import re
import shlex
import sys

sys.dont_write_bytecode = True

sys.path.insert(
    0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib")
)

import ninebites

ARGUMENT_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

BANNER = r"""
Made                    /\  .-----.  /\
    By                 //\\/       \//\\
      A                |/\|    0    |/\|
       Human           //\\\;-----;///\\
            With      //  \/   .   \/  \\
                Love (| ,-_|coiffeur|_-,\)
                       //`__\.-.-./__`\\  For
                      // /.-(     )-.\ \\    Real
                     \) |)   '   '   (| \)       Humans
                        (|           |)                After
                         \)         (/                      All

To start, type 'help'...
"""


def _kwargs(pairs):
    out = {}
    for kv in pairs:
        k, sep, v = kv.partition("=")
        if not sep or not ARGUMENT_NAME_RE.fullmatch(k):
            raise ValueError(f"invalid argument {kv!r}; expected key=value")
        if k in out:
            raise ValueError(f"duplicate argument: {k}")
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]  # defensive: strip leftover matching quotes
        out[k] = v
    return out


def _completion_candidates(line, text):
    """Return readline candidates without duplicating the command
    prefix."""
    stripped = line.lstrip()
    if stripped.startswith("run "):
        return [m for m in ninebites.list_modules() if m.startswith(text)]
    commands = ["run", "list", "help", "exit", "quit"]
    return [c for c in commands if c.startswith(text)]


def _setup_readline():
    """Ctrl-A/Ctrl-E line editing, TAB completion, in-memory history.

    No readline history file is created; command history remains in memory.
    """
    try:
        import readline
    except ImportError:
        return None
    readline.parse_and_bind("tab: complete")
    readline.set_completer_delims(" \t\n")

    cached_key = None
    cached_candidates = []

    def completer(text, state):
        nonlocal cached_key, cached_candidates
        line = readline.get_line_buffer()
        key = (line, text)
        if state == 0 or key != cached_key:
            cached_key = key
            cached_candidates = _completion_candidates(line, text)
        return (
            cached_candidates[state]
            if state < len(cached_candidates)
            else None
        )

    readline.set_completer(completer)
    return readline


def _console_prompt(color=None, readline_enabled=True):
    uid = os.getuid()
    try:
        username = pwd.getpwuid(uid).pw_name
    except KeyError:
        username = str(uid)
    if color is None:
        color = sys.stdout.isatty()
    if color:
        green = ninebites.COLORS["green"]
        reset = ninebites.COLORS["reset"]
        if readline_enabled:
            # Mark ANSI escapes as zero-width for readline cursor accounting.
            username = f"\001{green}\002{username}\001{reset}\002"
        else:
            username = f"{green}{username}{reset}"
    return f"[{username}] 9bites> "


def console():
    readline = _setup_readline()
    print(BANNER)
    prompt = _console_prompt(readline_enabled=readline is not None)
    while True:
        try:
            line = input(prompt).strip()
        except (EOFError, KeyboardInterrupt):  # Ctrl-D / Ctrl-C exit the tool
            print()
            return 0
        if not line:
            continue
        try:
            # Shell-style quoting: cmd="id>/tmp/x" keeps the redirect.
            parts = shlex.split(line)
            cmd, args = parts[0].lower(), parts[1:]
            if cmd in ("exit", "quit"):
                return 0
            if cmd == "list":
                for m in ninebites.list_modules():
                    print(m)
            elif cmd == "run" and args:
                kwargs = _kwargs(args[1:])
                ninebites.run_module(args[0], **kwargs)
            elif cmd == "help":
                print(__doc__)
            else:
                print(f"unknown command: {cmd} (try 'help')")
        except KeyboardInterrupt:  # Ctrl-C during a module also exits
            print()
            return 0
        except Exception as e:
            print(f"[x] {type(e).__name__}: {e}", file=sys.stderr)


def main(argv):
    if len(argv) == 1:
        return console()
    if argv[1] == "list" and len(argv) == 2:
        for m in ninebites.list_modules():
            print(m)
        return 0
    if argv[1] == "run" and len(argv) >= 3:
        try:
            kwargs = _kwargs(argv[3:])
            result = ninebites.run_module(argv[2], **kwargs)
            return 1 if ninebites.result_failed(result) else 0
        except Exception as e:
            print(f"[x] {type(e).__name__}: {e}", file=sys.stderr)
            return 1
    print(__doc__)
    return 1


def entrypoint(argv):
    """Run the CLI without leaking routine terminal exceptions."""
    try:
        return main(argv)
    except KeyboardInterrupt:
        print(file=sys.stderr)
        return 130
    except BrokenPipeError:
        try:
            sys.stdout.close()
        except OSError:
            pass
        return 0


if __name__ == "__main__":
    sys.exit(entrypoint(sys.argv))
