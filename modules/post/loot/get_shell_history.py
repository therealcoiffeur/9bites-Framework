#!/usr/bin/env python3
"""Read the current user's shell history files.

Reads ~/.zsh_history, ~/.bash_history, ~/.sh_history and ~/.ksh_history.
zsh extended history metadata (": <epoch>:<duration>;") is stripped from
entries.

Run directly:
    python3 modules/post/loot/get_shell_history.py

Run via framework:
    python3 9bites_framework.py run post/loot/get_shell_history

Call from a module:
    from ninebites import run_module
    history = run_module("post/loot/get_shell_history")
"""

import os
import pwd
import re
import sys

sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 "..", "..", "..", "lib"),
)
sys.dont_write_bytecode = True

from ninebites import log_info, log_warning, module_output

NAME = "get_shell_history"
DESCRIPTION = (
    "Read the current user's shell history files "
    "(zsh/bash/sh/ksh), stripping zsh extended-history metadata."
)
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"

HISTORY_FILES = (
    ".zsh_history",
    ".bash_history",
    ".sh_history",
    ".ksh_history",
)
_ZSH_META = re.compile(r"^:\s*\d+:\d+;")
MAX_DISPLAY = 25


@module_output(NAME)
def run():
    try:
        home = pwd.getpwuid(os.getuid()).pw_dir
    except KeyError:
        home = os.path.expanduser("~")

    histories = []
    for name in HISTORY_FILES:
        path = os.path.join(home, name)
        if not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError as e:
            log_warning(f"Cannot read {path}: {e}")
            histories.append(
                {"path": path, "count": 0, "entries": [], "error": str(e)}
            )
            continue
        entries = []
        for line in text.splitlines():
            line = line.rstrip()
            if not line.strip():
                continue
            entries.append(_ZSH_META.sub("", line, count=1))
        histories.append(
            {"path": path, "count": len(entries), "entries": entries})

    total = sum(h["count"] for h in histories)
    log_info(f"Shell history: {total} entries in {len(histories)} file(s)")
    for history in histories:
        print(f"    {history['path']} ({history['count']} entries)")
        for entry in history["entries"][-MAX_DISPLAY:]:
            print(f"        {entry}")
        hidden = history["count"] - MAX_DISPLAY
        if hidden > 0:
            print(f"        ... ({hidden} older entries not shown)")

    return {"histories": histories, "total_entries": total}


if __name__ == "__main__":
    run()
