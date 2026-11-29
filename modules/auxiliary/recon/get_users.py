#!/usr/bin/env python3
"""List all users on the system.

Run directly:
    python3 modules/auxiliary/recon/get_users.py

Run via framework:
    python3 9bites_framework.py run auxiliary/recon/get_users

Call from a module:
    from ninebites import run_module
    users = run_module("auxiliary/recon/get_users")
"""

import os
import pwd
import subprocess
import sys

sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 "..", "..", "..", "lib"),
)
sys.dont_write_bytecode = True

from ninebites import (
    DSCL,
    log_info,
    log_warning,
    module_output,
    paint,
)

NAME = "get_users"
DESCRIPTION = "List all users on the system (dscl, fallback /etc/passwd)."
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"


@module_output(NAME)
def run():
    users = None
    try:
        out = subprocess.run(
            [DSCL, ".", "list", "/Users", "UniqueID"],
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        ).stdout
        users = []
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                try:
                    users.append({"name": parts[0], "uid": int(parts[1])})
                except ValueError:
                    continue
    except (
        OSError,
        subprocess.TimeoutExpired,
        subprocess.CalledProcessError,
    ) as e:
        log_warning(f"dscl failed ({e}), falling back to pwd.getpwall().")

    if users is None:
        users = [{"name": p.pw_name, "uid": p.pw_uid} for p in pwd.getpwall()]

    users.sort(key=lambda u: u["uid"])

    try:
        current = pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        current = ""
    log_info("Users:")
    for u in users:
        if u["name"] == current:
            name = paint(u["name"], "green")
        elif u["name"] == "root":
            name = paint(u["name"], "red")
        else:
            name = paint(u["name"], "yellow")
        print(f"    {name} ({u['uid']})")

    return {"users": users}


if __name__ == "__main__":
    run()
