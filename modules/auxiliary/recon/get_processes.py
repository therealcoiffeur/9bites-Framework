#!/usr/bin/env python3
"""List processes via ps (optionally filtered for one user).

Run directly:
    python3 modules/auxiliary/recon/get_processes.py

Run via framework:
    python3 9bites_framework.py run auxiliary/recon/get_processes [user=<filter_name>]

Call from a module:
    from ninebites import run_module
    procs = run_module("auxiliary/recon/get_processes", user="<filter_name>")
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
    PS,
    log_info,
    log_warning,
    module_output,
    paint,
)

NAME = "get_processes"
DESCRIPTION = "List running processes via ps, optionally filtered to one user."
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"


@module_output(NAME)
def run(user=None):
    try:
        out = subprocess.run(
            [PS, "-eo", "user,pid,ppid,comm"],
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        ).stdout
    except (
        OSError,
        subprocess.TimeoutExpired,
        subprocess.CalledProcessError,
    ) as e:
        log_warning(f"ps failed: {e}")
        return {"processes": [], "error": str(e)}

    processes = []
    for line in out.splitlines()[1:]:  # skip header
        parts = line.split(None, 3)
        if len(parts) < 4:
            continue
        u, pid, ppid, comm = parts
        if user is None or u == user:
            try:
                pid_number = int(pid)
                ppid_number = int(ppid)
            except ValueError:
                continue
            processes.append(
                {
                    "user": u,
                    "pid": pid_number,
                    "ppid": ppid_number,
                    "cmd": comm,
                }
            )

    try:
        current = pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        current = ""
    log_info("Processes:")
    for p in processes:
        if p["user"] == current:
            name = paint(p["user"], "green")
        elif p["user"] == "root":
            name = paint(p["user"], "red")
        else:
            name = paint(p["user"], "yellow")
        print(f"    {name}:{p['pid']}:{p['cmd']}")

    return {"processes": processes}


if __name__ == "__main__":
    run(user=sys.argv[1] if len(sys.argv) > 1 else None)
