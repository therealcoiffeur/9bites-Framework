#!/usr/bin/env python3
"""List all groups (highlighting the current user's groups in green).

Run directly:
    python3 modules/auxiliary/recon/get_groups.py

Run via framework:
    python3 9bites_framework.py run auxiliary/recon/get_groups

Call from a module:
    from ninebites import run_module
    groups = run_module("auxiliary/recon/get_groups")
"""

import grp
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

NAME = "get_groups"
DESCRIPTION = (
    "List all groups on the system (groups of the current user are shown "
    "in green)."
)
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"


@module_output(NAME)
def run():
    groups = None
    try:
        out = subprocess.run(
            [DSCL, ".", "list", "/Groups", "PrimaryGroupID"],
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        ).stdout
        groups = []
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                try:
                    groups.append({"name": parts[0], "gid": int(parts[1])})
                except ValueError:
                    continue
    except (
        OSError,
        subprocess.TimeoutExpired,
        subprocess.CalledProcessError,
    ) as e:
        log_warning(f"dscl failed ({e}), falling back to grp.getgrall().")

    if groups is None:
        groups = [{"name": g.gr_name, "gid": g.gr_gid} for g in grp.getgrall()]

    groups.sort(key=lambda g: g["gid"])

    uid = os.getuid()
    member_gids = set(os.getgroups())
    try:
        member_gids.add(pwd.getpwuid(uid).pw_gid)
    except KeyError:
        log_warning(f"No account record exists for uid {uid}.")

    log_info("Groups:")
    for g in groups:
        name = paint(
            g["name"], "green") if g["gid"] in member_gids else g["name"]
        print(f"    {name} ({g['gid']})")

    return {"groups": groups}


if __name__ == "__main__":
    run()
