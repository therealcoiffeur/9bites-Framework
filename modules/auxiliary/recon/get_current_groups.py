#!/usr/bin/env python3
"""Retrieve the groups of the current user.

Run directly:
    python3 modules/auxiliary/recon/get_current_groups.py

Run via framework:
    python3 9bites_framework.py run auxiliary/recon/get_current_groups

Call from a module:
    from ninebites import run_module
    groups = run_module("auxiliary/recon/get_current_groups")
"""

import grp
import os
import sys

sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 "..", "..", "..", "lib"),
)
sys.dont_write_bytecode = True

import pwd

from ninebites import log_info, log_warning, module_output, paint

NAME = "get_current_groups"
DESCRIPTION = "Retrieve the groups of the current user."
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"


@module_output(NAME)
def run():
    uid = os.getuid()
    try:
        primary_gid = pwd.getpwuid(uid).pw_gid
    except KeyError:
        error = f"No account record exists for uid {uid}."
        log_warning(error)
        return {"groups": [], "error": error}
    gids = sorted({primary_gid, *os.getgroups()})
    groups = []
    for gid in gids:
        try:
            name = grp.getgrgid(gid).gr_name
        except KeyError:
            name = None
        groups.append({"gid": gid, "name": name})

    log_info("Groups:")
    for g in groups:
        display_name = g["name"] or "<unknown>"
        print(f"    {paint(display_name, 'green')} ({g['gid']})")

    return {"groups": groups}


if __name__ == "__main__":
    run()
