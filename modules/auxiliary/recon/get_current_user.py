#!/usr/bin/env python3
"""Retrieve the current user's username and user ID.

Run directly:
    python3 modules/auxiliary/recon/get_current_user.py

Run via framework:
    python3 9bites_framework.py run auxiliary/recon/get_current_user

Call from a module:
    from ninebites import run_module
    who = run_module("auxiliary/recon/get_current_user")
"""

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

NAME = "get_current_user"
DESCRIPTION = "Retrieve the username and user ID of the current user."
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"


@module_output(NAME)
def run():
    uid = os.getuid()
    try:
        username = pwd.getpwuid(uid).pw_name
    except KeyError:
        error = f"No account record exists for uid {uid}."
        log_warning(error)
        return {"uid": uid, "username": str(uid), "error": error}
    log_info(f"UID: {uid}")
    log_info(f"Username: {paint(username, 'green')}")
    return {"uid": uid, "username": username}


if __name__ == "__main__":
    run()
