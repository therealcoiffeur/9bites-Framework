#!/usr/bin/env python3
"""Get the parent PID of the current process.

Run directly:
    python3 modules/auxiliary/recon/get_current_ppid.py

Run via framework:
    python3 9bites_framework.py run auxiliary/recon/get_current_ppid

Call from a module:
    from ninebites import run_module
    ppid = run_module("auxiliary/recon/get_current_ppid")
"""

import os
import sys

sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 "..", "..", "..", "lib"),
)
sys.dont_write_bytecode = True

from ninebites import log_info, module_output

NAME = "get_current_ppid"
DESCRIPTION = "Get the parent PID (PPID) of the current process."
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"


@module_output(NAME)
def run():
    ppid = os.getppid()
    log_info(f"PPID: {ppid}")
    return {"ppid": ppid}


if __name__ == "__main__":
    run()
