#!/usr/bin/env python3
"""Get the PID of the current process.

Run directly:
    python3 modules/auxiliary/recon/get_current_pid.py

Run via framework:
    python3 9bites_framework.py run auxiliary/recon/get_current_pid

Call from a module:
    from ninebites import run_module
    pid = run_module("auxiliary/recon/get_current_pid")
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

NAME = "get_current_pid"
DESCRIPTION = "Get the PID of the current process."
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"


@module_output(NAME)
def run():
    pid = os.getpid()
    log_info(f"PID: {pid}")
    return {"pid": pid}


if __name__ == "__main__":
    run()
