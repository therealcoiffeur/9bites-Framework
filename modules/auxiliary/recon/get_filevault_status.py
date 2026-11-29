#!/usr/bin/env python3
"""Retrieve the FileVault encryption status.

Run directly:
    python3 modules/auxiliary/recon/get_filevault_status.py

Run via framework:
    python3 9bites_framework.py run auxiliary/recon/get_filevault_status

Call from a module:
    from ninebites import run_module
    fv = run_module("auxiliary/recon/get_filevault_status")
"""

import functools
import os
import re
import subprocess
import sys

sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 "..", "..", "..", "lib"),
)
sys.dont_write_bytecode = True

from ninebites import (
    FDESETUP,
    log_info,
    log_warning,
    module_output,
)

NAME = "get_filevault_status"
DESCRIPTION = (
    "Retrieve the FileVault full-disk encryption status (fdesetup status)."
)
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"


@functools.lru_cache(maxsize=1)
def _fdesetup_text():
    out = subprocess.run(
        [FDESETUP, "status"],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return (out.stdout + out.stderr).strip()


@module_output(NAME)
def run():
    try:
        text = _fdesetup_text()
    except (
        OSError,
        subprocess.TimeoutExpired,
        subprocess.CalledProcessError,
    ) as e:
        log_warning(f"fdesetup unavailable: {e}")
        return {
            "filevault": None, "state": "unknown", "raw": "", "error": str(e)
        }

    m = re.search(r"FileVault is\s+(\w+)", text, re.IGNORECASE)
    state = m.group(1).lower() if m else "unknown"

    if state == "unknown":
        error = "could not parse fdesetup status"
        log_warning(f"FileVault: {error}")
        return {"filevault": None, "state": state, "raw": text, "error": error}

    log_info(f"FileVault: {state}")

    return {"filevault": state == "on", "state": state, "raw": text}


if __name__ == "__main__":
    run()
