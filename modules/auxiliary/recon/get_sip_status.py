#!/usr/bin/env python3
"""Retrieve the current System Integrity Protection status.

Run directly:
    python3 modules/auxiliary/recon/get_sip_status.py

Run via framework:
    python3 9bites_framework.py run auxiliary/recon/get_sip_status

Call from a module:
    from ninebites import run_module
    sip = run_module("auxiliary/recon/get_sip_status")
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
    CSRUTIL,
    log_info,
    log_warning,
    module_output,
)

NAME = "get_sip_status"
DESCRIPTION = "Retrieve the current System Integrity Protection (SIP) status."
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"


@functools.lru_cache(maxsize=1)
def _sip_text():
    out = subprocess.run(
        [CSRUTIL, "status"],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return (out.stdout + out.stderr).strip()


@module_output(NAME)
def run():
    try:
        text = _sip_text()
    except (
        OSError,
        subprocess.TimeoutExpired,
        subprocess.CalledProcessError,
    ) as e:
        log_warning(f"csrutil unavailable: {e}")
        return {"sip": "unknown", "raw": "", "error": str(e)}

    m = re.search(r"System Integrity Protection status:\s*(\w+)",
                  text, re.IGNORECASE)
    status = m.group(1).lower() if m else "unknown"

    if status == "unknown":
        error = "could not parse csrutil status"
        log_warning(f"SIP: {error}")
        return {"sip": status, "raw": text, "error": error}

    log_info(f"SIP: {status}")

    return {"sip": status, "raw": text}


if __name__ == "__main__":
    run()
