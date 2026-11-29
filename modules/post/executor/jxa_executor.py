#!/usr/bin/env python3
"""Evaluate JXA (JavaScript for Automation) from code parameter.

Run directly:
    python3 modules/post/executor/jxa_executor.py '1+1'

Run via framework:
    python3 9bites_framework.py run post/executor/jxa_executor code="1+1"
    python3 9bites_framework.py run post/executor/jxa_executor "code=ObjC.import('Foundation'); 40+2"

Call from a module:
    from ninebites import run_module
    run_module("post/executor/jxa_executor", code="1+1")
"""

import os
import subprocess
import sys

sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 "..", "..", "..", "lib"),
)
sys.dont_write_bytecode = True

from ninebites import (
    OSASCRIPT,
    log_info,
    log_warning,
    module_output,
)

NAME = "jxa_executor"
DESCRIPTION = (
    "Evaluate JXA (JavaScript for Automation) code given in the `code` "
    "parameter via osascript -l JavaScript. Returns output."
)
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"


@module_output(NAME)
def run(code=""):
    code = str(code)
    if len(code) >= 2 and code[0] == code[-1] and code[0] in "\"'":
        code = code[1:-1]  # defensive: strip leftover matching quotes
    if not code.strip():
        log_warning('Usage: code=<jxa> e.g. code="1+1"')
        return {"ok": False}

    # code passed as argv, not through a shell -> no quoting issues
    try:
        out = subprocess.run(
            [OSASCRIPT, "-l", "JavaScript", "-e", code],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        log_warning(f"Executor: osascript -l JavaScript failed: {e}")
        return {"ok": False, "error": str(e)}
    if out.returncode != 0:
        log_warning(
            "Executor: osascript -l JavaScript failed: "
            f"{(out.stderr or out.stdout).strip()}"
        )
        return {"ok": False, "error": (out.stderr or out.stdout).strip()}

    if out.stdout:
        log_info(f"Output: {out.stdout.rstrip()}")
    return {"ok": True, "output": out.stdout}


if __name__ == "__main__":
    run(code=sys.argv[1] if len(sys.argv) > 1 else "")
