#!/usr/bin/env python3
"""Evaluate Swift from code parameter.

Run directly:
    python3 modules/post/executor/swift_executor.py 'print("hello")'

Run via framework:
    python3 9bites_framework.py run post/executor/swift_executor code='print("hello")'

Call from a module:
    from ninebites import run_module
    run_module("post/executor/swift_executor", code='print("hello")')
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
    SWIFT,
    log_info,
    log_warning,
    module_output,
)

NAME = "swift_executor"
DESCRIPTION = "Evaluate Swift code from the `code` parameter via swift -e."
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"

TIMEOUT = 120  # first swift -e run compiles the one-liner; allow a cold cache


@module_output(NAME)
def run(code=""):
    code = str(code)
    if len(code) >= 2 and code[0] == code[-1] and code[0] in "\"'":
        code = code[1:-1]  # defensive: strip leftover matching quotes
    if not code.strip():
        log_warning('Usage: code=<swift code> e.g. code=\'print("hello")\'')
        return {"ok": False}

    if not os.path.isfile(SWIFT) or not os.access(SWIFT, os.X_OK):
        error = (
            f"swift interpreter is not available at {SWIFT} "
            "(install the Xcode Command Line Tools)"
        )
        log_warning(f"Executor: {error}")
        return {"ok": False, "error": error}

    # code passed as argv, not through a shell -> no quoting issues
    try:
        out = subprocess.run(
            [SWIFT, "-e", code],
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        log_warning(f"Executor: swift failed: {e}")
        return {"ok": False, "error": str(e)}
    if out.returncode != 0:
        log_warning(
            "Executor: swift failed: "
            f"{(out.stderr or out.stdout).strip()}"
        )
        return {"ok": False, "error": (out.stderr or out.stdout).strip()}

    if out.stdout:
        log_info(f"Output: {out.stdout.rstrip()}")
    return {"ok": True, "output": out.stdout}


if __name__ == "__main__":
    run(code=sys.argv[1] if len(sys.argv) > 1 else "")
