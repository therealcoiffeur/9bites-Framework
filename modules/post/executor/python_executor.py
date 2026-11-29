#!/usr/bin/env python3
"""Evaluate Python from code parameter.

If `code` is an expression, its value is returned as `result`. Otherwise
it is exec'd and anything it prints is captured as `output`.

Run directly:
    python3 modules/post/executor/python_executor.py "print(1+1)"

Run via framework:
    python3 9bites_framework.py run post/executor/python_executor code="print(1+1)"

Call from a module:
    from ninebites import run_module
    run_module("post/executor/python_executor", code="1+1")
"""

import contextlib
import io
import os
import sys

sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 "..", "..", "..", "lib"),
)
sys.dont_write_bytecode = True

from ninebites import (
    log_info,
    log_success,
    log_warning,
    module_output,
)

NAME = "python_executor"
DESCRIPTION = (
    "Evaluate Python code given in the `code` parameter. Returns "
    "result/output."
)
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"


@module_output(NAME)
def run(code=""):
    code = str(code)
    if len(code) >= 2 and code[0] == code[-1] and code[0] in "\"'":
        code = code[1:-1]  # defensive: strip leftover matching quotes
    if not code.strip():
        log_warning('Usage: code=<python code> e.g. code="print(1+1)"')
        return {"ok": False}

    ns = {"__name__": "__main__"}
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            try:
                compiled = compile(code, "<string>", "eval")
            except SyntaxError:
                result = None
                compiled = compile(code, "<string>", "exec")
                # Trusted operator input. This module is intentionally an
                # unrestricted Python executor.
                exec(compiled, ns)  # nosec B102
            else:
                result = eval(compiled, ns)  # nosec B307
    except Exception as e:
        log_warning(f"Executor: {type(e).__name__}: {e}")
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}

    output = buf.getvalue()
    if output:
        log_info(f"Output: {output.rstrip()}")
    if result is not None:
        log_success(f"Result: {result!r}")
    return {"ok": True, "result": result, "output": output}


if __name__ == "__main__":
    run(code=sys.argv[1] if len(sys.argv) > 1 else "")
