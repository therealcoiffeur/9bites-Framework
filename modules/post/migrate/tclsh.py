#!/usr/bin/env python3
"""Load a dylib into tclsh.

/usr/bin/tclsh (Tcl.framework tclsh8.5) carries `com.apple.security.cs.disable-library-validation`
to true, so the Tcl `load <dylib>` command dlopen()s an arbitrary unsigned
dylib. Its constructors run inside the tclsh process. The module feeds tclsh a
one line script (`load` then immediate `exit`), so after the dylib's
constructors have run the host exits without executing anything else. The dylib
may also call exit() in its constructor to stop the host at dlopen time. The
dylib should export <Basename>_Init (e.g. Implant_Init for implant.dylib)
for a clean load. Without it, load still runs the constructors and then reports
the missing symbol.

Run directly:
    python3 modules/post/migrate/tclsh.py /tmp/implant.dylib

Run via framework:
    python3 9bites_framework.py run post/migrate/tclsh dylib=/tmp/implant.dylib

Call from a module:
    from ninebites import run_module
    run_module("post/migrate/tclsh", dylib="/tmp/implant.dylibb")
"""

import os
import stat
import subprocess
import sys

sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 "..", "..", "..", "lib"),
)
sys.dont_write_bytecode = True

from ninebites import (
    TCLSH,
    log_info,
    log_success,
    log_warning,
    module_output,
)

NAME = "tclsh"
DESCRIPTION = "Load `dylib` into /usr/bin/tclsh."
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"

TIMEOUT = 60
MACHO_MAGICS = (
    b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf",  # fat
    b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",  # 32-bit
    b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe",  # 64-bit
)
# Characters that cannot appear inside a Tcl {...} braced word.
TCL_UNSAFE = set('{}[]$"\\')
LOADED_MARKER = "couldn't find procedure"  # dlopen()ed, missing <Name>_Init


def _check_dylib(dylib):
    raw = str(dylib).strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
        raw = raw[1:-1]  # defensive: strip leftover matching quotes
    if not raw:
        raise ValueError("dylib is required, e.g. dylib=/tmp/implant.dylib")
    if TCL_UNSAFE & set(raw):
        raise ValueError(
            "dylib path must not contain Tcl special characters: "
            + " ".join(sorted(TCL_UNSAFE))
        )
    try:
        path = os.path.realpath(raw)
    except (TypeError, ValueError, OSError) as e:
        raise ValueError(f"invalid dylib path {raw!r}: {e}")
    try:
        info = os.lstat(path)
    except OSError:
        raise ValueError(f"dylib not found: {raw}")
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f"dylib is not a regular file: {path}")
    try:
        with open(path, "rb") as handle:
            head = handle.read(4)
    except OSError as e:
        raise ValueError(f"dylib is not readable: {e}")
    if head not in MACHO_MAGICS:
        raise ValueError(f"dylib is not a Mach-O image: {path}")
    return path


@module_output(NAME)
def run(dylib=""):
    try:
        path = _check_dylib(dylib)
    except ValueError as e:
        log_warning(f"tclsh dylib: {e}")
        return {"ok": False, "error": str(e)}

    if not os.path.isfile(TCLSH) or not os.access(TCLSH, os.X_OK):
        error = f"tclsh is not available at {TCLSH}"
        log_warning(f"tclsh dylib: {error}")
        return {"ok": False, "error": error}

    # The path is embedded in a Tcl braced word; _check_dylib rejected the
    # characters that could break out of it. Script goes via stdin.
    script = (
        f"if {{[catch {{load {{{path}}}}} err]}} {{"
        f"puts \"load failed: $err\"; exit 3"
        f"}} {{puts \"loaded\"; exit 0}}\n"
    )
    log_info(f"tclsh dylib: load {path}")
    try:
        proc = subprocess.run(
            [TCLSH],
            input=script,
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        log_warning(f"tclsh dylib: {e}")
        return {"ok": False, "dylib": path, "error": str(e)}

    output = (proc.stderr or "") + (proc.stdout or "")
    # The one-line script exits 0 (loaded) or 3 (load failed). If the
    # dylib's constructor calls exit(N), the host exits with N right
    # after the dlopen. A signal exit means the host died in the load.
    loaded = (
        proc.returncode == 0
        or LOADED_MARKER in output
        or proc.returncode < 0
        or (proc.returncode > 0 and proc.returncode not in (1, 3))
    )
    result = {
        "ok": loaded,
        "dylib": path,
        "target": TCLSH,
        "dylib_loaded": loaded,
        "returncode": proc.returncode,
        "output": proc.stdout,
        "stderr": proc.stderr,
    }
    if loaded:
        if proc.returncode > 0 and proc.returncode not in (1, 3):
            log_success(
                f"tclsh dylib: {path} loaded by {TCLSH}. dylib "
                f"constructor exited the host with code {proc.returncode}"
            )
            result["note"] = (
                "dylib constructor called exit(); host stopped right "
                "after the dylib was loaded"
            )
        elif proc.returncode == 0:
            log_success(f"tclsh dylib: {path} loaded by {TCLSH}")
        else:
            # dlopen() ran the constructors; Tcl only complains afterwards
            # about the missing <Basename>_Init entry point.
            log_success(
                f"tclsh dylib: {path} was dlopen()ed by {TCLSH} "
                "(constructors ran. No <Basename>_Init export)"
            )
            result["note"] = (
                "dylib was loaded; export <Basename>_Init for a clean load"
            )
    else:
        log_warning(
            f"tclsh dylib: {TCLSH} did not load {path}: {output.strip()}"
        )
        result["error"] = output.strip() or f"exit status {proc.returncode}"
    return result


if __name__ == "__main__":
    run(dylib=sys.argv[1] if len(sys.argv) > 1 else "")
