#!/usr/bin/env python3
"""Assess processes as potential root-injection candidates.

Processes come from auxiliary/recon/get_processes. Each binary is resolved with
proc_pidpath and checked with codesign for hardened runtime / entitlements, and
its path against SIP protected locations. This is a conservative heuristic. It
does not attempt injection or claim that a candidate is actually injectable.

Run directly:
    python3 modules/auxiliary/recon/get_injectable_process.py

Run via framework:
    python3 9bites_framework.py run auxiliary/recon/get_injectable_process

Call from a module:
    from ninebites import run_module
    run_module("auxiliary/recon/get_injectable_process")
"""

import contextlib
import ctypes
import io
import os
import plistlib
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
    CODESIGN,
    log_info,
    log_warning,
    module_output,
    paint,
    run_module,
)

NAME = "get_injectable_process"
DESCRIPTION = (
    "Classify potential root-injection candidates using SIP-protected paths, "
    "hardened runtime flags and entitlements; no injection is attempted."
)
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"

SIP_DIRS = ("/System", "/usr", "/bin", "/sbin", "/Library/Apple")
HARDENED_RUNTIME_FLAG = 0x10000

_libproc = ctypes.CDLL("/usr/lib/libproc.dylib")
_libproc.proc_pidpath.restype = ctypes.c_int
_libproc.proc_pidpath.argtypes = [
    ctypes.c_int,
    ctypes.c_void_p,
    ctypes.c_uint32,
]


def _pidpath(pid):
    buf = ctypes.create_string_buffer(4096)
    if _libproc.proc_pidpath(pid, buf, len(buf)) <= 0:
        return None
    return buf.value.decode(errors="replace") or None


def _codesign_info(path):
    """-> (signed, hardened, get_task_allow)"""
    try:
        details = subprocess.run(
            [CODESIGN, "-dvv", "--entitlements", ":-", path],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return None
    text = details.stdout + details.stderr
    signed = (
        "code object is not signed at all" not in text
        and details.returncode == 0
    )
    flags_match = re.search(
        r"\bflags=0x([0-9a-f]+)(?:\(([^)]*)\))?",
        text,
        re.IGNORECASE,
    )
    hardened = False
    if flags_match:
        flag_value = int(flags_match.group(1), 16)
        flag_names = {
            name.strip().lower()
            for name in (flags_match.group(2) or "").split(",")
        }
        hardened = bool(flag_value & HARDENED_RUNTIME_FLAG) or (
            "runtime" in flag_names
        )
    gta = False
    if details.returncode == 0 and details.stdout.strip():
        try:
            pl = plistlib.loads(details.stdout.encode())
            gta = bool(pl.get("com.apple.security.get-task-allow", False))
        except (TypeError, ValueError, plistlib.InvalidFileException):
            pass
    return signed, hardened, gta


def _candidate_assessment(path):
    if path is None:
        return None, "binary path unknown"
    real_path = os.path.realpath(path)
    protected = any(
        real_path == directory or real_path.startswith(directory + "/")
        for directory in SIP_DIRS
    )
    if real_path == "/usr/local" or real_path.startswith("/usr/local/"):
        protected = False
    if protected:
        return False, "SIP-protected location"
    codesign_info = _codesign_info(real_path)
    if codesign_info is None:
        return None, "code-signing information unavailable"
    signed, hardened, gta = codesign_info
    if gta:
        return True, "get-task-allow entitlement"
    if hardened:
        return (
            False,
            "hardened runtime (library validation blocks injected code)",
        )
    if signed:
        return True, "signed, non-hardened"
    return True, "unsigned, non-hardened"


@module_output(NAME)
def run():
    with contextlib.redirect_stdout(io.StringIO()):
        process_result = run_module("auxiliary/recon/get_processes")
    if process_result.get("error"):
        error = process_result["error"]
        log_warning(f"Injection candidates: process listing failed: {error}")
        return {"processes": [], "candidates": [], "error": error}
    procs = process_result.get("processes", [])

    results = []
    assessment_cache = {}
    for p in procs:
        path = p["cmd"] if p["cmd"].startswith("/") else _pidpath(p["pid"])
        cache_key = os.path.realpath(path) if path else None
        if cache_key not in assessment_cache:
            assessment_cache[cache_key] = _candidate_assessment(path)
        candidate, reason = assessment_cache[cache_key]
        results.append(
            {
                "pid": p["pid"],
                "user": p["user"],
                "path": path,
                "candidate": candidate,
                "injectable": None,
                "reason": reason,
            }
        )

    candidate_rows = [r for r in results if r["candidate"] is True]
    log_info(
        "Potential injection candidates "
        f"({len(candidate_rows)}/{len(results)}. Heuristic only):"
    )
    for r in candidate_rows:
        print(
            f"    {r['user']}:{r['pid']} {r['path']} -> "
            f"{paint('CANDIDATE', 'yellow')} ({r['reason']})"
        )

    return {
        "processes": results,
        "candidates": candidate_rows,
        "assessment": "heuristic_only",
    }


if __name__ == "__main__":
    run()
