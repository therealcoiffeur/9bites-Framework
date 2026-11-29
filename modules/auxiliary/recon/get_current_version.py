#!/usr/bin/env python3
"""Retrieve the macOS version and build.

Run directly:
    python3 modules/auxiliary/recon/get_current_version.py

Run via framework:
    python3 9bites_framework.py run auxiliary/recon/get_current_version

Call from a module:
    from ninebites import run_module
    ver = run_module("auxiliary/recon/get_current_version")
"""

import functools
import os
import subprocess
import sys

sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 "..", "..", "..", "lib"),
)
sys.dont_write_bytecode = True

from ninebites import SW_VERS, log_info, log_warning, module_output

NAME = "get_current_version"
DESCRIPTION = "Retrieve the macOS product version and build number."
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"


@functools.lru_cache(maxsize=1)
def _version_info():
    out = subprocess.run(
        [SW_VERS],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    info = dict(
        line.split(":", 1)
        for line in out.stdout.splitlines()
        if ":" in line
    )
    return tuple((key.strip(), value.strip()) for key, value in info.items())


@module_output(NAME)
def run():
    try:
        info = dict(_version_info())
    except (
        OSError,
        subprocess.TimeoutExpired,
        subprocess.CalledProcessError,
    ) as e:
        log_warning(f"sw_vers unavailable: {e}")
        return {
            "version": "unknown",
            "build": "unknown",
            "error": str(e),
        }

    version = info.get("ProductVersion", "unknown")
    build = info.get("BuildVersion", "unknown")

    log_info(f"Version: {version} (build {build})")

    return {"version": version, "build": build}


if __name__ == "__main__":
    run()
