#!/usr/bin/env python3
"""Check whether the machine is managed by an MDM (Mobile Device Management).

Run directly:
    python3 modules/auxiliary/recon/get_mdm_status.py

Run via framework:
    python3 9bites_framework.py run auxiliary/recon/get_mdm_status

Call from a module:
    from ninebites import run_module
    mdm = run_module("auxiliary/recon/get_mdm_status")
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
    PROFILES,
    log_info,
    log_success,
    log_warning,
    module_output,
)

NAME = "get_mdm_status"
DESCRIPTION = (
    "Check whether the machine is MDM managed "
    "(profiles status -type enrollment)."
)
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"

# On-disk enrollment marker, consulted when profiles(1) cannot answer.
SETTINGS_PLIST = "/private/var/db/ConfigurationProfiles/Settings.plist"

YES_WORDS = ("yes", "true", "enabled", "enrolled")


@functools.lru_cache(maxsize=1)
def _enrollment_text():
    out = subprocess.run(
        [PROFILES, "status", "-type", "enrollment"],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return (out.stdout + out.stderr).strip()


def _parse_status(text):
    """Return (mdm, dep_enrolled); None when the output cannot be parsed."""
    if not text:
        return None, None
    m = re.search(r"MDM enrollment:\s*(\w+)", text, re.IGNORECASE)
    if m:
        mdm = m.group(1).lower() in YES_WORDS
    else:
        # Older macOS prints a bare "yes"/"no".
        bare = text.lower()
        if bare in YES_WORDS:
            mdm = True
        elif bare in ("no", "not enrolled", "disabled"):
            mdm = False
        else:
            mdm = None
    d = re.search(r"Enrolled via DEP:\s*(\w+)", text, re.IGNORECASE)
    dep = d.group(1).lower() in YES_WORDS if d else None
    return mdm, dep


@module_output(NAME)
def run():
    try:
        text = _enrollment_text()
    except (
        OSError,
        subprocess.TimeoutExpired,
        subprocess.CalledProcessError,
    ) as e:
        log_warning(f"profiles status failed ({e}). Using {SETTINGS_PLIST}.")
        text = ""

    mdm, dep = _parse_status(text)
    if mdm is None:
        mdm = os.path.exists(SETTINGS_PLIST)
        source = "filesystem"
    else:
        source = "profiles"

    log_info(f"MDM enrollment: {'yes' if mdm else 'no'} (source: {source})")
    if dep is not None:
        log_info(f"Enrolled via DEP: {'yes' if dep else 'no'}")
    if mdm:
        log_success("Machine is MDM managed.")
    else:
        log_info("Machine is not MDM managed.")

    return {
        "mdm": mdm,
        "dep_enrolled": dep,
        "source": source,
        "raw": text,
    }


if __name__ == "__main__":
    run()
