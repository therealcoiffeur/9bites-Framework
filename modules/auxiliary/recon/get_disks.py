#!/usr/bin/env python3
"""List disks and their mount paths.

Run directly:
    python3 modules/auxiliary/recon/get_disks.py

Run via framework:
    python3 9bites_framework.py run auxiliary/recon/get_disks

Call from a module:
    from ninebites import run_module
    disks = run_module("auxiliary/recon/get_disks")
"""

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

from ninebites import MOUNT, log_info, log_warning, module_output

NAME = "get_disks"
DESCRIPTION = (
    "List mounted disks (device, filesystem, mount path) via mount(8)."
)
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"


@module_output(NAME)
def run():
    try:
        out = subprocess.run(
            [MOUNT], capture_output=True, text=True, timeout=30, check=True
        ).stdout
    except (
        OSError,
        subprocess.TimeoutExpired,
        subprocess.CalledProcessError,
    ) as e:
        log_warning(f"Mount failed: {e}")
        return {"disks": [], "error": str(e)}

    disks = []
    for line in out.splitlines():
        m = re.match(r"^(/dev/\S+) on (.+?) \(([^,]+)", line)
        if m:
            disks.append(
                {"dev": m.group(1), "mount": m.group(2), "fstype": m.group(3)})

    log_info("Disks:")
    for d in disks:
        print(f"    {d['dev']} ({d['fstype']}) -> {d['mount']}")

    return {"disks": disks}


if __name__ == "__main__":
    run()
