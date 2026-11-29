#!/usr/bin/env python3
"""Check remote login status and parse sshd_config.

Reports whether the com.openssh.sshd launchd service is loaded/running and
the effective sshd_config directives (including sshd_config.d includes).
Key material under ~/.ssh is intentionally not touched here; use
post/loot/get_ssh_keys for that.

Run directly:
    python3 modules/auxiliary/recon/get_ssh_status.py

Run via framework:
    python3 9bites_framework.py run auxiliary/recon/get_ssh_status

Call from a module:
    from ninebites import run_module
    ssh = run_module("auxiliary/recon/get_ssh_status")
"""

import glob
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
    LAUNCHCTL,
    log_info,
    log_warning,
    module_output,
)

NAME = "get_ssh_status"
DESCRIPTION = (
    "Check remote login (sshd) status via launchctl and parse "
    "sshd_config (with sshd_config.d includes). Keys are left to "
    "post/loot/get_ssh_keys."
)
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"

SSHD_LABEL = "com.openssh.sshd"
SSHD_CONFIG = "/etc/ssh/sshd_config"

INTERESTING = (
    "Port",
    "ListenAddress",
    "PermitRootLogin",
    "PasswordAuthentication",
    "PubkeyAuthentication",
    "AuthorizedKeysFile",
    "AllowUsers",
    "AllowGroups",
    "UsePAM",
    "X11Forwarding",
    "GatewayPorts",
)


def _sshd_state():
    """Return (loaded, running, pid, error) via launchctl list."""
    try:
        out = subprocess.run(
            [LAUNCHCTL, "list", SSHD_LABEL],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, None, None, str(e)
    if out.returncode != 0:
        return False, False, None, None
    pid = None
    first = out.stdout.splitlines()[0] if out.stdout.strip() else ""
    fields = first.split("\t")
    if fields and fields[0].isdigit():
        pid = int(fields[0])
    return True, pid is not None, pid, None


def _parse_sshd_config(path):
    """Return the effective directives of one sshd_config file.

    Include directives are expanded (one level deep via glob, like sshd).
    First occurrence of a directive wins, as in sshd.
    """
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError:
        return None
    directives = {}
    base = os.path.dirname(path)
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(None, 1)
        key = parts[0]
        value = parts[1].strip() if len(parts) > 1 else ""
        if key == "Include":
            for pattern in value.split():
                if not os.path.isabs(pattern):
                    pattern = os.path.join(base, pattern)
                for included in sorted(glob.glob(pattern)):
                    sub = _parse_sshd_config(included)
                    if sub:
                        for sub_key, sub_value in sub.items():
                            directives.setdefault(sub_key, sub_value)
            continue
        directives.setdefault(key, value)
    return directives


@module_output(NAME)
def run():
    loaded, running, pid, error = _sshd_state()
    config = _parse_sshd_config(SSHD_CONFIG)

    notes = []
    if error:
        notes.append(f"launchctl: {error}")
    if config is None:
        notes.append(f"cannot read {SSHD_CONFIG}")

    if running:
        log_info(f"Remote login (sshd): running (pid {pid})")
    elif loaded:
        log_info("Remote login (sshd): loaded but not running")
    elif loaded is False:
        log_info("Remote login (sshd): not loaded (remote login off)")
    else:
        log_info("Remote login (sshd): unknown (launchctl unavailable)")

    interesting = {}
    if config is not None:
        interesting = {k: config[k] for k in INTERESTING if k in config}
        log_info(f"sshd_config ({SSHD_CONFIG}):")
        for key, value in interesting.items():
            print(f"    {key} {value}")

    for note in notes:
        log_warning(f"ssh status: {note}")

    result = {
        "sshd_label": SSHD_LABEL,
        "sshd_loaded": loaded,
        "sshd_running": running,
        "sshd_pid": pid,
        "config_path": SSHD_CONFIG,
        "config": interesting,
        "notes": notes,
    }
    if config is not None:
        result["raw_config"] = config
    return result


if __name__ == "__main__":
    run()
