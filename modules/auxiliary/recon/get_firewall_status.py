#!/usr/bin/env python3
"""Retrieve the firewall status.

Run directly:
    python3 modules/auxiliary/recon/get_firewall_status.py

Run via framework:
    python3 9bites_framework.py run auxiliary/recon/get_firewall_status

Call from a module:
    from ninebites import run_module
    fw = run_module("auxiliary/recon/get_firewall_status")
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

from ninebites import (
    SOCKETFILTERFW,
    log_info,
    log_warning,
    module_output,
)

NAME = "get_firewall_status"
DESCRIPTION = (
    "Retrieve the application firewall status "
    "(socketfilterfw global state, stealth mode, block-all, signed apps)."
)
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"

_GETTERS = (
    ("global_state", "--getglobalstate"),
    ("stealth_mode", "--getstealthmode"),
    ("block_all", "--getblockall"),
    ("allow_signed", "--getallowsigned"),
)


def _getter_text(flag):
    """Run one socketfilterfw getter; return its combined output text."""
    out = subprocess.run(
        [SOCKETFILTERFW, flag],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return (out.stdout + out.stderr).strip()


def _enabled_disabled(text):
    m = re.search(r"\b(enabled|disabled)\b", text, re.IGNORECASE)
    return m.group(1).lower() if m else None


def _on_off(text):
    m = re.search(r"\b(on|off)\b", text, re.IGNORECASE)
    return m.group(1).lower() if m else None


@module_output(NAME)
def run():
    raw = {}
    errors = []
    for key, flag in _GETTERS:
        try:
            raw[key] = _getter_text(flag)
        except (OSError, subprocess.TimeoutExpired) as e:
            log_warning(f"socketfilterfw {flag} failed: {e}")
            errors.append(f"{key}: {e}")

    global_state = raw.get("global_state", "")
    firewall = _enabled_disabled(global_state)

    stealth = _on_off(raw.get("stealth_mode", ""))
    block_all = _enabled_disabled(raw.get("block_all", ""))

    allow_signed = {}
    for kind, state in re.findall(
        r"allow (built-in|downloaded) signed software\s+(\w+)",
        raw.get("allow_signed", ""),
        re.IGNORECASE,
    ):
        allow_signed[kind.lower()] = state.upper() == "ENABLED"

    log_info(f"Firewall: {firewall or 'unknown'}")
    if stealth is not None:
        log_info(f"Stealth mode: {stealth}")
    if block_all is not None:
        log_info(f"Block all incoming: {block_all}")
    for kind, enabled in allow_signed.items():
        log_info(f"Allow {kind} signed software: {enabled}")

    result = {
        "firewall": firewall,
        "stealth_mode": None if stealth is None else stealth == "on",
        "block_all": None if block_all is None else block_all == "enabled",
        "allow_signed": allow_signed or None,
        "raw": raw,
    }
    if firewall is None and errors:
        result["error"] = "; ".join(errors)
    return result


if __name__ == "__main__":
    run()
