#!/usr/bin/env python3
"""List TCP listeners and UDP sockets via lsof.

Run directly:
    python3 modules/auxiliary/recon/get_listening_ports.py

Run via framework:
    python3 9bites_framework.py run auxiliary/recon/get_listening_ports

Call from a module:
    from ninebites import run_module
    ports = run_module("auxiliary/recon/get_listening_ports")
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
    LSOF,
    log_info,
    log_warning,
    module_output,
    paint,
)

NAME = "get_listening_ports"
DESCRIPTION = "List TCP listeners and UDP sockets (lsof -nP -i)."
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"

_LISTEN_SUFFIX = " (LISTEN)"


def _lsof(args):
    return subprocess.run(
        [LSOF, "-nP", *args],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    ).stdout


def _parse_lsof(text):
    """Parse lsof -nP output into listener records."""
    records = []
    for line in text.splitlines()[1:]:  # skip header
        parts = line.split(None, 8)
        if len(parts) < 9:
            continue
        cmd, pid, user, _fd, family, _device, _size, node, name = parts
        if node.upper() not in ("TCP", "UDP"):
            continue
        proto = node.lower()
        listening = False
        if name.endswith(_LISTEN_SUFFIX):
            name = name[: -len(_LISTEN_SUFFIX)].rstrip()
            listening = True
        host, _, port = name.rpartition(":")
        try:
            pid_number = int(pid)
        except ValueError:
            continue
        records.append(
            {
                "proto": proto,
                "family": family,
                "host": host or "*",
                "port": int(port) if port.isdigit() else None,
                "state": "LISTEN" if listening else None,
                "pid": pid_number,
                "user": user,
                "cmd": cmd,
            }
        )
    return records


@module_output(NAME)
def run():
    listeners = []
    errors = []
    seen = set()
    for args in (("-iTCP", "-sTCP:LISTEN"), ("-iUDP",)):
        try:
            output = _lsof(list(args))
        except (
            OSError,
            subprocess.TimeoutExpired,
            subprocess.CalledProcessError,
        ) as e:
            log_warning(f"lsof {' '.join(args)} failed: {e}")
            errors.append(f"{' '.join(args)}: {e}")
            continue
        for record in _parse_lsof(output):
            key = (
                record["proto"],
                record["family"],
                record["host"],
                record["port"],
                record["pid"],
                record["cmd"],
            )
            if key in seen:
                continue
            seen.add(key)
            listeners.append(record)

    listeners.sort(
        key=lambda r: (r["proto"], r["port"] is None,
                       r["port"] or 0, r["host"])
    )

    log_info(f"Listening sockets ({len(listeners)}):")
    for r in listeners:
        port = r["port"] if r["port"] is not None else "*"
        state = f" ({r['state']})" if r["state"] else ""
        user = paint(r["user"], "red") if r["user"] == "root" else r["user"]
        print(
            f"    {r['proto']} {r['host']}:{port}{state} "
            f"pid={r['pid']} user={user} cmd={r['cmd']}"
        )

    result = {"listeners": listeners}
    if not listeners and errors:
        result["error"] = "; ".join(errors)
    return result


if __name__ == "__main__":
    run()
