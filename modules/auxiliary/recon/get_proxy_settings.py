#!/usr/bin/env python3
"""Retrieve the system proxy configuration.

Run directly:
    python3 modules/auxiliary/recon/get_proxy_settings.py

Run via framework:
    python3 9bites_framework.py run auxiliary/recon/get_proxy_settings

Call from a module:
    from ninebites import run_module
    proxy = run_module("auxiliary/recon/get_proxy_settings")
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
    SCUTIL,
    log_info,
    log_warning,
    module_output,
)

NAME = "get_proxy_settings"
DESCRIPTION = (
    "Retrieve the proxy configuration (scutil --proxy): per-protocol "
    "host/port/enabled plus the bypass exceptions list."
)
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"

_PROXY_PREFIXES = (
    ("http", "HTTP"),
    ("https", "HTTPS"),
    ("ftp", "FTP"),
    ("socks", "SOCKS"),
)


def _scalar(key, value):
    if value in ("1", "0") and key.endswith(("Enable", "Passive")):
        return value == "1"
    if re.fullmatch(r"\d+", value):
        return int(value)
    return value


def _parse_scutil(text):
    """Parse the scutil `<dictionary> { key : value ... }` output format."""
    root = None
    stack = []
    current = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.endswith("{"):
            head = line[:-1].strip()
            key, sep, value = head.partition(":")
            if sep:
                key = key.strip()
                value = value.strip()
            else:
                key = None
                value = head
            if value.startswith("<dictionary>"):
                container = {}
            elif value.startswith("<array>"):
                container = []
            else:
                continue
            if root is None:
                root = container
            if current is None:
                current = container
            elif isinstance(current, dict):
                current[key] = container
            else:
                current.append(container)
            stack.append(current)
            current = container
        elif line == "}":
            if stack:
                current = stack.pop()
        elif current is not None:
            key, sep, value = line.partition(":")
            if not sep:
                continue
            key = key.strip()
            parsed = _scalar(key, value.strip())
            if isinstance(current, dict):
                current[key] = parsed
            else:
                current.append(parsed)
    return root if isinstance(root, dict) else {}


@module_output(NAME)
def run():
    try:
        completed = subprocess.run(
            [SCUTIL, "--proxy"],
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        )
        raw = (completed.stdout + completed.stderr).strip()
    except (
        OSError,
        subprocess.TimeoutExpired,
        subprocess.CalledProcessError,
    ) as e:
        log_warning(f"scutil --proxy failed: {e}")
        return {
            "source": "none",
            "settings": {},
            "proxies": {},
            "exceptions": [],
            "raw": "",
            "error": str(e),
        }

    settings = _parse_scutil(raw)

    proxies = {}
    for name, prefix in _PROXY_PREFIXES:
        enable_key = f"{prefix}Enable"
        if enable_key not in settings:
            continue
        proxies[name] = {
            "enabled": bool(settings.get(enable_key)),
            "host": settings.get(f"{prefix}Proxy"),
            "port": settings.get(f"{prefix}Port"),
        }

    exceptions = settings.get("ExceptionsList")
    if not isinstance(exceptions, list):
        exceptions = []

    log_info("Proxy settings (source: scutil):")
    for name, proxy in proxies.items():
        if proxy["enabled"]:
            print(
                f"    {name}: {proxy['host']}:{proxy['port']} (enabled)"
            )
        else:
            print(f"    {name}: disabled")
    if exceptions:
        print(f"    bypass exceptions: {', '.join(map(str, exceptions))}")

    return {
        "source": "scutil",
        "settings": settings,
        "proxies": proxies,
        "exceptions": exceptions,
        "raw": raw,
    }


if __name__ == "__main__":
    run()
