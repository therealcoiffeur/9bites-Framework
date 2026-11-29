#!/usr/bin/env python3
"""List DNS resolvers, nameservers, and search domains.

Run directly:
    python3 modules/auxiliary/recon/get_dns.py

Run via framework:
    python3 9bites_framework.py run auxiliary/recon/get_dns

Call from a module:
    from ninebites import run_module
    dns = run_module("auxiliary/recon/get_dns")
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

NAME = "get_dns"
DESCRIPTION = (
    "List DNS resolvers, nameservers, and search domains "
    "(scutil --dns, fallback /etc/resolv.conf)."
)
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"

RESOLV_CONF = "/etc/resolv.conf"

_RESOLVER_HEADER = re.compile(r"^resolver #(\d+)\s*$", re.MULTILINE)
_SCOPED_HEADER = re.compile(
    r"^DNS configuration \(for scoped queries\)", re.MULTILINE
)
_NAMESERVER = re.compile(
    r"^\s+nameserver\[\d+\]\s*:\s*(\S+)\s*$", re.MULTILINE
)
_SEARCH_DOMAIN = re.compile(
    r"^\s+search domain\[\d+\]\s*:\s*(.+?)\s*$", re.MULTILINE
)
_DOMAIN = re.compile(r"^\s+domain\s*:\s*(.+?)\s*$", re.MULTILINE)
_IF_INDEX = re.compile(r"^\s+if_index\s*:\s*(\d+)", re.MULTILINE)


def _unique(items):
    seen = set()
    out = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _parse_scutil_dns(text):
    """Parse scutil --dns output into serializable resolver records."""
    scoped = _SCOPED_HEADER.search(text)
    scoped_start = scoped.start() if scoped else len(text)
    headers = list(_RESOLVER_HEADER.finditer(text))
    resolvers = []
    for index, header in enumerate(headers):
        body_start = header.end()
        body_end = (
            headers[index + 1].start()
            if index + 1 < len(headers)
            else len(text)
        )
        body = text[body_start:body_end]
        if_index = _IF_INDEX.search(body)
        resolvers.append(
            {
                "id": int(header.group(1)),
                "scope": (
                    "scoped" if header.start() > scoped_start else "global"
                ),
                "nameservers": _NAMESERVER.findall(body),
                "search_domains": _SEARCH_DOMAIN.findall(body),
                "domains": _DOMAIN.findall(body),
                "if_index": int(if_index.group(1)) if if_index else None,
            }
        )
    return resolvers


def _parse_resolv_conf(text):
    """Return (nameservers, search_domains) from resolv.conf(5) content."""
    nameservers = []
    search_domains = []
    for line in text.splitlines():
        parts = line.split()
        if not parts or parts[0].startswith("#"):
            continue
        if parts[0] == "nameserver" and len(parts) >= 2:
            nameservers.append(parts[1])
        elif parts[0] in ("search", "domain"):
            search_domains.extend(parts[1:])
    return nameservers, search_domains


@module_output(NAME)
def run():
    try:
        completed = subprocess.run(
            [SCUTIL, "--dns"],
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        )
        raw = (completed.stdout + completed.stderr).strip()
        resolvers = _parse_scutil_dns(raw)
        source = "scutil"
    except (
        OSError,
        subprocess.TimeoutExpired,
        subprocess.CalledProcessError,
    ) as error:
        log_warning(
            f"scutil --dns unavailable ({error}). Trying {RESOLV_CONF}.")
        try:
            with open(RESOLV_CONF, encoding="utf-8") as resolv_file:
                raw = resolv_file.read()
        except OSError as read_error:
            log_warning(f"Cannot read {RESOLV_CONF}: {read_error}")
            return {
                "resolvers": [],
                "nameservers": [],
                "search_domains": [],
                "source": "none",
                "error": str(read_error),
            }
        nameservers, search_domains = _parse_resolv_conf(raw)
        resolvers = [
            {
                "id": 1,
                "scope": "global",
                "nameservers": nameservers,
                "search_domains": search_domains,
                "domains": [],
                "if_index": None,
            }
        ]
        source = "resolv.conf"

    nameservers = _unique(
        [ns for r in resolvers for ns in r["nameservers"]]
    )
    search_domains = _unique(
        [
            domain
            for r in resolvers
            for domain in r["search_domains"] + r["domains"]
        ]
    )

    log_info(f"DNS resolvers (source: {source}):")
    for resolver in resolvers:
        print(f"    resolver #{resolver['id']} ({resolver['scope']})")
        for nameserver in resolver["nameservers"]:
            print(f"        nameserver {nameserver}")
        for domain in resolver["search_domains"] + resolver["domains"]:
            print(f"        domain {domain}")
    log_info(
        f"Nameservers: {', '.join(nameservers) if nameservers else 'none'}")
    if search_domains:
        log_info(f"Search domains: {', '.join(search_domains)}")

    return {
        "resolvers": resolvers,
        "nameservers": nameservers,
        "search_domains": search_domains,
        "source": source,
        "raw": raw,
    }


if __name__ == "__main__":
    run()
