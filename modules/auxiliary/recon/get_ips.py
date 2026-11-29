#!/usr/bin/env python3
"""List network interfaces and their IP addresses.

Run directly:
    python3 modules/auxiliary/recon/get_ips.py

Run via framework:
    python3 9bites_framework.py run auxiliary/recon/get_ips

Call from a module:
    from ninebites import run_module
    ips = run_module("auxiliary/recon/get_ips")
"""

import ipaddress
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
    IFCONFIG,
    log_info,
    log_warning,
    module_output,
    paint,
)

NAME = "get_ips"
DESCRIPTION = "List network interfaces and their IP addresses (ifconfig -a)."
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"

_INTERFACE_HEADER = re.compile(
    r"^([^\s:]+):\s+flags=([0-9a-fA-F]+)<([^>]*)>(.*)$"
)
_MTU = re.compile(r"(?:^|\s)mtu\s+(\d+)(?:\s|$)")


def _value_after(parts, key):
    """Return the token following *key*, if one is present."""
    try:
        index = parts.index(key)
    except ValueError:
        return None
    if index + 1 >= len(parts):
        return None
    return parts[index + 1]


def _ipv4_mask(value):
    """Return a dotted IPv4 netmask and prefix length."""
    if value is None:
        return None, None
    try:
        if value.lower().startswith("0x"):
            number = int(value, 16)
            if not 0 <= number <= 0xffffffff:
                raise ValueError
            mask = str(ipaddress.IPv4Address(number))
        else:
            mask = str(ipaddress.IPv4Address(value))
        prefix_length = ipaddress.IPv4Network(
            f"0.0.0.0/{mask}"
        ).prefixlen
    except ValueError:
        return value, None
    return mask, prefix_length


def _parse_ifconfig(text):
    """Parse macOS ifconfig(8) output into serializable interface records."""
    interfaces = []
    current = None

    for raw_line in text.splitlines():
        if raw_line and not raw_line[0].isspace():
            match = _INTERFACE_HEADER.match(raw_line)
            if match is None:
                current = None
                continue
            remainder = match.group(4)
            mtu_match = _MTU.search(remainder)
            flags = [flag for flag in match.group(3).split(",") if flag]
            current = {
                "name": match.group(1),
                "flags": flags,
                "mtu": int(mtu_match.group(1)) if mtu_match else None,
                "status": None,
                "mac": None,
                "ipv4": [],
                "ipv6": [],
            }
            interfaces.append(current)
            continue

        if current is None:
            continue
        parts = raw_line.strip().split()
        if not parts:
            continue

        if parts[0] == "ether" and len(parts) >= 2:
            current["mac"] = parts[1].lower()
        elif parts[0] == "status:" and len(parts) >= 2:
            current["status"] = parts[1].lower()
        elif parts[0] == "inet" and len(parts) >= 2:
            netmask, prefix_length = _ipv4_mask(
                _value_after(parts, "netmask")
            )
            address = {
                "address": parts[1],
                "netmask": netmask,
                "prefix_length": prefix_length,
                "broadcast": _value_after(parts, "broadcast"),
            }
            if "-->" in parts:
                address["destination"] = _value_after(parts, "-->")
            current["ipv4"].append(address)
        elif parts[0] == "inet6" and len(parts) >= 2:
            address, separator, zone = parts[1].partition("%")
            prefix = _value_after(parts, "prefixlen")
            try:
                prefix_length = int(prefix) if prefix is not None else None
            except ValueError:
                prefix_length = None
            current["ipv6"].append(
                {
                    "address": address,
                    "prefix_length": prefix_length,
                    "scope": zone if separator else None,
                    "scope_id": _value_after(parts, "scopeid"),
                }
            )

    return interfaces


@module_output(NAME)
def run():
    try:
        output = subprocess.run(
            [IFCONFIG, "-a"],
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        ).stdout
    except (
        OSError,
        subprocess.TimeoutExpired,
        subprocess.CalledProcessError,
    ) as error:
        log_warning(f"ifconfig failed: {error}")
        return {"interfaces": [], "error": str(error)}

    interfaces = _parse_ifconfig(output)

    log_info("Network interfaces:")
    for interface in interfaces:
        active = interface["status"] == "active"
        name = paint(interface["name"],
                     "green") if active else interface["name"]
        details = []
        if interface["status"]:
            details.append(interface["status"])
        if interface["mac"]:
            details.append(interface["mac"])
        suffix = f" ({', '.join(details)})" if details else ""
        print(f"    {name}{suffix}")
        for address in interface["ipv4"]:
            prefix = address["prefix_length"]
            cidr = f"/{prefix}" if prefix is not None else ""
            print(f"        IPv4 {address['address']}{cidr}")
        for address in interface["ipv6"]:
            prefix = address["prefix_length"]
            cidr = f"/{prefix}" if prefix is not None else ""
            scope = f"%{address['scope']}" if address["scope"] else ""
            print(f"        IPv6 {address['address']}{scope}{cidr}")

    return {"interfaces": interfaces}


if __name__ == "__main__":
    run()
