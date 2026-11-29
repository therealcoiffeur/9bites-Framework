#!/usr/bin/env python3
"""Show the default IPv4 and IPv6 routes.

Run directly:
    python3 modules/auxiliary/recon/get_routes.py

Run via framework:
    python3 9bites_framework.py run auxiliary/recon/get_routes

Call from a module:
    from ninebites import run_module
    routes = run_module("auxiliary/recon/get_routes")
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
    ROUTE,
    log_info,
    log_warning,
    module_output,
)

NAME = "get_routes"
DESCRIPTION = "Show the default IPv4 and IPv6 routes (route -n get default)."
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"


def _parse_route(text, family):
    values = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        values[key.strip().lower()] = value.strip()
    gateway = values.get("gateway")
    interface = values.get("interface")
    if not gateway and not interface:
        return None
    return {
        "family": family,
        "gateway": gateway,
        "interface": interface,
    }


def _default_route(family):
    flag = "-inet" if family == "ipv4" else "-inet6"
    completed = subprocess.run(
        [ROUTE, "-n", "get", flag, "default"],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return _parse_route(completed.stdout, family)


@module_output(NAME)
def run():
    default_routes = {}
    errors = []
    for family in ("ipv4", "ipv6"):
        try:
            route = _default_route(family)
        except (
            OSError,
            subprocess.TimeoutExpired,
            subprocess.CalledProcessError,
        ) as error:
            log_warning(f"Default {family} route unavailable: {error}")
            errors.append(f"{family}: {error}")
            continue
        if route is not None:
            default_routes[family] = route

    for family, route in default_routes.items():
        log_info(
            f"Default {family} route: {route['gateway']} "
            f"via {route['interface']}"
        )

    result = {"default_routes": default_routes}
    if not default_routes and errors:
        result["error"] = "; ".join(errors)
    return result


if __name__ == "__main__":
    run()
