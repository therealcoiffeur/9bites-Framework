#!/usr/bin/env python3
"""List existing persistence items on the machine.

Covers launchd property lists (per-user LaunchAgents and the /Library
LaunchAgents/LaunchDaemons), cron entries (/etc/crontab, /var/at/tabs, and
the current user's crontab), and GUI login items (System Events). The
/System/Library and /Library/Apple/System/Library launch locations are
included only with all=true (the Apple ones recursively). Read-only:
nothing is installed, modified, or run.

Run directly:
    python3 modules/auxiliary/recon/get_persistence_items.py

Run via framework:
    python3 9bites_framework.py run auxiliary/recon/get_persistence_items
    python3 9bites_framework.py run auxiliary/recon/get_persistence_items all=true

Call from a module:
    from ninebites import run_module
    items = run_module("auxiliary/recon/get_persistence_items", all=True)
"""

import glob
import os
import plistlib
import pwd
import subprocess
import sys
from xml.parsers.expat import ExpatError

sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 "..", "..", "..", "lib"),
)
sys.dont_write_bytecode = True

from ninebites import (
    CRONTAB,
    OSASCRIPT,
    log_info,
    log_warning,
    module_output,
    paint,
)

NAME = "get_persistence_items"
DESCRIPTION = (
    "List existing persistence items: launchd agents/daemons (user and "
    "/Library locations; /System/Library and /Library/Apple/System/Library "
    "only with all=true), cron entries, and login items."
)
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"

# (location label, directory, recursive).
LAUNCHD_DIRS = (
    ("user", "~/Library/LaunchAgents", False),
    ("system", "/Library/LaunchAgents", False),
    ("system", "/Library/LaunchDaemons", False),
)
# System launch locations, only included with all=true: /System/Library is
# scanned flat, the Apple system locations recursively.
LAUNCHD_DIRS_ALL = (
    ("system", "/System/Library/LaunchAgents", False),
    ("system", "/System/Library/LaunchDaemons", False),
    ("apple-system", "/Library/Apple/System/Library/LaunchAgents", True),
    ("apple-system", "/Library/Apple/System/Library/LaunchDaemons", True),
)
CRON_SYSTEM_FILE = "/etc/crontab"
CRON_TABS_DIR = "/var/at/tabs"

LOGIN_ITEMS_SCRIPT = (
    'tell application "System Events"\n'
    '\tset outText to ""\n'
    "\trepeat with li in login items\n"
    "\t\tset liName to name of li\n"
    '\t\tset liPath to ""\n'
    "\t\ttry\n"
    "\t\t\tset liPath to POSIX path of (path of li)\n"
    "\t\tend try\n"
    "\t\tset outText to outText & liName & (ASCII character 9) & liPath"
    " & (ASCII character 10)\n"
    "\tend repeat\n"
    '\treturn outText\n'
    "end tell\n"
)


def _launchd_items(include_apple):
    items = []
    seen = set()
    directories = LAUNCHD_DIRS
    if include_apple:
        directories = directories + LAUNCHD_DIRS_ALL
    for location, directory, recursive in directories:
        directory = os.path.expanduser(directory)
        if not os.path.isdir(directory):
            continue
        pattern = (
            os.path.join(directory, "**", "*.plist")
            if recursive
            else os.path.join(directory, "*.plist")
        )
        for path in sorted(glob.glob(pattern, recursive=recursive)):
            real = os.path.realpath(path)
            if real in seen:
                continue
            seen.add(real)
            record = {
                "path": path,
                "location": location,
                "label": None,
                "program": None,
                "run_at_load": None,
            }
            try:
                with open(path, "rb") as plist_file:
                    document = plistlib.load(plist_file)
                record["label"] = document.get("Label")
                program = document.get("Program")
                if program is None:
                    arguments = document.get("ProgramArguments")
                    if isinstance(arguments, list) and arguments:
                        program = arguments[0]
                record["program"] = program
                record["run_at_load"] = document.get("RunAtLoad")
            except (
                OSError,
                ValueError,
                plistlib.InvalidFileException,
                ExpatError,
            ) as e:
                record["error"] = f"unreadable plist: {e}"
            items.append(record)
    items.sort(key=lambda item: (item["location"], item["path"]))
    return items


def _cron_entries():
    entries = []
    notes = []

    if os.path.isfile(CRON_SYSTEM_FILE):
        try:
            with open(
                CRON_SYSTEM_FILE, encoding="utf-8", errors="replace"
            ) as f:
                lines = [
                    line.strip()
                    for line in f
                    if line.strip() and not line.lstrip().startswith("#")
                ]
            entries.append(
                {"source": CRON_SYSTEM_FILE, "user": None, "entries": lines}
            )
        except OSError as e:
            notes.append(f"{CRON_SYSTEM_FILE}: {e}")

    try:
        tabs = sorted(os.listdir(CRON_TABS_DIR))
    except OSError as e:
        notes.append(f"{CRON_TABS_DIR}: {e}")
        tabs = []
    for tab in tabs:
        path = os.path.join(CRON_TABS_DIR, tab)
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                lines = [
                    line.strip()
                    for line in f
                    if line.strip() and not line.lstrip().startswith("#")
                ]
            entries.append({"source": path, "user": tab, "entries": lines})
        except OSError as e:
            notes.append(f"{path}: {e}")

    try:
        username = pwd.getpwuid(os.getuid()).pw_name
        out = subprocess.run(
            [CRONTAB, "-l"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if out.returncode == 0:
            lines = [
                line.strip()
                for line in out.stdout.splitlines()
                if line.strip() and not line.lstrip().startswith("#")
            ]
            if lines:
                entries.append(
                    {
                        "source": "crontab -l", "user": username,
                        "entries": lines,
                    }
                )
    except (OSError, subprocess.TimeoutExpired, KeyError) as e:
        notes.append(f"crontab -l: {e}")

    return entries, notes


def _login_items():
    try:
        out = subprocess.run(
            [OSASCRIPT, "-e", LOGIN_ITEMS_SCRIPT],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        return [], [f"osascript login items failed: {e}"]
    if out.returncode != 0:
        error = (out.stderr or out.stdout).strip()
        if "-1743" in error:
            return [], [
                "login items need Automation permission for System Events "
                "(System Settings > Privacy & Security > Automation)"
            ]
        return [], [f"osascript login items failed: {error}"]
    items = []
    for line in out.stdout.splitlines():
        name, sep, path = line.partition("\t")
        if sep and name:
            items.append({"name": name, "path": path or None})
    return items, []


def _as_bool(value, name):
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        normalised = value.strip().lower()
        if normalised in ("1", "true", "yes", "on"):
            return True
        if normalised in ("0", "false", "no", "off", ""):
            return False
    raise ValueError(f"{name} must be true or false")


@module_output(NAME)
def run(all=False):
    try:
        include_apple = _as_bool(all, "all")
    except ValueError as e:
        log_warning(f"Persistence items: {e}")
        return {
            "all": False,
            "launchd": [],
            "cron": [],
            "login_items": [],
            "error": str(e),
        }

    launchd = _launchd_items(include_apple)
    cron, cron_notes = _cron_entries()
    login_items, login_notes = _login_items()
    notes = cron_notes + login_notes
    if not include_apple:
        log_info(
            "System launch locations skipped "
            "(all=true adds /System/Library and "
            "/Library/Apple/System/Library)."
        )

    log_info(f"Launchd persistence items ({len(launchd)}):")
    for item in launchd:
        location = paint(
            item["location"], "green"
            if item["location"] == "user"
            else item["location"]
        )
        label = item["label"] or "<no label>"
        line = f"    [{location}] {item['path']} label={label}"
        if item["program"]:
            line += f" program={item['program']}"
        if item.get("error"):
            line += f" ({item['error']})"
        print(line)

    cron_total = sum(len(entry["entries"]) for entry in cron)
    log_info(f"Cron entries ({cron_total}):")
    for entry in cron:
        print(f"    {entry['source']} (user={entry['user']})")
        for line in entry["entries"]:
            print(f"        {line}")

    log_info(f"Login items ({len(login_items)}):")
    for item in login_items:
        print(f"    {item['name']} -> {item['path'] or '<unknown path>'}")

    for note in notes:
        log_warning(f"Persistence items: {note}")

    return {
        "all": include_apple,
        "launchd": launchd,
        "cron": cron,
        "login_items": login_items,
        "notes": notes,
    }


if __name__ == "__main__":
    run()
