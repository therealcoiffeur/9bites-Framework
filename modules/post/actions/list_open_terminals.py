#!/usr/bin/env python3
"""List open Terminal tabs with stable TTY identifiers and window titles.

Terminal is queried through read-only AppleScript properties. No commands are
typed into tabs. The foreground process group for each TTY determines its user,
and group membership is resolved locally.

Run directly:
    python3 modules/post/actions/list_open_terminals.py

Run via framework:
    python3 9bites_framework.py run post/actions/list_open_terminals

Call from a module:
    from ninebites import run_module
    run_module("post/actions/list_open_terminals")
"""

import grp
import json
import os
import pwd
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
    OSASCRIPT,
    PS,
    log_info,
    log_warning,
    module_output,
    paint,
)

NAME = "list_open_terminals"
DESCRIPTION = (
    "List Terminal tabs (stable TTY identifier, window title, user, groups) "
    "without executing commands inside those tabs."
)
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"

WINDOW_TAB_RE = re.compile(r"^w\d+_t\d+$")
TTY_RE = re.compile(r"^/dev/[A-Za-z0-9._-]+$")

APPLESCRIPT = (
    'tell application "Terminal"\n'
    '\tset outputText to ""\n'
    "\trepeat with wi from 1 to (count of windows)\n"
    "\t\ttry\n"
    "\t\t\tset w to window wi\n"
    "\t\t\tset winName to name of w\n"
    "\t\t\trepeat with ti from 1 to (count of tabs of w)\n"
    "\t\t\t\tset t to tab ti of w\n"
    "\t\t\t\tset tabTTY to tty of t\n"
    "\t\t\t\tset skip to false\n"
    "\t\t\t\tif {skip_front_literal} then\n"
    "\t\t\t\t\ttry\n"
    "\t\t\t\t\t\tset fw to front window\n"
    "\t\t\t\t\t\tif (id of w) is (id of fw) and "
    "tabTTY is (tty of selected tab of fw) "
    "then set skip to true\n"
    "\t\t\t\t\tend try\n"
    "\t\t\t\tend if\n"
    "\t\t\t\tif tabTTY is {tty_literal} then set skip to true\n"
    "\t\t\t\tif not skip and tabTTY is not missing value then\n"
    '\t\t\t\t\tset tabID to "w" & (wi as text) & '
    '"_t" & (ti as text)\n'
    "\t\t\t\t\tset outputText to outputText & tabID & "
    "(ASCII character 9) & tabTTY & (ASCII character 9) & winName & "
    "(ASCII character 10)\n"
    "\t\t\t\tend if\n"
    "\t\t\tend repeat\n"
    "\t\tend try\n"
    "\tend repeat\n"
    "\treturn outputText\n"
    "end tell\n"
)


def _script(caller_tty=None, skip_front=False):
    tty_literal = json.dumps(caller_tty) if caller_tty else '""'
    return APPLESCRIPT.replace("{tty_literal}", tty_literal).replace(
        "{skip_front_literal}", "true" if skip_front else "false"
    )


def _parse_tabs(output):
    tabs = []
    seen_ttys = set()
    for line in output.splitlines():
        parts = line.split("\t", 2)
        if len(parts) != 3:
            continue
        window_tab = parts[0].strip()
        tty = parts[1].strip()
        # A window title may contain line breaks; flatten them.
        window = parts[2].strip().replace("\r", " ").replace("\n", " ")
        if (
            not WINDOW_TAB_RE.fullmatch(window_tab)
            or not TTY_RE.fullmatch(tty)
            or tty in seen_ttys
        ):
            continue
        seen_ttys.add(tty)
        tabs.append({"window_tab": window_tab, "tty": tty, "window": window})
    return tabs


def _foreground_pgid(tty):
    flags = os.O_RDONLY | os.O_NONBLOCK
    if hasattr(os, "O_NOCTTY"):
        flags |= os.O_NOCTTY
    descriptor = None
    try:
        descriptor = os.open(tty, flags)
        pgid = os.tcgetpgrp(descriptor)
        return pgid if pgid > 0 else None
    except OSError:
        return None
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _process_group_users():
    """Return foreground-group owners from a single process-table snapshot."""
    try:
        result = subprocess.run(
            [PS, "-axo", "pid=,pgid=,user="],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {}
    if result.returncode != 0:
        return {}
    users = {}
    leaders = {}
    for line in result.stdout.splitlines():
        parts = line.split(None, 2)
        if len(parts) != 3:
            continue
        try:
            pid_value = int(parts[0])
            pgid_value = int(parts[1])
        except ValueError:
            continue
        users.setdefault(pgid_value, parts[2])
        if pid_value == pgid_value:
            leaders[pgid_value] = parts[2]
    users.update(leaders)
    return users


def _process_group_user(pgid, group_users=None):
    if not pgid:
        return ""
    if group_users is None:
        group_users = _process_group_users()
    return group_users.get(pgid, "")


def _tty_user(tty, group_users=None):
    user = _process_group_user(_foreground_pgid(tty), group_users)
    if user:
        return user
    try:
        return pwd.getpwuid(os.stat(tty).st_uid).pw_name
    except (KeyError, OSError):
        return "unknown"


def _user_groups(user):
    try:
        record = pwd.getpwnam(user)
        gids = os.getgrouplist(user, record.pw_gid)
    except (KeyError, OSError):
        return []
    groups = []
    for gid in sorted(set(gids)):
        try:
            groups.append(grp.getgrgid(gid).gr_name)
        except KeyError:
            continue
    return groups


def _stable_tab_id(tty):
    return f"tty_{os.path.basename(tty)}"


@module_output(NAME)
def run(timeout=30):
    try:
        timeout = float(timeout)
        if not 1 <= timeout <= 60:
            raise ValueError("timeout must be between 1 and 60 seconds")
    except (TypeError, ValueError) as e:
        log_warning(f"Terminals: {e}")
        return {"terminals": [], "error": str(e)}

    try:
        caller_tty = os.ttyname(
            sys.stdin.fileno()) if sys.stdin.isatty() else None
    except (OSError, ValueError):
        caller_tty = None
    skip_front = os.environ.get(
        "TERM_PROGRAM") == "Apple_Terminal" and not caller_tty
    try:
        result = subprocess.run(
            [OSASCRIPT, "-e", _script(caller_tty, skip_front)],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        log_warning(f"Terminals: osascript failed: {e}")
        return {"terminals": [], "error": str(e)}
    if result.returncode != 0:
        error = (result.stderr or result.stdout).strip() or "osascript failed"
        log_warning(f"Terminals: {error}")
        if "-1743" in error:
            log_warning(
                "Terminals: not authorized to control Terminal — enable it in "
                "System Settings > Privacy & Security > Automation "
                "(allow your terminal app to control Terminal), then retry"
            )
        return {"terminals": [], "error": error}

    rows = _parse_tabs(result.stdout)
    group_users = _process_group_users() if rows else {}
    group_cache = {}
    terminals = []
    for row in rows:
        user = _tty_user(row["tty"], group_users)
        if user not in group_cache:
            group_cache[user] = _user_groups(user)
        groups = group_cache[user]
        terminals.append(
            {
                "tab": _stable_tab_id(row["tty"]),
                "window_tab": row["window_tab"],
                "window": row["window"],
                "tty": row["tty"],
                "user": user,
                "groups": groups,
            }
        )

    if not terminals:
        log_info("Terminals: no other Terminal tabs are open")
        return {"terminals": []}

    try:
        current = pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        current = ""
    current_groups = set(
        group_cache[current]
        if current in group_cache
        else _user_groups(current)
    )
    log_info("Other terminals:")
    for terminal in terminals:
        if terminal["user"] == current:
            user = paint(terminal["user"], "green")
        elif terminal["user"] == "root":
            user = paint(terminal["user"], "red")
        else:
            user = paint(terminal["user"], "yellow")
        groups = ",".join(
            paint(group, "green") if group in current_groups else group
            for group in terminal["groups"]
        )
        print(
            f"    Terminal tab {terminal['tab']} "
            f"(window \"{terminal['window']}\"): "
            f"user={user} groups={groups}")
    return {"terminals": terminals}


if __name__ == "__main__":
    run()
