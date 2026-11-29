"""Generic log helpers, callable from anywhere in the framework."""

import sys

COLORS = {
    "red": "\033[31m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "blue": "\033[34m",
    "magenta": "\033[35m",
    "cyan": "\033[36m",
    "bold": "\033[1m",
    "reset": "\033[0m",
}


def log_error(message):
    print(f"[x] {message}", file=sys.stderr)
    sys.exit(-1)


def log_success(message):
    print(f"[+] {message}", file=sys.stdout)


def log_info(message):
    print(f"[*] {message}", file=sys.stdout)


def log_warning(message):
    print(f"[!] {message}", file=sys.stderr)


def paint(text, color, enabled=None):
    """Wrap text in an ANSI color.

    Disabled when stdout is not a TTY.
    """
    if enabled is None:
        enabled = sys.stdout.isatty()
    if not enabled or color not in COLORS:
        return text
    return f"{COLORS[color]}{text}{COLORS['reset']}"
