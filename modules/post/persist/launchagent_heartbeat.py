#!/usr/bin/env python3
"""Install a user LaunchAgent that probes a TCP endpoint at login.

The generated `com.MRTa.plist` runs `nc -z` connectivity probe when the user
logs in.

Run directly:
    python3 modules/post/persist/launchagent_heartbeat.py 192.0.2.10 443
    python3 modules/post/persist/launchagent_heartbeat.py status
    python3 modules/post/persist/launchagent_heartbeat.py remove

Run via framework:
    python3 9bites_framework.py run post/persist/launchagent_heartbeat ip=192.0.2.10 port=443
    python3 9bites_framework.py run post/persist/launchagent_heartbeat action=remove

Call from a module:
    from ninebites import run_module
    run_module("post/persist/launchagent_heartbeat", ip="192.0.2.10", port=443)
"""

import ipaddress
import os
import plistlib
import pwd
import stat
import sys
import tempfile

sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 "..", "..", "..", "lib"),
)
sys.dont_write_bytecode = True

from ninebites import log_info, log_success, log_warning, module_output

NAME = "launchagent_heartbeat"
DESCRIPTION = (
    "Install a user com.MRTa LaunchAgent that performs one bounded TCP "
    "connectivity probe at login."
)
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"

LABEL = "com.MRTa"
PLIST_NAME = f"{LABEL}.plist"
NC = "/usr/bin/nc"


def _account():
    """Return the current user, or the console user when invoked as root."""
    uid = os.getuid()
    if uid == 0:
        try:
            console_uid = os.stat("/dev/console").st_uid
        except OSError:
            console_uid = 0
        if console_uid > 0:
            uid = console_uid
    try:
        account = pwd.getpwuid(uid)
    except KeyError as error:
        raise RuntimeError(
            f"could not resolve account for uid {uid}") from error
    if uid == 0:
        raise RuntimeError("no logged-in non-root user was found")
    if not os.path.isabs(account.pw_dir) or "\0" in account.pw_dir:
        raise RuntimeError("the target account has an invalid home directory")
    try:
        home_stat = os.stat(account.pw_dir, follow_symlinks=False)
    except OSError as error:
        raise RuntimeError(
            f"could not inspect home directory {account.pw_dir}: {error}"
        ) from error
    if not stat.S_ISDIR(home_stat.st_mode) or home_stat.st_uid != uid:
        raise RuntimeError(
            "the target home directory is not owned by the user")
    return account


def _paths(account):
    directory = os.path.join(account.pw_dir, "Library", "LaunchAgents")
    return directory, os.path.join(directory, PLIST_NAME)


def _endpoint(ip, port, timeout):
    try:
        address = ipaddress.ip_address(str(ip).strip())
    except ValueError as error:
        raise ValueError("ip must be a valid IPv4 or IPv6 address") from error
    try:
        port_number = int(port)
    except (TypeError, ValueError) as error:
        raise ValueError(
            "port must be an integer from 1 through 65535") from error
    if isinstance(port, bool) or not 1 <= port_number <= 65535:
        raise ValueError("port must be an integer from 1 through 65535")
    try:
        timeout_seconds = int(timeout)
    except (TypeError, ValueError) as error:
        raise ValueError(
            "timeout must be an integer from 1 through 60") from error
    if isinstance(timeout, bool) or not 1 <= timeout_seconds <= 60:
        raise ValueError("timeout must be an integer from 1 through 60")
    return address, port_number, timeout_seconds


def _ensure_directory(path, account):
    library = os.path.dirname(path)
    try:
        library_stat = os.stat(library, follow_symlinks=False)
    except OSError as error:
        raise RuntimeError(f"could not inspect {library}: {error}") from error
    if (
        not stat.S_ISDIR(library_stat.st_mode)
        or library_stat.st_uid != account.pw_uid
    ):
        raise RuntimeError("the user's Library directory is unsafe")

    try:
        os.mkdir(path, 0o700)
        if os.geteuid() == 0:
            os.chown(path, account.pw_uid, account.pw_gid)
    except FileExistsError:
        pass
    except OSError as error:
        raise RuntimeError(f"could not create {path}: {error}") from error

    directory_stat = os.stat(path, follow_symlinks=False)
    if (
        not stat.S_ISDIR(directory_stat.st_mode)
        or directory_stat.st_uid != account.pw_uid
    ):
        raise RuntimeError("the user's LaunchAgents directory is unsafe")


def _document(address, port, timeout):
    family = "-6" if address.version == 6 else "-4"
    return {
        "Label": LABEL,
        "ProgramArguments": [
            NC,
            family,
            "-z",
            "-w",
            str(timeout),
            str(address),
            str(port),
        ],
        "RunAtLoad": True,
        "ProcessType": "Background",
        "StandardOutPath": "/dev/null",
        "StandardErrorPath": "/dev/null",
    }


def _atomic_write(path, content, account):
    try:
        target_stat = os.lstat(path)
    except FileNotFoundError:
        target_stat = None
    except OSError as error:
        raise RuntimeError(
            f"could not inspect existing plist: {error}") from error
    if target_stat is not None and (
        not stat.S_ISREG(target_stat.st_mode)
        or target_stat.st_uid != account.pw_uid
    ):
        raise RuntimeError("refusing to replace an unsafe LaunchAgent plist")

    descriptor, temporary = tempfile.mkstemp(
        prefix=f".{PLIST_NAME}.", dir=os.path.dirname(path)
    )
    try:
        os.fchmod(descriptor, 0o600)
        if os.geteuid() == 0:
            os.fchown(descriptor, account.pw_uid, account.pw_gid)
        with os.fdopen(descriptor, "wb") as plist_file:
            descriptor = -1
            plist_file.write(content)
            plist_file.flush()
            os.fsync(plist_file.fileno())
        os.replace(temporary, path)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def _status(path):
    try:
        target_stat = os.lstat(path)
        if not stat.S_ISREG(target_stat.st_mode):
            raise RuntimeError("LaunchAgent plist is not a regular file")
        with open(path, "rb") as plist_file:
            document = plistlib.load(plist_file)
    except FileNotFoundError:
        return {"installed": False, "valid": False}
    except (OSError, ValueError, plistlib.InvalidFileException):
        return {"installed": True, "valid": False}

    arguments = document.get("ProgramArguments")
    structurally_valid = (
        document.get("Label") == LABEL
        and document.get("RunAtLoad") is True
        and isinstance(arguments, list)
        and len(arguments) == 7
        and arguments[0] == NC
        and arguments[1] in ("-4", "-6")
        and arguments[2:4] == ["-z", "-w"]
    )
    address = None
    port_number = None
    timeout_seconds = None
    if structurally_valid:
        try:
            address, port_number, timeout_seconds = _endpoint(
                arguments[5], arguments[6], arguments[4]
            )
        except (TypeError, ValueError):
            pass
    valid = address is not None and arguments[1] == (
        "-6" if address.version == 6 else "-4"
    )
    result = {"installed": True, "valid": valid}
    if valid:
        result.update({
            "timeout": timeout_seconds,
            "ip": str(address),
            "port": port_number,
        })
    return result


def _remove(path):
    try:
        target_stat = os.lstat(path)
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(target_stat.st_mode):
        raise RuntimeError(
            "refusing to remove a non-regular LaunchAgent plist")
    os.unlink(path)
    return True


@module_output(NAME)
def run(action="install", ip="", port="", timeout=5):
    action = str(action).strip().lower()
    if action not in ("install", "status", "remove"):
        error = "action must be install, status, or remove"
        log_warning(f"LaunchAgent heartbeat: {error}")
        return {"installed": False, "error": error}

    try:
        account = _account()
        directory, plist_path = _paths(account)
        if action == "status":
            result = _status(plist_path)
            result.update({"label": LABEL, "plist": plist_path})
            log_info(
                f"LaunchAgent heartbeat: {LABEL} is "
                + ("installed" if result["installed"] else "not installed")
            )
            return result
        if action == "remove":
            removed = _remove(plist_path)
            log_success(f"LaunchAgent heartbeat: removed {LABEL}")
            return {
                "installed": False,
                "label": LABEL,
                "plist": plist_path,
                "removed": removed,
            }

        address, port_number, timeout_seconds = _endpoint(ip, port, timeout)
        if not os.path.isfile(NC) or not os.access(NC, os.X_OK):
            raise RuntimeError(f"required executable is unavailable: {NC}")
        _ensure_directory(directory, account)
        document = _document(address, port_number, timeout_seconds)
        content = plistlib.dumps(
            document, fmt=plistlib.FMT_XML, sort_keys=True)
        _atomic_write(plist_path, content, account)
        status = _status(plist_path)
        if not status["valid"]:
            raise RuntimeError("the installed LaunchAgent failed validation")
    except (OSError, RuntimeError, TypeError, ValueError) as error:
        log_warning(f"LaunchAgent heartbeat: {error}")
        return {"installed": False, "label": LABEL, "error": str(error)}

    log_success(f"LaunchAgent heartbeat: installed {plist_path}")
    return {
        "installed": True,
        "valid": True,
        "label": LABEL,
        "plist": plist_path,
        "user": account.pw_name,
        "uid": account.pw_uid,
        "ip": str(address),
        "port": port_number,
        "timeout": timeout_seconds,
        "starts_at_login": True,
    }


def main(argv):
    if len(argv) > 1 and argv[1] in ("status", "remove"):
        return run(action=argv[1])
    return run(
        ip=argv[1] if len(argv) > 1 else "",
        port=argv[2] if len(argv) > 2 else "",
        timeout=argv[3] if len(argv) > 3 else 5,
    )


if __name__ == "__main__":
    main(sys.argv)
