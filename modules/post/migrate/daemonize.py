#!/usr/bin/env python3
"""Detach the framework from its initial process and keep it running.

Double fork (fork, setsid, fork), then:
  - The initial process exits (exit_parent=True). The shell/parent is freed and
    keeps the terminal (no more garbled typing).
  - The RAM disk is created if missing (via post/actions/create_ram_disk).
  - The daemon's stdin/stdout/stderr are files on that RAM disk (daemon.in /
    daemon.out).

Daemon control and I/O files live on the RAM disk. Creating that disk also
creates its empty moun directory hierarchy under `/private/tmp`.
exit_parent=False keeps the caller alive and returns the daemon pid instead.

Run directly:
    python3 modules/post/migrate/daemonize.py

Run via framework:
    python3 9bites_framework.py run post/migrate/daemonize

Call from a module:
    from ninebites import run_module
    run_module("post/migrate/daemonize", exit_parent=False)
"""

import fcntl
import json
import os
import re
import shlex
import signal
import stat
import subprocess
import sys
import time

sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 "..", "..", "..", "lib"),
)
sys.dont_write_bytecode = True

import ninebites
from ninebites import (
    PS,
    log_info,
    log_warning,
    module_output,
    run_module,
)

NAME = "daemonize"
DESCRIPTION = (
    "Daemonize the 9bites session via double fork. Creates the hidden RAM "
    "disk if missing (via create_ram_disk). The daemon's stdin/stdout are "
    "daemon.in / daemon.out files on that RAM disk and it keeps executing "
    "commands appended there."
)
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"

RAMDISK_NAME = ninebites.load_module(
    "post/actions/create_ram_disk").DEFAULT_NAME
ARGUMENT_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _as_bool(value, name):
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        normalised = value.strip().lower()
        if normalised in ("1", "true", "yes", "on"):
            return True
        if normalised in ("0", "false", "no", "off"):
            return False
    raise ValueError(f"{name} must be true or false")


def _existing_ramdisk():
    ram_mod = ninebites.load_module("post/actions/create_ram_disk")
    _dev, mountpoint = ram_mod._find_ramdisk(RAMDISK_NAME)
    return mountpoint


def _ensure_ramdisk():
    existing = _existing_ramdisk()
    if existing:
        return existing, False
    result = run_module("post/actions/create_ram_disk", name=RAMDISK_NAME)
    mountpoint = result.get("mountpoint")
    if not mountpoint:
        raise RuntimeError(result.get("error", "RAM disk creation failed"))
    return mountpoint, bool(result.get("created"))


def _pid_file(mountpoint):
    return os.path.join(mountpoint, "daemon.pid")


def _lock_file(mountpoint):
    return os.path.join(mountpoint, "daemon.lock")


def _open_shared_file(path, access_flags):
    """Open a regular RAM-disk file that every local user can access."""
    flags = access_flags | os.O_CREAT | os.O_NONBLOCK
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o666)
    try:
        file_stat = os.fstat(descriptor)
        if not stat.S_ISREG(file_stat.st_mode) or file_stat.st_nlink != 1:
            raise RuntimeError(f"unsafe shared daemon file: {path}")
        if file_stat.st_uid == os.getuid():
            # Cross-user sharing is an explicit framework requirement.
            os.fchmod(descriptor, 0o666)  # nosec B103
        elif (file_stat.st_mode & 0o666) != 0o666:
            raise PermissionError(
                f"shared daemon file is not writable: {path}")
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _process_identity(pid):
    """Return a stable start-time and command fingerprint for a PID."""
    try:
        result = subprocess.run(
            [PS, "-p", str(pid), "-o", "lstart=,command="],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return ""
    return result.stdout.strip() if result.returncode == 0 else ""


def _read_pid_record(mountpoint):
    path = _pid_file(mountpoint)
    flags = os.O_RDONLY | os.O_NONBLOCK
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
        file_stat = os.fstat(descriptor)
        if not stat.S_ISREG(file_stat.st_mode) or file_stat.st_nlink != 1:
            os.close(descriptor)
            return None
        with os.fdopen(descriptor, encoding="utf-8") as pid_file:
            raw = pid_file.read().strip()
        try:
            record = json.loads(raw)
        except json.JSONDecodeError:
            record = {"pid": int(raw), "identity": ""}
        pid = int(record.get("pid", 0))
        identity = str(record.get("identity", ""))
        if pid <= 1:
            return None
        return {"pid": pid, "identity": identity}
    except (OSError, TypeError, ValueError):
        return None


def _write_pid_record(mountpoint, pid):
    identity = _process_identity(pid)
    if not identity:
        raise RuntimeError(
            f"could not determine daemon identity for pid {pid}")
    path = _pid_file(mountpoint)
    descriptor = _open_shared_file(path, os.O_WRONLY)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        os.ftruncate(descriptor, 0)
        with os.fdopen(descriptor, "w", encoding="utf-8") as pid_file:
            json.dump({"pid": pid, "identity": identity}, pid_file)
            pid_file.flush()
            os.fsync(pid_file.fileno())
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise


def _record_matches(record):
    if not record or not record["identity"]:
        return False
    return _process_identity(record["pid"]) == record["identity"]


def _pid_exists(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _remove_pid_record(mountpoint, expected_pid=None):
    record = _read_pid_record(mountpoint)
    if expected_pid is not None and (
        not record or record["pid"] != expected_pid
    ):
        return False
    try:
        os.unlink(_pid_file(mountpoint))
        return True
    except OSError:
        return False


def _acquire_lock(mountpoint):
    try:
        descriptor = _open_shared_file(_lock_file(mountpoint), os.O_RDWR)
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return descriptor
    except BlockingIOError:
        os.close(descriptor)
        return None
    except BaseException:
        if "descriptor" in locals():
            os.close(descriptor)
        raise


def _parse_command(line):
    """Parse one daemon input line into (target, kwargs), or (None,
    None) to exit."""
    parts = shlex.split(line)
    if not parts:
        return "", {}
    if parts[0] in ("exit", "quit") and len(parts) == 1:
        return None, None
    if parts[0] == "run" and len(parts) > 1:
        target, pairs = parts[1], parts[2:]
    elif "/" in parts[0]:
        target, pairs = parts[0], parts[1:]
    else:
        raise ValueError(
            "use: run <module/path> [key=value ...] or <module/path>")
    kwargs = {}
    for pair in pairs:
        key, sep, value = pair.partition("=")
        if not sep or not ARGUMENT_NAME_RE.fullmatch(key):
            raise ValueError(f"invalid argument {pair!r}. Expected key=value")
        if key in kwargs:
            raise ValueError(f"duplicate argument: {key}")
        kwargs[key] = value
    return target, kwargs


@module_output(NAME)
def run(action="start", exit_parent=True):
    action = str(action).lower()
    if action not in ("start", "stop"):
        log_warning(f"Daemon: unsupported action {action!r}")
        return {"daemonized": False, "error": f"unsupported action: {action}"}

    if action == "stop":
        mountpoint = _existing_ramdisk()
        if not mountpoint:
            error = "RAM disk is not present. No managed daemon is running"
            log_warning(f"Daemon: {error}")
            return {"stopped": [], "error": error}

        lock_probe = _acquire_lock(mountpoint)
        if lock_probe is not None:
            os.close(lock_probe)
            _remove_pid_record(mountpoint)
            error = "no managed daemon holds the daemon lock"
            log_warning(f"Daemon: {error}")
            return {"stopped": [], "error": error}

        record = _read_pid_record(mountpoint)
        if not _record_matches(record):
            error = "refusing to signal an unverified daemon PID"
            log_warning(f"Daemon: {error}")
            return {"stopped": [], "error": error}

        pid = record["pid"]
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError as e:
            error = f"failed to stop verified daemon pid {pid}: {e}"
            log_warning(f"Daemon: {error}")
            return {"stopped": [], "error": error}

        deadline = time.monotonic() + 10
        while _pid_exists(pid) and time.monotonic() < deadline:
            time.sleep(0.05)
        if _record_matches(record):
            error = f"daemon pid {pid} did not stop within 10 seconds"
            log_warning(f"Daemon: {error}")
            return {"stopped": [], "error": error}

        _remove_pid_record(mountpoint, expected_pid=pid)
        log_info(f"Daemon: stopped [{pid}]")
        return {"stopped": [pid]}

    try:
        exit_parent = _as_bool(exit_parent, "exit_parent")
    except ValueError as e:
        log_warning(f"Daemon: {e}")
        return {"daemonized": False, "error": str(e)}

    # RAM disk must exist before forking (daemon uses it for stdio)
    try:
        mountpoint, created = _ensure_ramdisk()
    except RuntimeError as e:
        log_warning(f"Daemon: {e}")
        return {"daemonized": False, "error": str(e)}

    lock_fd = _acquire_lock(mountpoint)
    if lock_fd is None:
        record = _read_pid_record(mountpoint)
        existing_pid = record["pid"] if record else None
        log_warning(f"Daemon: already running with pid {existing_pid}")
        return {
            "daemonized": False,
            "already_running": True,
            "pid": existing_pid,
            "mountpoint": mountpoint,
        }

    stale_record = _read_pid_record(mountpoint)
    if _record_matches(stale_record):
        os.close(lock_fd)
        error = (
            "a matching daemon process exists without the expected lock. "
            "Refusing to start another"
        )
        log_warning(f"Daemon: {error}")
        return {"daemonized": False, "error": error}
    if (
        stale_record
        and not stale_record["identity"]
        and _process_identity(stale_record["pid"])
    ):
        os.close(lock_fd)
        error = (
            "an unverified legacy daemon PID is still active. Refusing to "
            "start another"
        )
        log_warning(f"Daemon: {error}")
        return {"daemonized": False, "error": error}
    _remove_pid_record(mountpoint)

    # ---- double fork. daemon pid comes back over an in-memory pipe ----
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid > 0:
        os.close(write_fd)
        data = b""
        while len(data) < 4:
            chunk = os.read(read_fd, 4 - len(data))
            if not chunk:
                break
            data += chunk
        os.close(read_fd)
        os.close(lock_fd)
        if len(data) != 4:
            error = "daemon failed before publishing its verified PID"
            log_warning(f"Daemon: {error}")
            return {"daemonized": False, "error": error}
        daemon_pid = int.from_bytes(data, "little")
        log_info(
            "Daemon: 9bites continues detached in background "
            f"(daemon pid {daemon_pid}, ramdisk {mountpoint})"
        )
        if exit_parent:
            sys.stdout.flush()
            sys.stderr.flush()
            os._exit(0)  # free the initial process / terminal
        return {
            "daemonized": True,
            "pid": daemon_pid,
            "mountpoint": mountpoint,
            "ramdisk_created": created,
        }

    # first child: new session, fork again so the daemon can never
    # re-acquire a controlling terminal
    os.close(read_fd)
    os.setsid()
    if os.fork() > 0:
        os._exit(0)

    # Daemon (grandchild): persist verified identity, report its PID, then
    # wire stdio to RAM-disk files. It retains lock_fd for its lifetime.
    os.chdir("/")
    os.umask(0o022)
    sys.stdout.flush()
    sys.stderr.flush()
    daemon_pid = os.getpid()
    _write_pid_record(mountpoint, daemon_pid)
    os.write(write_fd, daemon_pid.to_bytes(4, "little"))
    os.close(write_fd)

    def shutdown(_signum=None, _frame=None):
        _remove_pid_record(mountpoint, expected_pid=daemon_pid)
        os.close(lock_fd)
        os._exit(0)

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)

    # A fresh session must never replay commands left by an earlier daemon.
    in_fd = _open_shared_file(
        os.path.join(mountpoint, "daemon.in"),
        os.O_RDWR,
    )
    out_fd = _open_shared_file(
        os.path.join(mountpoint, "daemon.out"),
        os.O_WRONLY,
    )
    os.ftruncate(in_fd, 0)
    os.ftruncate(out_fd, 0)
    os.dup2(in_fd, 0)  # stdin  <- ramdisk file
    os.dup2(out_fd, 1)  # stdout -> ramdisk file
    os.dup2(out_fd, 2)  # stderr -> ramdisk file

    # Execute lines appended to daemon.in and log them to daemon.out.
    pending = ""
    while True:
        # regular file: b'' at EOF, new data when appended
        data = os.read(0, 4096)
        if not data:
            time.sleep(1)
            continue
        pending += data.decode(errors="replace")
        while "\n" in pending:
            line, pending = pending.split("\n", 1)
            line = line.rstrip("\r").strip()
            if not line:
                continue
            try:
                target, kwargs = _parse_command(line)
                if target is None:
                    shutdown()
                if not target:
                    continue
                run_module(target, **kwargs)
            except Exception as e:
                print(f"[x] {type(e).__name__}: {e}", flush=True)
            sys.stdout.flush()


if __name__ == "__main__":
    run(
        action=sys.argv[1]
        if len(sys.argv) > 1 and sys.argv[1] in ("start", "stop")
        else "start",
        exit_parent=len(sys.argv) <= 1 or sys.argv[1] != "keep",
    )
