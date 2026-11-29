#!/usr/bin/env python3
"""Retrieve Firefox history via debug mode.

Starts a new Firefox instance with the loopback Remote Agent and
Marionette enabled. Without an explicit profile, Firefox's visible
Profile Manager lets the user choose one. Marionette's privileged chrome
context then queries Firefox's Places service, so this module does not
open places.sqlite itself.

The module attaches to an existing Firefox only when that process has the
requested debug and Marionette flags, and leaves an attached process open.
Otherwise it refuses to disturb an existing Firefox. A Firefox instance
started by this module is closed before returning.

Run directly:
    python3 modules/post/loot/get_firefox_history.py 100

Run via framework:
    python3 9bites_framework.py run post/loot/get_firefox_history limit=100

Call from a module:
    from ninebites import run_module
    run_module("post/loot/get_firefox_history", limit=100)
"""

import configparser
import fcntl
import json
import os
import re
import signal
import socket
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone

sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 "..", "..", "..", "lib"),
)
sys.dont_write_bytecode = True

import ninebites
from ninebites import (
    FIREFOX,
    OSASCRIPT,
    PGREP,
    PS,
    log_info,
    log_success,
    log_warning,
    module_output,
    run_module,
)

NAME = "get_firefox_history"
DESCRIPTION = (
    "Retrieve Places history from an owned or already-debuggable Firefox "
    "through Marionette; close only a Firefox process started by the module."
)
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"

DEFAULT_DEBUG_PORT = 9222
MARIONETTE_PORT = 2828
MAX_LIMIT = 1_000_000
HISTORY_BATCH_SIZE = 1000
REPLACEMENT_SCAN_INTERVAL = 0.25
PROFILES_INI = os.path.expanduser(
    "~/Library/Application Support/Firefox/profiles.ini")
OUTPUT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

HISTORY_SCRIPT = r"""
const done = arguments[arguments.length - 1];
(async () => {
  const { PlacesUtils } = ChromeUtils.importESModule(
    "resource://gre/modules/PlacesUtils.sys.mjs"
  );
  const db = await PlacesUtils.promiseDBConnection();
  const rows = await db.execute(`
    SELECT p.url AS url,
           p.title AS title,
           h.visit_date AS visit_date,
           h.visit_type AS visit_type
      FROM moz_historyvisits h
      JOIN moz_places p ON p.id = h.place_id
     ORDER BY h.visit_date DESC
     LIMIT :limit OFFSET :offset
  `, {limit: arguments[0], offset: arguments[1]});
  done(rows.map(row => ({
    url: row.getResultByName("url"),
    title: row.getResultByName("title") || "",
    visit_date: row.getResultByName("visit_date"),
    visit_type: row.getResultByName("visit_type")
  })));
})().catch(error => done({
  __error: String(error),
  stack: error.stack || ""
}));
"""


class MarionetteError(RuntimeError):
    pass


class _JxaFirefoxProcess:
    """Popen-like handle for a Firefox instance launched by
    NSWorkspace/JXA."""

    launcher = "osascript"
    replacement_grace = 10

    def __init__(self, pid, debug_port=DEFAULT_DEBUG_PORT):
        self.pid = pid
        self.debug_port = debug_port
        self.returncode = None
        self.allow_replacement = True
        self.missing_since = None
        self.last_replacement_scan = 0.0

    def _replacement_pids(self):
        now = time.monotonic()
        if now - self.last_replacement_scan < REPLACEMENT_SCAN_INTERVAL:
            return []
        self.last_replacement_scan = now
        return _debug_firefox_pids(self.debug_port)

    def poll(self):
        try:
            os.kill(self.pid, 0)
            self.missing_since = None
            return None
        except ProcessLookupError:
            # Firefox can replace the Profile Manager process after selection.
            replacement_pids = (
                self._replacement_pids() if self.allow_replacement else []
            )
            if len(replacement_pids) == 1:
                self.pid = replacement_pids[0]
                self.missing_since = None
                return None
            if self.allow_replacement:
                if self.missing_since is None:
                    self.missing_since = time.monotonic()
                if (
                    time.monotonic() - self.missing_since
                    < self.replacement_grace
                ):
                    return None
            self.returncode = 0
            return self.returncode
        except PermissionError:
            return None

    def terminate(self):
        try:
            os.kill(self.pid, signal.SIGTERM)
            return
        except ProcessLookupError:
            pass
        if not self.allow_replacement:
            return
        deadline = time.monotonic() + self.replacement_grace
        while time.monotonic() < deadline:
            replacement_pids = self._replacement_pids()
            if len(replacement_pids) == 1:
                self.pid = replacement_pids[0]
                os.kill(self.pid, signal.SIGTERM)
                return
            time.sleep(0.05)
        self.returncode = 0

    def kill(self):
        try:
            os.kill(self.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    def communicate(self, timeout=None):
        deadline = None if timeout is None else time.monotonic() + timeout
        while self.poll() is None:
            if deadline is not None and time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired("Firefox", timeout)
            time.sleep(0.05)
        return None, ""


class _MarionetteConnection:
    """Minimal Firefox Marionette protocol v3 client (length-prefixed
    JSON)."""

    def __init__(self, host="127.0.0.1", port=MARIONETTE_PORT, timeout=30):
        self.socket = socket.create_connection((host, port), timeout=timeout)
        self.socket.settimeout(timeout)
        self.buffer = b""
        self.message_id = 0
        hello = self._read_packet()
        if not isinstance(hello, dict) or hello.get("marionetteProtocol") != 3:
            self.close()
            raise MarionetteError(
                f"unexpected Marionette handshake: {hello!r}")

    def close(self):
        if self.socket is not None:
            try:
                self.socket.close()
            finally:
                self.socket = None

    def _read_packet(self):
        buffered = bytearray(self.buffer)
        while b":" not in buffered:
            chunk = self.socket.recv(4096)
            if not chunk:
                raise MarionetteError("Marionette closed the connection")
            buffered.extend(chunk)
        raw_size, remainder = bytes(buffered).split(b":", 1)
        try:
            size = int(raw_size)
        except ValueError as e:
            raise MarionetteError(
                f"invalid Marionette frame size: {raw_size!r}") from e
        frame = bytearray(remainder)
        while len(frame) < size:
            chunk = self.socket.recv(min(65536, size - len(frame)))
            if not chunk:
                raise MarionetteError(
                    "Marionette closed the connection mid-frame")
            frame.extend(chunk)
        payload = bytes(frame[:size])
        self.buffer = bytes(frame[size:])
        try:
            return json.loads(payload)
        except (UnicodeDecodeError, json.JSONDecodeError) as e:
            raise MarionetteError("invalid JSON from Marionette") from e

    def command(self, name, parameters=None):
        self.message_id += 1
        request = [0, self.message_id, name, parameters or {}]
        payload = json.dumps(request, separators=(",", ":")).encode()
        frame = str(len(payload)).encode() + b":" + payload
        self.socket.sendall(frame)
        response = self._read_packet()
        if (
            not isinstance(response, list)
            or len(response) != 4
            or response[0] != 1
            or response[1] != self.message_id
        ):
            raise MarionetteError(
                f"unexpected response to {name}: {response!r}")
        error = response[2]
        if error:
            message = (
                error.get("message", str(error))
                if isinstance(error, dict)
                else str(error)
            )
            raise MarionetteError(f"{name}: {message}")
        return response[3]


def _as_bool(value, name):
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        value = value.strip().lower()
        if value in ("1", "true", "yes", "on"):
            return True
        if value in ("0", "false", "no", "off"):
            return False
    raise ValueError(f"{name} must be true or false")


def _validate_parameters(
    limit, debug_port, timeout, headless, launcher="osascript"
):
    limit = int(limit)
    debug_port = int(debug_port)
    timeout = float(timeout)
    headless = _as_bool(headless, "headless")
    launcher = str(launcher).strip().lower()
    if not 0 <= limit <= MAX_LIMIT:
        raise ValueError(
            f"limit must be between 0 (all history) and {MAX_LIMIT}")
    if not 1024 <= debug_port <= 65535:
        raise ValueError("debug_port must be between 1024 and 65535")
    if debug_port == MARIONETTE_PORT:
        raise ValueError(
            f"debug_port must differ from Marionette port {MARIONETTE_PORT}"
        )
    if not 1 <= timeout <= 300:
        raise ValueError("timeout must be between 1 and 300 seconds")
    if launcher not in ("osascript", "direct"):
        raise ValueError("launcher must be 'osascript' or 'direct'")
    return limit, debug_port, timeout, headless, launcher


def _firefox_pids():
    try:
        result = subprocess.run(
            [PGREP, "-f", FIREFOX],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return []
    if result.returncode != 0:
        return []
    pids = []
    for line in result.stdout.splitlines():
        try:
            pids.append(int(line.strip()))
        except ValueError:
            continue
    return sorted(pids)


def _firefox_running():
    return bool(_firefox_pids())


def _firefox_command(pid):
    try:
        result = subprocess.run(
            [PS, "-p", str(pid), "-o", "command="],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return ""
    return result.stdout if result.returncode == 0 else ""


def _debug_firefox_pids(debug_port, firefox_pids=None):
    matches = []
    if firefox_pids is None:
        firefox_pids = _firefox_pids()
    for pid in firefox_pids:
        command = _firefox_command(pid)
        debug_flag = (
            f"--remote-debugging-port {debug_port}" in command
            or f"--remote-debugging-port={debug_port}" in command
        )
        if "--marionette" in command and debug_flag:
            matches.append(pid)
    return matches


def _debuggable_firefox(debug_port, firefox_pids=None):
    """Return an existing Firefox PID listening on both requested debug
    ports."""
    for pid in _debug_firefox_pids(debug_port, firefox_pids):
        connections = []
        try:
            for port in (debug_port, MARIONETTE_PORT):
                connection = socket.create_connection(
                    ("127.0.0.1", port), timeout=1)
                connections.append(connection)
            return pid
        except OSError:
            continue
        finally:
            for connection in connections:
                connection.close()
    return None


def _resolve_profile(profile="", allow_unreadable=False):
    """Resolve an explicit profile or Firefox's configured default
    profile."""
    if profile:
        path = os.path.realpath(os.path.expanduser(str(profile)))
        if allow_unreadable:
            return path
        if not os.path.isdir(path):
            raise ValueError(
                f"Firefox profile directory does not exist: {path}")
        try:
            os.listdir(path)
        except PermissionError as e:
            raise PermissionError(
                f"cannot read Firefox profile {path}. Grant Full Disk "
                "Access to "
                "the terminal or application running 9bites"
            ) from e
        return path

    parser = configparser.RawConfigParser()
    try:
        with open(PROFILES_INI) as profiles_file:
            parser.read_file(profiles_file)
    except PermissionError as e:
        raise PermissionError(
            f"cannot read {PROFILES_INI}. Grant Full Disk Access to the "
            "terminal "
            "or application running 9bites, then retry"
        ) from e
    except FileNotFoundError as e:
        raise FileNotFoundError(
            f"Firefox profile metadata was not found at {PROFILES_INI}. "
            "Pass profile=/path/to/profile"
        ) from e

    candidates = []
    for section in parser.sections():
        if section.startswith("Install") and parser.has_option(
            section, "Default"
        ):
            candidates.append(parser.get(section, "Default"))
    for section in parser.sections():
        if not section.startswith("Profile") or not parser.has_option(
            section, "Path"
        ):
            continue
        candidate = parser.get(section, "Path")
        if parser.getboolean(section, "Default", fallback=False):
            candidates.insert(0, candidate)
        else:
            candidates.append(candidate)

    base = os.path.dirname(PROFILES_INI)
    for candidate in candidates:
        path = candidate if os.path.isabs(
            candidate) else os.path.join(base, candidate)
        path = os.path.realpath(path)
        if os.path.isdir(path):
            try:
                os.listdir(path)
            except PermissionError as e:
                raise PermissionError(
                    f"cannot read Firefox profile {path}. Grant Full Disk "
                    "Access to "
                    "the terminal or application running 9bites"
                ) from e
            return path
    raise FileNotFoundError(
        f"no usable Firefox profile is configured in {PROFILES_INI}. "
        "Pass profile=/path/to/profile"
    )


def _port_available(port):
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        probe.close()


def _wait_for_port(port, process, timeout):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(_startup_error(process))
        try:
            connection = socket.create_connection(
                ("127.0.0.1", port), timeout=0.5)
            connection.close()
            return
        except OSError as e:
            last_error = e
            time.sleep(0.1)
    raise TimeoutError(
        f"timed out waiting for Firefox port {port}: {last_error}")


def _connect_marionette(process, timeout):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(_startup_error(process))
        try:
            return _MarionetteConnection(timeout=min(timeout, 30))
        except (OSError, MarionetteError) as e:
            last_error = e
            time.sleep(0.1)
    raise TimeoutError(f"timed out waiting for Marionette: {last_error}")


def _startup_error(process):
    if getattr(process, "launcher", "") == "osascript":
        return (
            "Firefox launched via osascript exited before its debug ports "
            "became ready"
        )
    try:
        _stdout, stderr = process.communicate(timeout=1)
    except subprocess.TimeoutExpired:
        stderr = ""
    diagnostic = (stderr or "").strip()
    if diagnostic:
        diagnostic = " | ".join(diagnostic.splitlines()[-8:])[-2000:]
        return (
            "Firefox exited during startup with status "
            f"{process.returncode}: {diagnostic}"
        )
    return f"Firefox exited during startup with status {process.returncode}"


def _stop_firefox(process):
    if process is None:
        return
    if process.poll() is None:
        process.terminate()
    try:
        process.communicate(timeout=15)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate(timeout=5)


def _format_history(rows):
    history = []
    for row in rows:
        visit_date = int(row.get("visit_date") or 0)
        visited_at = ""
        if visit_date > 0:
            visited_at = (
                datetime.fromtimestamp(visit_date / 1_000_000, timezone.utc)
                .isoformat()
                .replace("+00:00", "Z")
            )
        history.append(
            {
                "url": str(row.get("url") or ""),
                "title": str(row.get("title") or ""),
                "visited_at": visited_at,
                "visit_date": visit_date,
                "visit_type": int(row.get("visit_type") or 0),
            }
        )
    return history


def _retrieve_history(client, limit, timeout):
    """Retrieve visits newest-first in bounded protocol messages; 0
    means all."""
    history = []
    offset = 0
    while True:
        remaining = limit - len(history) if limit else HISTORY_BATCH_SIZE
        batch_size = min(HISTORY_BATCH_SIZE,
                         remaining) if limit else HISTORY_BATCH_SIZE
        if batch_size <= 0:
            break
        result = client.command(
            "WebDriver:ExecuteAsyncScript",
            {
                "script": HISTORY_SCRIPT,
                "args": [batch_size, offset],
                "newSandbox": True,
                "sandbox": "system",
                "line": 0,
                "filename": "get_firefox_history",
                "scriptTimeout": int(timeout * 1000),
            },
        )
        rows = result.get("value", []) if isinstance(result, dict) else []
        if isinstance(rows, dict) and rows.get("__error"):
            raise MarionetteError(rows["__error"])
        if not isinstance(rows, list):
            raise MarionetteError(f"unexpected history result: {rows!r}")
        history.extend(_format_history(rows))
        offset += len(rows)
        if len(rows) < batch_size:
            break
    return history


def _output_filename(output):
    if output is None or output is False:
        return ""
    value = str(output).strip()
    if not value or value.lower() in ("0", "false", "no", "off"):
        return ""
    if output is True or value.lower() in ("1", "true", "yes", "on"):
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        return f"firefox_history_{timestamp}.txt"
    if not OUTPUT_NAME_RE.fullmatch(value):
        raise ValueError(
            "output must be true or a filename containing only letters, "
            "numbers, '.', '_' and '-'"
        )
    return value


def _write_history_to_ramdisk(history, filename):
    ram_module = ninebites.load_module("post/actions/create_ram_disk")
    _device, mountpoint = ram_module._find_ramdisk(ram_module.DEFAULT_NAME)
    created = False
    if not mountpoint:
        result = run_module(
            "post/actions/create_ram_disk", name=ram_module.DEFAULT_NAME
        )
        mountpoint = result.get("mountpoint")
        created = bool(result.get("created"))
        if not mountpoint:
            raise RuntimeError(result.get("error", "RAM disk creation failed"))

    path = os.path.join(mountpoint, filename)
    flags = os.O_WRONLY | os.O_CREAT | os.O_NONBLOCK
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o666)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        file_stat = os.fstat(descriptor)
        if not stat.S_ISREG(file_stat.st_mode) or file_stat.st_nlink != 1:
            raise RuntimeError(f"unsafe shared history file: {path}")
        if file_stat.st_uid == os.getuid():
            # Cross-user sharing is an explicit framework requirement.
            os.fchmod(descriptor, 0o666)  # nosec B103
        elif (file_stat.st_mode & 0o666) != 0o666:
            raise PermissionError(
                f"shared history file is not writable: {path}")
        os.ftruncate(descriptor, 0)
        with os.fdopen(descriptor, "w", encoding="utf-8") as output_file:
            output_file.writelines(
                f"{item['visited_at']}\t{item['url']}\n" for item in history
            )
            output_file.flush()
            os.fsync(output_file.fileno())
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise
    return path, created


def _launch_firefox(command, environment, launcher, debug_port):
    if launcher == "direct":
        return subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            env=environment,
        )

    app_path = FIREFOX.split(".app/", 1)[0] + ".app"
    arguments = command[1:]
    # NSWorkspace's environment dictionary replaces rather than augments parts
    # of the launch environment. Keep the identity/path variables Firefox uses
    # to locate its default profile, without forwarding unrelated secrets.
    launch_environment = {
        key: environment[key]
        for key in (
            "HOME",
            "USER",
            "LOGNAME",
            "PATH",
            "SHELL",
            "LANG",
            "TMPDIR",
        )
        if environment.get(key)
    }
    launch_environment["MOZ_REMOTE_ALLOW_SYSTEM_ACCESS"] = environment[
        "MOZ_REMOTE_ALLOW_SYSTEM_ACCESS"
    ]
    script = f"""
ObjC.import("AppKit");
const workspace = $.NSWorkspace.sharedWorkspace;
const url = $.NSURL.fileURLWithPath({json.dumps(app_path)});
const configuration = $({{
  NSWorkspaceLaunchConfigurationArguments: {json.dumps(arguments)},
  NSWorkspaceLaunchConfigurationEnvironment: {json.dumps(launch_environment)}
}});
const error = Ref();
const app = workspace.launchApplicationAtURLOptionsConfigurationError(
  url,
  $.NSWorkspaceLaunchNewInstance | $.NSWorkspaceLaunchWithoutActivation,
  configuration,
  error
);
if (!app) throw new Error(ObjC.unwrap(error[0]));
app.processIdentifier.toString();
"""
    result = subprocess.run(
        [OSASCRIPT, "-l", "JavaScript", "-e", script],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    if result.returncode != 0:
        diagnostic = (result.stderr or result.stdout).strip()
        raise RuntimeError(f"osascript could not launch Firefox: {diagnostic}")
    try:
        pid = int(result.stdout.strip().splitlines()[-1])
    except (IndexError, ValueError) as e:
        raise RuntimeError(
            f"osascript returned no Firefox pid: {result.stdout!r}"
        ) from e
    return _JxaFirefoxProcess(pid, debug_port)


@module_output(NAME)
def run(
    limit=0,
    debug_port=DEFAULT_DEBUG_PORT,
    timeout=120,
    headless=False,
    profile="",
    launcher="osascript",
    output=False,
):
    try:
        limit, debug_port, timeout, headless, launcher = _validate_parameters(
            limit, debug_port, timeout, headless, launcher
        )
    except (TypeError, ValueError) as e:
        log_warning(f"Firefox history: {e}")
        return {"ok": False, "history": [], "error": str(e)}

    try:
        output_filename = _output_filename(output)
    except ValueError as e:
        log_warning(f"Firefox history: {e}")
        return {"ok": False, "history": [], "error": str(e)}

    if not os.path.isfile(FIREFOX) or not os.access(FIREFOX, os.X_OK):
        error = f"Firefox executable not found at {FIREFOX}"
        log_warning(error)
        return {"ok": False, "history": [], "error": error}
    existing_pid = None
    firefox_pids = _firefox_pids()
    if firefox_pids:
        existing_pid = _debuggable_firefox(debug_port, firefox_pids)
        if existing_pid is None:
            error = (
                "Firefox is already running without the requested debug "
                "ports. "
                "Close it and rerun this module"
            )
            log_warning(f"Firefox history: {error}")
            return {"ok": False, "history": [], "error": error}

    interactive_profile = (
        not existing_pid and launcher == "osascript" and not profile
    )
    if interactive_profile:
        if headless:
            error = "profile=/path is required when headless=true"
            log_warning(f"Firefox history: {error}")
            return {"ok": False, "history": [], "error": error}
        profile_path = ""
    elif not existing_pid:
        try:
            profile_path = _resolve_profile(
                profile,
                allow_unreadable=bool(profile and launcher == "osascript"),
            )
        except (OSError, ValueError) as e:
            log_warning(f"Firefox history: {e}")
            return {"ok": False, "history": [], "error": str(e)}
    else:
        profile_path = ""
    if not existing_pid:
        for port, label in (
            (debug_port, "debug"),
            (MARIONETTE_PORT, "Marionette"),
        ):
            if not _port_available(port):
                error = f"{label} port {port} is already in use"
                log_warning(f"Firefox history: {error}")
                return {"ok": False, "history": [], "error": error}

    command = [
        FIREFOX,
        "--no-remote",
        "--new-instance",
        "--marionette",
        "--remote-debugging-port",
        str(debug_port),
        "about:blank",
    ]
    if interactive_profile:
        command[3:3] = ["--ProfileManager"]
    elif profile_path:
        command[4:4] = ["--profile", profile_path]
    if headless:
        command.insert(1, "--headless")

    environment = os.environ.copy()
    environment["MOZ_REMOTE_ALLOW_SYSTEM_ACCESS"] = "1"
    process = None
    client = None
    session_started = False
    owned_process = existing_pid is None
    try:
        if existing_pid:
            process = _JxaFirefoxProcess(existing_pid, debug_port)
            process.allow_replacement = False
            log_info(
                "Firefox history: attached to open debug Firefox pid "
                f"{existing_pid}"
            )
        else:
            process = _launch_firefox(
                command,
                environment,
                launcher,
                debug_port,
            )
            log_info(
                f"Firefox history: started pid {process.pid} via {launcher} "
                f"with debug port {debug_port}"
            )
            if interactive_profile:
                log_info(
                    "Firefox history: select a profile in Firefox Profile "
                    "Manager"
                )
            _wait_for_port(debug_port, process, timeout)
        client = _connect_marionette(process, timeout)
        if isinstance(process, _JxaFirefoxProcess):
            process.allow_replacement = False
        capabilities = client.command("WebDriver:NewSession", {})
        session_started = True
        client.command("Marionette:SetContext", {"value": "chrome"})
        history = _retrieve_history(client, limit, timeout)

        log_info(f"Firefox history ({len(history)} visits):")
        for item in history:
            print(f"    {item['visited_at']} {item['url']}")
        output_path = ""
        ramdisk_created = False
        if output_filename:
            output_path, ramdisk_created = _write_history_to_ramdisk(
                history, output_filename
            )
            log_success(f"Firefox history written to RAM disk: {output_path}")
        if owned_process:
            log_success(
                "Firefox history retrieved. Closing owned Firefox process.")
        else:
            log_success(
                "Firefox history retrieved. Leaving attached Firefox open.")
        session_capabilities = capabilities.get("capabilities", {})
        browser_version = session_capabilities.get("browserVersion", "unknown")
        active_profile = session_capabilities.get("moz:profile", profile_path)
        return {
            "ok": True,
            "history": history,
            "count": len(history),
            "browser_version": browser_version,
            "debug_port": debug_port,
            "marionette_port": MARIONETTE_PORT,
            "profile": active_profile,
            "launcher": launcher,
            "attached_existing": not owned_process,
            "output_file": output_path,
            "ramdisk_created": ramdisk_created,
        }
    except (OSError, RuntimeError, TimeoutError, MarionetteError) as e:
        log_warning(f"Firefox history: {type(e).__name__}: {e}")
        return {
            "ok": False,
            "history": [],
            "error": str(e),
            "debug_port": debug_port,
            "marionette_port": MARIONETTE_PORT,
        }
    finally:
        if client is not None:
            if session_started:
                try:
                    client.command("WebDriver:DeleteSession", {})
                except (OSError, MarionetteError):
                    pass
            client.close()
        if owned_process:
            _stop_firefox(process)


if __name__ == "__main__":
    run(limit=sys.argv[1] if len(sys.argv) > 1 else 0)
