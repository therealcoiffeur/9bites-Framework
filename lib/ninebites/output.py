"""Consistent optional RAM-disk output capture for framework modules."""

import contextlib
import fcntl
import functools
import inspect
import io
import os
import re
import stat
import sys
import threading

ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
MODULE_NAME_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_CAPTURE_LOCK = threading.RLock()


def _reset_capture_lock_after_fork():
    global _CAPTURE_LOCK
    _CAPTURE_LOCK = threading.RLock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_capture_lock_after_fork)


class _Tee:
    def __init__(self, stream, capture):
        self.stream = stream
        self.capture = capture

    def write(self, value):
        self.capture.write(value)
        return self.stream.write(value)

    def flush(self):
        self.capture.flush()
        return self.stream.flush()

    def isatty(self):
        return self.stream.isatty()

    def __getattr__(self, name):
        return getattr(self.stream, name)


def _as_bool(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        normalised = value.strip().lower()
        if normalised in ("1", "true", "yes", "on"):
            return True
        if normalised in ("0", "false", "no", "off", ""):
            return False
    raise ValueError("output must be true or false")


def _ensure_ramdisk():
    from . import load_module, run_module

    ram_module = load_module("post/actions/create_ram_disk")
    _device, mountpoint = ram_module._find_ramdisk(ram_module.DEFAULT_NAME)
    created = False
    if not mountpoint:
        result = run_module(
            "post/actions/create_ram_disk",
            name=ram_module.DEFAULT_NAME,
        )
        mountpoint = result.get("mountpoint")
        created = bool(result.get("created"))
        if not mountpoint:
            raise RuntimeError(result.get("error", "RAM disk creation failed"))
    return mountpoint, created


def _write_log(module_name, captured):
    if not MODULE_NAME_RE.fullmatch(module_name):
        raise ValueError("Module name is not safe for an output filename")
    mountpoint, created = _ensure_ramdisk()
    filename = f"{module_name}.log"
    path = os.path.join(mountpoint, filename)
    flags = os.O_WRONLY | os.O_CREAT | os.O_NONBLOCK
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o666)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        file_stat = os.fstat(descriptor)
        if not stat.S_ISREG(file_stat.st_mode) or file_stat.st_nlink != 1:
            raise RuntimeError(f"unsafe shared output file: {path}")
        if file_stat.st_uid == os.getuid():
            # Cross-user sharing is an explicit framework requirement.
            os.fchmod(descriptor, 0o666)  # nosec B103
        elif (file_stat.st_mode & 0o666) != 0o666:
            raise PermissionError(
                f"shared output file is not writable: {path}")
        os.ftruncate(descriptor, 0)
        clean_output = ANSI_RE.sub("", captured)
        with os.fdopen(descriptor, "w", encoding="utf-8") as log_file:
            log_file.write(clean_output)
            log_file.flush()
            os.fsync(log_file.fileno())
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise
    return path, created


def module_output(module_name):
    """Decorate a module run function with output=true log capture."""

    def decorate(function):
        signature = inspect.signature(function)
        accepts_legacy_output = "output" in signature.parameters
        supports_exit_parent = "exit_parent" in signature.parameters

        @functools.wraps(function)
        def wrapped(*args, output=False, **kwargs):
            try:
                capture_output = _as_bool(output)
            except ValueError:
                if not accepts_legacy_output:
                    raise
                capture_output = False

            if accepts_legacy_output:
                kwargs["output"] = output
            if not capture_output:
                return function(*args, **kwargs)
            if supports_exit_parent:
                bound = signature.bind_partial(*args, **kwargs)
                if bound.arguments.get("exit_parent", False):
                    raise ValueError(
                        "output=true requires exit_parent=false so the "
                        "log can be finalized"
                    )
                kwargs.setdefault("exit_parent", False)

            captured = io.StringIO()
            stdout = _Tee(sys.stdout, captured)
            stderr = _Tee(sys.stderr, captured)
            failure = None
            result = None
            with _CAPTURE_LOCK:
                try:
                    with (
                        contextlib.redirect_stdout(stdout),
                        contextlib.redirect_stderr(stderr),
                    ):
                        result = function(*args, **kwargs)
                except BaseException as error:
                    failure = error
                    captured.write(f"[x] {type(error).__name__}: {error}\n")

                try:
                    path, created = _write_log(
                        module_name, captured.getvalue()
                    )
                except BaseException as log_error:
                    if failure is not None:
                        if hasattr(failure, "add_note"):
                            failure.add_note(
                                "output capture also failed: "
                                f"{type(log_error).__name__}: {log_error}"
                            )
                        raise failure from log_error
                    raise
            print(f"[+] Output written to RAM disk: {path}")
            if failure is not None:
                raise failure
            if isinstance(result, dict):
                result["log_file"] = path
                result["log_ramdisk_created"] = created
            return result

        if not accepts_legacy_output:
            parameters = list(signature.parameters.values())
            output_parameter = inspect.Parameter(
                "output",
                inspect.Parameter.KEYWORD_ONLY,
                default=False,
            )
            for index, parameter in enumerate(parameters):
                if parameter.kind is inspect.Parameter.VAR_KEYWORD:
                    parameters.insert(index, output_parameter)
                    break
            else:
                parameters.append(output_parameter)
            wrapped.__signature__ = signature.replace(parameters=parameters)

        return wrapped

    return decorate
