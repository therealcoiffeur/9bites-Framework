"""Minimal module loader.

Module contract: Every file under modules/<category>/<sub>/<name>.py exposes:
    NAME          str
    DESCRIPTION   str
    AUTHOR        str
    run(...) -> dict
        Return a structured result and optionally print readable output.

Exploit modules under modules/exploit/ additionally expose:
    METADATA      dict validated against the current schema
    requirements() -> dict
        Return at least {"ok": bool}. Modules with preconditions validate
        them in run() before exploitation.

Run a module directly:
    python3 modules/auxiliary/recon/get_current_user.py

Run via the framework:
    python3 9bites_framework.py run auxiliary/recon/get_current_user

Call from another module:
    from ninebites import run_module
    who = run_module("auxiliary/recon/get_current_user")
"""

import sys

sys.dont_write_bytecode = True

import atexit
import functools
import importlib.util
import inspect
import os
import re
import threading
import zipfile

from . import tools as tools
from .log import COLORS as COLORS
from .log import log_error as log_error
from .log import log_info as log_info
from .log import log_success as log_success
from .log import log_warning as log_warning
from .log import paint as paint
from .metadata import METADATA_SCHEMA_VERSION as METADATA_SCHEMA_VERSION
from .metadata import SUPPORTED_CAPABILITIES as SUPPORTED_CAPABILITIES
from .metadata import SUPPORTED_PLATFORMS as SUPPORTED_PLATFORMS
from .metadata import macos_version_key as macos_version_key
from .metadata import validate_metadata as validate_metadata
from .metadata import (
    validate_requirements_result as validate_requirements_result,
)
from .output import module_output as module_output
from .tools import *

__version__ = "0.1.0"

__all__ = [
    *tools.__all__,
    "COLORS",
    "METADATA_SCHEMA_VERSION",
    "MODULES_DIR",
    "ROOT",
    "SUPPORTED_CAPABILITIES",
    "SUPPORTED_PLATFORMS",
    "__version__",
    "list_modules",
    "load_module",
    "log_error",
    "log_info",
    "log_success",
    "log_warning",
    "macos_version_key",
    "module_file",
    "module_output",
    "paint",
    "result_failed",
    "run_module",
    "tools",
    "validate_metadata",
    "validate_requirements_result",
]

ROOT = os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))))
MODULES_DIR = os.path.join(ROOT, "modules")
_ARCHIVE_PATH = (
    ROOT
    if os.path.isfile(ROOT) and zipfile.is_zipfile(ROOT)
    else None
)
_MODULES_ARCHIVE_PREFIX = "modules/"
_MODULE_COMPONENT_RE = re.compile(r"[A-Za-z0-9_-]+")
_ARCHIVE_READER = None
_ARCHIVE_READER_PID = None
_ARCHIVE_LOCK = threading.RLock()
_MODULE_LOCK = threading.RLock()


def _reset_locks_after_fork():
    """Discard synchronization state inherited from other parent threads."""
    global _ARCHIVE_LOCK, _MODULE_LOCK
    _ARCHIVE_LOCK = threading.RLock()
    _MODULE_LOCK = threading.RLock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_locks_after_fork)


def _archive_reader():
    """Return one zip reader per process, reopening safely after a fork."""
    global _ARCHIVE_READER, _ARCHIVE_READER_PID
    with _ARCHIVE_LOCK:
        current_pid = os.getpid()
        if _ARCHIVE_READER is not None and _ARCHIVE_READER_PID == current_pid:
            return _ARCHIVE_READER
        if _ARCHIVE_READER is not None:
            _ARCHIVE_READER.close()
        try:
            _ARCHIVE_READER = zipfile.ZipFile(_ARCHIVE_PATH)
        except (OSError, zipfile.BadZipFile) as error:
            _ARCHIVE_READER = None
            _ARCHIVE_READER_PID = None
            raise RuntimeError(
                f"Could not open module archive {_ARCHIVE_PATH}: {error}"
            ) from error
        _ARCHIVE_READER_PID = current_pid
        return _ARCHIVE_READER


def _close_archive_reader():
    with _ARCHIVE_LOCK:
        if _ARCHIVE_READER is not None:
            _ARCHIVE_READER.close()


atexit.register(_close_archive_reader)


@functools.lru_cache(maxsize=1)
def _archive_members():
    """Return the immutable member index for the running zipapp."""
    with _ARCHIVE_LOCK:
        names = [
            entry.filename for entry in _archive_reader().infolist()
            if not entry.is_dir()
        ]
    if len(names) != len(set(names)):
        raise RuntimeError("Module archive contains duplicate members")
    return frozenset(names)


def _module_parts(name):
    """Validate and split a framework module path."""
    if not isinstance(name, str) or not name:
        raise KeyError(f"Invalid module path: {name!r}")
    parts = name.split("/")
    if any(
        not part or part in (".", "..") or not _MODULE_COMPONENT_RE.fullmatch(
            part
        )
        for part in parts
    ):
        raise KeyError(f"Invalid module path: {name!r}")
    return parts


def _archive_member(name):
    return _MODULES_ARCHIVE_PREFIX + "/".join(_module_parts(name)) + ".py"


class _ArchiveModuleLoader:
    """Execute one module source file directly from the running zipapp."""

    def __init__(self, archive, member, origin):
        self.archive = archive
        self.member = member
        self.origin = origin

    def create_module(self, spec):
        return None

    def get_filename(self, fullname):
        return self.origin

    def get_source(self, fullname):
        with _ARCHIVE_LOCK:
            source = _archive_reader().read(self.member)
        return importlib.util.decode_source(source)

    def get_code(self, fullname):
        source = self.get_source(fullname)
        return compile(source, self.origin, "exec", dont_inherit=True)

    def exec_module(self, module):
        module.__file__ = self.origin
        code = self.get_code(module.__name__)
        exec(code, module.__dict__)


def module_file(name):
    parts = _module_parts(name)

    if _ARCHIVE_PATH is not None:
        member = _archive_member(name)
        if member not in _archive_members():
            raise KeyError(
                f"No such module: {name!r} "
                f"(looked for {_ARCHIVE_PATH}/{member})"
            )
        return f"{_ARCHIVE_PATH}/{member}"

    modules_dir = os.path.realpath(MODULES_DIR)
    path = os.path.realpath(os.path.join(modules_dir, *parts) + ".py")
    try:
        inside_modules = os.path.commonpath((modules_dir, path)) == modules_dir
    except ValueError:
        inside_modules = False
    if not inside_modules:
        raise KeyError(f"Invalid module path: {name!r}")
    if not os.path.isfile(path):
        raise KeyError(f"No such module: {name!r} (looked for {path})")
    return path


_CACHE = {}


def load_module(name):
    """Load and validate one module, serializing cache population."""
    with _MODULE_LOCK:
        return _load_module(name)


def _load_module(name):
    """Import a module by its framework path, e.g.
    'auxiliary/recon/get_current_user'.

    Modules are cached, so module-level state is shared between
    run_module() calls within the same process.
    """
    if name in _CACHE:
        return _CACHE[name]
    path = module_file(name)
    module_name = "ninebites.modules." + name.replace("/", ".")
    if _ARCHIVE_PATH is None:
        spec = importlib.util.spec_from_file_location(module_name, path)
    else:
        loader = _ArchiveModuleLoader(
            _ARCHIVE_PATH,
            _archive_member(name),
            path,
        )
        spec = importlib.util.spec_from_loader(
            module_name,
            loader,
            origin=path,
        )
    if spec is None or spec.loader is None:
        raise ImportError(
            f"Could not create an import specification for module {name!r}"
        )
    mod = importlib.util.module_from_spec(spec)
    previous = sys.modules.get(module_name)
    sys.modules[module_name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        if previous is None:
            sys.modules.pop(module_name, None)
        else:
            sys.modules[module_name] = previous
        raise

    errors = []
    expected_name = name.rsplit("/", 1)[-1]
    if not isinstance(getattr(mod, "NAME", None), str) or not re.fullmatch(
        r"[A-Za-z0-9_-]+", mod.NAME
    ):
        errors.append("NAME must contain only letters, numbers, '_' or '-'")
    elif mod.NAME != expected_name:
        errors.append(f"NAME must match the module filename {expected_name!r}")
    if (
        not isinstance(getattr(mod, "DESCRIPTION", None), str)
        or not mod.DESCRIPTION.strip()
    ):
        errors.append("DESCRIPTION must be a non-empty string")
    if (
        not isinstance(getattr(mod, "AUTHOR", None), str)
        or not mod.AUTHOR.strip()
    ):
        errors.append("AUTHOR must be a non-empty string")
    if not callable(getattr(mod, "run", None)):
        errors.append("Run must be callable")
    else:
        try:
            parameters = inspect.signature(mod.run).parameters
        except (TypeError, ValueError):
            errors.append("Run must have an inspectable signature")
        else:
            supports_output = "output" in parameters or any(
                parameter.kind is inspect.Parameter.VAR_KEYWORD
                for parameter in parameters.values()
            )
            if not supports_output:
                errors.append("Run must accept the output parameter")
    if name.split("/", 1)[0] == "exploit":
        metadata = getattr(mod, "METADATA", None)
        try:
            validate_metadata(metadata, expected_name=expected_name)
        except (TypeError, ValueError) as error:
            errors.append(str(error))
        else:
            if getattr(mod, "NAME", None) != metadata["name"]:
                errors.append("NAME must match METADATA.name")
            if getattr(mod, "DESCRIPTION", None) != metadata["description"]:
                errors.append("DESCRIPTION must match METADATA.description")
            if getattr(mod, "AUTHOR", None) != metadata["authors"][0]:
                errors.append("AUTHOR must match the first METADATA author")

        requirement_function = getattr(mod, "requirements", None)
        if not callable(requirement_function):
            errors.append("Exploit modules must define requirements()")
        else:
            try:
                requirement_parameters = inspect.signature(
                    requirement_function
                ).parameters
            except (TypeError, ValueError):
                errors.append(
                    "requirements() must have an inspectable signature"
                )
            else:
                if requirement_parameters:
                    errors.append("requirements() must not declare parameters")
    if errors:
        if previous is None:
            sys.modules.pop(module_name, None)
        else:
            sys.modules[module_name] = previous
        raise TypeError(f"Invalid module {name!r}: {'; '.join(errors)}")

    if name.split("/", 1)[0] == "exploit":
        requirement_function = mod.requirements

        @functools.wraps(requirement_function)
        def checked_requirements():
            return validate_requirements_result(requirement_function())

        mod.requirements = checked_requirements

    _CACHE[name] = mod
    return mod


def run_module(path, **kwargs):
    """Load and execute a module by framework path.

    Returns its structured result.
    """
    result = load_module(path).run(**kwargs)
    if not isinstance(result, dict):
        raise TypeError(
            f"Module {path!r} returned {type(result).__name__}, expected dict."
        )
    return result


def result_failed(result):
    """Return whether a module result represents an operational failure."""
    return result.get("ok") is False or "error" in result


def list_modules():
    if _ARCHIVE_PATH is not None:
        out = set()
        for member in _archive_members():
            if not member.startswith(_MODULES_ARCHIVE_PREFIX):
                continue
            relative = member[len(_MODULES_ARCHIVE_PREFIX):]
            filename = relative.rsplit("/", 1)[-1]
            if not filename.endswith(".py") or filename.startswith("_"):
                continue
            name = relative[:-3]
            try:
                _module_parts(name)
            except KeyError:
                continue
            out.add(name)
        return sorted(out)

    out = []
    for dirpath, dirs, files in os.walk(MODULES_DIR):
        dirs[:] = sorted(
            directory for directory in dirs
            if not os.path.islink(os.path.join(dirpath, directory))
        )
        for f in sorted(files):
            if f.endswith(".py") and not f.startswith("_"):
                rel = os.path.relpath(os.path.join(dirpath, f), MODULES_DIR)
                name = rel[:-3].replace(os.sep, "/")
                try:
                    # also rejects symlinks escaping modules/
                    module_file(name)
                except KeyError:
                    continue
                out.append(name)
    return sorted(out)
