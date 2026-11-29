#!/usr/bin/env python3
"""Create a RAM disk hidden from Finder and Desktop.

Creates a RAM disk of size_mb (default 10) via hdiutil ram://, formats
it HFS+, and mounts it under /private/tmp/<random-token>/T (outside
/Volumes, so Finder and the Desktop never show it). The mounted root is
shared across local users. action=remove detaches it and cleans its mount
directory tree.

Run directly:
    python3 modules/post/actions/create_ram_disk.py

Run via framework:
    python3 9bites_framework.py run post/actions/create_ram_disk size_mb=20

Call from a module:
    from ninebites import run_module
    run_module("post/actions/create_ram_disk", size_mb=10)
"""

import json
import os
import plistlib
import re
import secrets
import stat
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
    DISKUTIL,
    HDIUTIL,
    MOUNT,
    MOUNT_HFS,
    NEWFS_HFS,
    log_info,
    log_warning,
    module_output,
)

NAME = "create_ram_disk"
DESCRIPTION = (
    "Create a hidden RAM disk under /private/tmp/<random-token>/T. "
    "action=remove detaches it and cleans its mount tree."
)
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"

SECTOR = 512  # hdiutil ram:// sizes are in 512-byte sectors


def _sh(args):
    try:
        return subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except FileNotFoundError as e:
        return subprocess.CompletedProcess(args, 127, "", str(e))
    except subprocess.TimeoutExpired as e:
        stdout = (
            e.stdout.decode(errors="replace")
            if isinstance(e.stdout, bytes)
            else (e.stdout or "")
        )
        return subprocess.CompletedProcess(
            args, 124, stdout, f"timed out: {e}"
        )


def _ramdisks():
    """Map RAM-disk device nodes to their mountpoints."""
    result = _sh([HDIUTIL, "info"])
    if result.returncode != 0:
        return {}
    disks = {}
    for block in re.split(r"^=+$", result.stdout, flags=re.MULTILINE):
        if "ram://" not in block:
            continue
        # Usually "device mountpoint". Some releases include a filesystem
        # field.
        m = re.search(
            r"^(/dev/disk\d+(?:s\d+)?)\s+(?:\S+\s+)*?(/\S+)\s*$",
            block,
            re.MULTILINE,
        )
        if m:
            disks[m.group(1)] = m.group(2)  # dev -> mountpoint
    return disks


# Single source of truth for the default RAM disk name.
DEFAULT_NAME = "9bites_ram"
MAX_SIZE_MB = 4096
NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
TOKEN_RE = re.compile(r"^[a-f0-9]{32}$")
PRIVATE_TMP = "/private/tmp"
MARKER_NAME = ".9bites_ramdisk.json"
MARKER_SCHEMA = 1
_VERIFIED_CACHE = {}


def _normalise_name(name):
    name = str(name).lstrip(".")
    if not NAME_RE.fullmatch(name):
        raise ValueError(
            "RAM disk name must contain only letters, numbers, '_' or '-'")
    return name


def _secure_mountpoint(mountpoint):
    stat_result = os.lstat(mountpoint)
    if os.path.islink(mountpoint) or not os.path.isdir(mountpoint):
        raise RuntimeError(f"unsafe RAM-disk mountpoint: {mountpoint}")
    mode = stat_result.st_mode & 0o7777
    if stat_result.st_uid == os.getuid():
        # Shared root: world-writable with sticky deletion protection.
        os.chmod(mountpoint, 0o1777)  # nosec B103
    elif mode != 0o1777:
        raise RuntimeError(
            f"cross-user RAM-disk mountpoint is not mode 1777: {mountpoint}"
        )
    return mountpoint


def _shared_mountpoint(mountpoint, name):
    """Return the canonical shared path when it has the expected layout."""
    canonical = os.path.realpath(mountpoint)
    try:
        relative = os.path.relpath(canonical, PRIVATE_TMP)
    except ValueError:
        return ""
    parts = relative.split(os.sep)
    if (
        len(parts) != 3
        or not TOKEN_RE.fullmatch(parts[0])
        or parts[1] != "T"
        or parts[2] != f".{name}"
    ):
        return ""
    return canonical


def _write_marker(device, mountpoint, name):
    """Create a read-only ownership marker on a newly mounted RAM disk."""
    path = os.path.join(mountpoint, MARKER_NAME)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o444)
    try:
        marker = {
            "schema": MARKER_SCHEMA,
            "framework": "9bites",
            "device": device,
            "name": name,
        }
        payload = json.dumps(marker, sort_keys=True).encode("utf-8") + b"\n"
        written = 0
        while written < len(payload):
            count = os.write(descriptor, payload[written:])
            if count <= 0:
                raise OSError("short write while creating RAM-disk marker")
            written += count
        os.fsync(descriptor)
        os.fchmod(descriptor, 0o444)
    except BaseException:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    finally:
        os.close(descriptor)


def _marker_matches(device, mountpoint, name):
    """Return whether the mounted image has a valid framework marker."""
    path = os.path.join(mountpoint, MARKER_NAME)
    flags = os.O_RDONLY | os.O_NONBLOCK
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError:
        return False
    try:
        marker_stat = os.fstat(descriptor)
        if (
            not stat.S_ISREG(marker_stat.st_mode)
            or marker_stat.st_nlink != 1
            or marker_stat.st_size > 1024
            or marker_stat.st_mode & 0o222
        ):
            return False
        payload = os.read(descriptor, 1025)
        marker = json.loads(payload.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return False
    finally:
        os.close(descriptor)
    return marker == {
        "schema": MARKER_SCHEMA,
        "framework": "9bites",
        "device": device,
        "name": name,
    }


def _cached_verified_ramdisk(name):
    cached = _VERIFIED_CACHE.get(name)
    if cached is None:
        return None
    device, mountpoint = cached
    if (
        os.path.ismount(mountpoint)
        and _marker_matches(device, mountpoint, name)
    ):
        return device, _secure_mountpoint(mountpoint)
    _VERIFIED_CACHE.pop(name, None)
    return None


def _remember_verified_ramdisk(name, device, mountpoint):
    _VERIFIED_CACHE[name] = (device, mountpoint)
    return "verified", device, mountpoint


def _mounted_disks():
    """Map mounted disk devices to paths, including other users' mounts."""
    result = _sh([MOUNT])
    if result.returncode != 0:
        return {}
    disks = {}
    for line in result.stdout.splitlines():
        match = re.match(
            r"^(/dev/disk\d+(?:s\d+)?) on (.+?) \([^)]*\)$", line
        )
        if match:
            disks[match.group(1)] = match.group(2)
    return disks


def _reusable_disk_image(device, mountpoint, name):
    """Confirm a mount-table fallback is a writable virtual disk image."""
    result = _sh([DISKUTIL, "info", "-plist", device])
    if result.returncode != 0:
        return False
    try:
        info = plistlib.loads(result.stdout.encode("utf-8"))
    except (ValueError, plistlib.InvalidFileException, ExpatError):
        return False
    reported_mountpoint = info.get("MountPoint", "")
    return (
        info.get("DeviceNode") == device
        and info.get("VolumeName") == name
        and info.get("BusProtocol") == "Disk Image"
        and info.get("VirtualOrPhysical") == "Virtual"
        and info.get("WritableVolume") is True
        and os.path.realpath(reported_mountpoint)
        == os.path.realpath(mountpoint)
    )


def _create_mount_tree(name):
    """Create the random cross-user mount tree."""
    base = os.path.realpath(PRIVATE_TMP)
    if base != PRIVATE_TMP or not os.path.isdir(base):
        raise RuntimeError(f"unsafe private temporary directory: {base}")

    token_root = ""
    for _attempt in range(10):
        token = secrets.token_hex(16)
        candidate = os.path.join(base, token)
        try:
            os.mkdir(candidate, 0o755)
            # Cross-user traversal is required. Only the owner may write.
            os.chmod(candidate, 0o755)  # nosec B103
            token_root = candidate
            break
        except FileExistsError:
            continue
    if not token_root:
        raise RuntimeError("could not allocate a unique mount directory")

    transient = os.path.join(token_root, "T")
    mountpoint = os.path.join(transient, f".{name}")
    try:
        os.mkdir(transient, 0o755)
        os.chmod(transient, 0o755)  # nosec B103
        os.mkdir(mountpoint, 0o755)
        os.chmod(mountpoint, 0o755)  # nosec B103
    except BaseException:
        _cleanup_mount_tree(mountpoint)
        raise
    return mountpoint


def _cleanup_mount_tree(mountpoint):
    """Remove a framework-created empty mount tree after detachment."""
    name = os.path.basename(mountpoint).lstrip(".")
    if not NAME_RE.fullmatch(name):
        return
    canonical = _shared_mountpoint(mountpoint, name)
    if not canonical or canonical != os.path.realpath(mountpoint):
        return
    transient = os.path.dirname(mountpoint)
    token_root = os.path.dirname(transient)
    directories = (mountpoint, transient, token_root)
    for directory in directories:
        try:
            stat_result = os.lstat(directory)
            if (
                os.path.islink(directory)
                or not os.path.isdir(directory)
                or stat_result.st_uid != os.getuid()
            ):
                return
        except OSError:
            return
    for directory in directories:
        try:
            os.rmdir(directory)
        except OSError:
            return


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


def _locate_ramdisk(name=DEFAULT_NAME):
    """Return (state, device, mountpoint) from one host inventory pass."""
    wanted = _normalise_name(name)
    cached = _cached_verified_ramdisk(wanted)
    if cached is not None:
        return "verified", *cached
    ramdisks = _ramdisks()
    unverified = None

    # Reuse only images carrying the marker written after framework creation.
    for dev, mountpoint in ramdisks.items():
        shared = _shared_mountpoint(mountpoint, wanted)
        if not shared or not os.path.ismount(shared):
            continue
        if _marker_matches(dev, shared, wanted):
            return _remember_verified_ramdisk(
                wanted, dev, _secure_mountpoint(shared)
            )
        if unverified is None:
            unverified = ("unverified", dev, shared)

    # hdiutil can omit images attached in another login session. The system
    # mount table is global, so accept an actual disk mounted at the exact
    # random-token/T/.name layout rather than creating a duplicate RAM disk.
    mounted_disks = _mounted_disks()
    for dev, mountpoint in mounted_disks.items():
        if dev in ramdisks:
            continue
        shared = _shared_mountpoint(mountpoint, wanted)
        if (
            not shared
            or not os.path.ismount(shared)
            or not _reusable_disk_image(dev, shared, wanted)
        ):
            continue
        if _marker_matches(dev, shared, wanted):
            return _remember_verified_ramdisk(
                wanted, dev, _secure_mountpoint(shared)
            )
        if unverified is None:
            unverified = ("unverified", dev, shared)
    return unverified or (None, None, None)


def _find_ramdisk(name=DEFAULT_NAME):
    """Return (device, mountpoint) for a verified named RAM disk."""
    state, device, mountpoint = _locate_ramdisk(name)
    return (device, mountpoint) if state == "verified" else (None, None)


def _find_unverified_ramdisk(name=DEFAULT_NAME):
    """Find a same-name image at the framework layout without a marker."""
    state, device, mountpoint = _locate_ramdisk(name)
    return (device, mountpoint) if state == "unverified" else (None, None)


@module_output(NAME)
def run(action="create", size_mb=10, name=DEFAULT_NAME, remove_all=False):
    action = str(action).lower()
    if action not in ("create", "remove"):
        log_warning(f"RAM disk: unsupported action {action!r}")
        return {"created": False, "error": f"unsupported action: {action}"}

    if action == "remove":
        try:
            remove_all = _as_bool(remove_all, "remove_all")
            if not remove_all:
                if not str(name).strip():
                    raise ValueError("name is required unless remove_all=true")
                name = _normalise_name(name)
        except (TypeError, ValueError) as e:
            log_warning(f"RAM disk: {e}")
            return {"removed": [], "error": str(e)}
        ramdisks = _ramdisks()
        targets = []
        for device, mountpoint in ramdisks.items():
            candidate_name = os.path.basename(mountpoint).lstrip(".")
            if not NAME_RE.fullmatch(candidate_name):
                continue
            if not remove_all and candidate_name != name:
                continue
            shared = _shared_mountpoint(mountpoint, candidate_name)
            if (
                shared
                and os.path.ismount(shared)
                and _marker_matches(device, shared, candidate_name)
            ):
                targets.append(device)
        if not targets:
            target = "any framework-owned name" if remove_all else repr(name)
            error = f"no framework-owned RAM disk matching {target} found"
            log_warning(f"RAM disk: {error}")
            return {"removed": [], "error": error}
        removed = []
        failed = []
        for dev in targets:
            mountpoint = ramdisks.get(dev)
            if _sh([HDIUTIL, "detach", dev]).returncode == 0:
                removed.append(dev)
                if mountpoint:
                    _cleanup_mount_tree(mountpoint)
                _VERIFIED_CACHE.pop(
                    os.path.basename(mountpoint).lstrip("."), None
                )
            else:
                failed.append(dev)
        log_info(f"RAM disk: detached {removed}")
        result = {"removed": removed}
        if failed:
            result["failed"] = failed
            result["error"] = f"failed to detach: {', '.join(failed)}"
        return result

    try:
        name = _normalise_name(name)
        size_mb = int(size_mb)
        if not 1 <= size_mb <= MAX_SIZE_MB:
            raise ValueError(f"size_mb must be between 1 and {MAX_SIZE_MB}")
    except (TypeError, ValueError) as e:
        log_warning(f"RAM disk: invalid parameters: {e}")
        return {"created": False, "error": str(e)}

    state, located_dev, located_mountpoint = _locate_ramdisk(name)
    if state == "verified":
        log_info(f"RAM disk: {name} already exists at {located_mountpoint}")
        return {
            "created": False,
            "existing": True,
            "dev": located_dev,
            "mountpoint": located_mountpoint,
            "size_mb": size_mb,
            "name": name,
        }
    if state == "unverified":
        error = (
            f"refusing to reuse unverified RAM disk {located_dev} at "
            f"{located_mountpoint}; detach it manually before creating a "
            "marker-owned framework disk"
        )
        log_warning(f"RAM disk: {error}")
        return {
            "created": False,
            "dev": located_dev,
            "mountpoint": located_mountpoint,
            "error": error,
        }

    sectors = size_mb * 1024 * 1024 // SECTOR
    out = _sh([HDIUTIL, "attach", "-nomount", f"ram://{sectors}"])
    m = re.search(r"/dev/disk\d+", out.stdout + out.stderr)
    if not m:
        error = (out.stdout + out.stderr).strip() or "hdiutil attach failed"
        log_warning(f"RAM disk: hdiutil attach failed: {error}")
        return {"created": False, "error": error}
    dev = m.group(0)

    if _sh([NEWFS_HFS, "-v", name, dev]).returncode != 0:
        if _sh([DISKUTIL, "erasevolume", "HFS+", name, dev]).returncode != 0:
            _sh([HDIUTIL, "detach", dev])
            log_warning(f"RAM disk: format failed for {dev}")
            return {"created": False, "error": f"format failed for {dev}"}

    try:
        mountpoint = _create_mount_tree(name)
    except (OSError, RuntimeError) as e:
        _sh([HDIUTIL, "detach", dev])
        error = f"could not create shared mount tree: {e}"
        log_warning(f"RAM disk: {error}")
        return {"created": False, "error": error}

    if (
        _sh([DISKUTIL, "mount", "-mountPoint", mountpoint, dev]).returncode
        != 0
    ):
        if _sh([MOUNT_HFS, dev, mountpoint]).returncode != 0:
            _sh([HDIUTIL, "detach", dev])
            _cleanup_mount_tree(mountpoint)
            log_warning(f"RAM disk: mount failed for {dev}")
            return {"created": False, "error": f"mount failed for {dev}"}

    try:
        _write_marker(dev, mountpoint, name)
        _secure_mountpoint(mountpoint)
    except (OSError, RuntimeError) as e:
        _sh([HDIUTIL, "detach", dev])
        _cleanup_mount_tree(mountpoint)
        error = f"could not secure mountpoint: {e}"
        log_warning(f"RAM disk: {error}")
        return {"created": False, "error": error}

    _VERIFIED_CACHE[name] = (dev, mountpoint)

    log_info(f"RAM disk: {size_mb} Mb at {dev} mounted hidden at {mountpoint}")
    return {
        "created": True,
        "dev": dev,
        "mountpoint": mountpoint,
        "size_mb": size_mb,
        "name": name,
    }


if __name__ == "__main__":
    run()
