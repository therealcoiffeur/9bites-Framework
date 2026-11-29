#!/usr/bin/env python3
"""Build and verify a 9bites zipapp."""

import argparse
import collections
import os
import pathlib
import stat
import tempfile
import zipfile


SOURCE = pathlib.Path(__file__).resolve().parent
ROOT_FILES = frozenset({"9bites_framework.py", "__main__.py"})
PACKAGE_ROOTS = frozenset({"lib", "modules"})


def _runtime_files():
    """Return sorted, regular runtime sources without scanning
    repository data."""
    files = []
    for filename in sorted(ROOT_FILES):
        path = SOURCE / filename
        if not path.is_file() or path.is_symlink():
            raise RuntimeError(f"invalid runtime entry point: {path}")
        files.append((path, pathlib.PurePosixPath(filename)))
    for root_name in sorted(PACKAGE_ROOTS):
        root = SOURCE / root_name
        if not root.is_dir() or root.is_symlink():
            raise RuntimeError(f"invalid runtime source directory: {root}")
        for path in sorted(root.rglob("*.py")):
            relative = path.relative_to(SOURCE)
            if (
                path.is_symlink()
                or not path.is_file()
                or any(part.startswith(".") for part in relative.parts)
                or "__pycache__" in relative.parts
            ):
                continue
            files.append((path, pathlib.PurePosixPath(relative.as_posix())))
    return files


def _verify_archive(path, expected_names):
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        names = [entry.filename for entry in entries]
        corrupt = archive.testzip()
    duplicates = sorted(
        name for name, count in collections.Counter(names).items()
        if count > 1
    )
    name_set = set(names)
    required = {"9bites_framework.py", "__main__.py"}
    missing = sorted(required - name_set)
    manifest_missing = sorted(expected_names - name_set)
    unexpected = sorted(name_set - expected_names)
    unsafe = []
    for entry in entries:
        name = entry.filename
        archive_path = pathlib.PurePosixPath(name)
        parts = archive_path.parts
        mode = entry.external_attr >> 16
        allowed = name in ROOT_FILES or (
            parts
            and parts[0] in PACKAGE_ROOTS
            and archive_path.suffix == ".py"
        )
        if (
            not allowed
            or entry.is_dir()
            or (mode and not stat.S_ISREG(mode))
            or archive_path.is_absolute()
            or ".." in parts
            or any(part.startswith(".") for part in parts)
            or "__pycache__" in parts
            or name.endswith((".pyc", ".pyo"))
        ):
            unsafe.append(name)
    unsafe.sort()
    if (
        missing
        or manifest_missing
        or unexpected
        or duplicates
        or corrupt is not None
        or unsafe
    ):
        details = []
        if missing:
            details.append(f"missing required entries: {', '.join(missing)}")
        if manifest_missing:
            details.append(
                "missing manifest entries: " + ", ".join(manifest_missing)
            )
        if unexpected:
            details.append(f"unexpected entries: {', '.join(unexpected)}")
        if duplicates:
            details.append(f"duplicate entries: {', '.join(duplicates)}")
        if corrupt is not None:
            details.append(f"corrupt entry: {corrupt}")
        if unsafe:
            details.append(f"unsafe entries: {', '.join(unsafe)}")
        raise RuntimeError("invalid zipapp: " + "; ".join(details))


def build(target):
    requested_target = pathlib.Path(target).expanduser().absolute()
    if requested_target.is_symlink():
        raise RuntimeError(
            f"refusing to replace symbolic-link target: {requested_target}"
        )
    target = requested_target.resolve()
    runtime_files = _runtime_files()
    source_paths = {source.resolve() for source, _relative in runtime_files}
    if target in source_paths:
        raise RuntimeError(f"refusing to overwrite runtime source: {target}")
    try:
        target_stat = target.lstat()
    except FileNotFoundError:
        target_stat = None
    if target_stat is not None and not stat.S_ISREG(target_stat.st_mode):
        raise RuntimeError(f"refusing to replace non-regular target: {target}")

    for source, relative in runtime_files:
        try:
            code = source.read_bytes()
            compile(code, relative.as_posix(), "exec", dont_inherit=True)
        except (OSError, SyntaxError) as error:
            raise RuntimeError(
                f"invalid runtime source {source}: {error}") from error

    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".tmp", dir=target.parent
    )
    os.close(descriptor)
    temporary = pathlib.Path(temporary_name)
    try:
        with zipfile.ZipFile(
            temporary,
            "w",
            compression=zipfile.ZIP_DEFLATED,
            compresslevel=9,
        ) as archive:
            for source, relative in runtime_files:
                archive.write(source, relative.as_posix())
        expected_names = {
            relative.as_posix() for _source, relative in runtime_files
        }
        _verify_archive(temporary, expected_names)
        archive_descriptor = os.open(temporary, os.O_RDONLY)
        try:
            os.fsync(archive_descriptor)
        finally:
            os.close(archive_descriptor)
        os.replace(temporary, target)
        directory_descriptor = os.open(target.parent, os.O_RDONLY)
        try:
            os.fsync(directory_descriptor)
        except OSError:
            # Some filesystems do not support syncing directory descriptors.
            pass
        finally:
            os.close(directory_descriptor)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
    return target


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "target",
        nargs="?",
        default=SOURCE.parent / "9bites_framework.pyz",
        help="output archive (default: ../9bites_framework.pyz)",
    )
    args = parser.parse_args()
    target = build(args.target)
    print(target)


if __name__ == "__main__":
    main()
