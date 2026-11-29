# 9bites Framework

9bites framework is a minimal, dependency-free Python module framework for
macOS. It discovers plain `.py` files under `modules/`, loads them by path, and
runs them through a uniform `run(**kwargs)` contract that returns a structured
result (from a CLI, from an interactive console, or from other modules).

## Requirements

- Python 3 or newer, standard library only (nothing to install at runtime).
- The framework sets `sys.dont_write_bytecode = True`, so no `__pycache__`
  directories are created.

## Project layout

```text
9bites_framework/
├── __main__.py                    # zipapp entry point.
├── 9bites_framework.py            # Entry point (interactive console CLI).
├── build.py                       # zipapp builder.
├── DOCUMENTATION.md               # This file.
├── lib/
│   └── ninebites/
│       ├── __init__.py            # Loader.
│       ├── log.py                 # Helpers.
│       ├── metadata.py            # Exploit metadata validation.
│       ├── output.py              # RAM-disk log capture.
│       └── tools.py               # Absolute paths of system tools.
└── modules/
    ├── auxiliary/recon/           # Reconnaissance modules.
    ├── exploit/local/             # Local exploit and execution modules.
    └── post/
        ├── actions/               # Actions modules.
        ├── executor/              # Evaluation of code modules.
        ├── loot/                  # Collection modules.
        ├── migrate/               # Session migration modules.
        └── persist/               # Per-user persistence modules.
```

## Usage

```bash
python3 9bites_framework.py                                    # Interactive console.
python3 9bites_framework.py list                               # List available modules.
python3 9bites_framework.py run <module/path> [key=value ...]  # Run a module once.
```

> Any other arguments print the usage text and exit with status `1`. `list` and
> successful `run` operations exit `0`.

A module result containing `error` or `{"ok": false}` makes the one-shot CLI
exit `1`. Module arguments must use identifier style names (`key=value`), and
duplicate keys are rejected instead of silently overwriting an earlier value.
Shell style quoting is supported for values containing spaces.

### zipapp packaging

The framework can run directly from a Python zip application. Build it with the
builder and use the resulting archive with the same CLI.

```bash
mkdir -p /private/tmp/builds/
python3 build.py /private/tmp/builds/9bites_framework.pyz
python3 /private/tmp/builds/9bites_framework.pyz list
python3 /private/tmp/builds/9bites_framework.pyz run auxiliary/recon/get_current_user
```

The builder packages only `__main__.py`, `9bites_framework.py`, and Python
sources under `lib/` and `modules/`.

When running from source, modules are discovered and loaded from filesystem
paths. When running as a zipapp, the loader enumerates Python entries below
`modules/` and executes their source directly from the archive. Path validation
and the normal module contract apply in both modes.

### Interactive console

Running with no arguments opens a console.

```
[<username>] 9bites>
```

| Command | Effect |
| ------- | ------ |
| `run <module/path> [key=value ...]` | Run a module. |
| `list` | List modules. |
| `help` | Show commands. |
| `exit` / `quit` (also Ctrl-C, Ctrl-D) | Leave the console. |

Unknown commands print `unknown command: <cmd> (try 'help')`. A module raising
an exception prints `[x] <ErrorType>: <message>` to `stderr` and the console
continues.

## Module paths

A module is addressed by its path relative to `modules/`, without the `.py`
extension, using `/` separators. Empty, `.` and `..` components are rejected,
and the resolved file must remain under `modules/`. For example, the file
`modules/auxiliary/recon/get_current_user.py` is the module
`auxiliary/recon/get_current_user`. `list_modules()` walks `modules/`
recursively in the source tree or enumerates the equivalent archive entries in
a zipapp. Files starting with `_` and symbolic link directories are skipped.

## Module contract

Every module file must expose:

| Attribute | Type | Purpose |
| --------- | ---- | ------- |
| `NAME` | `str` | Short module name |
| `DESCRIPTION` | `str` | One line description |
| `AUTHOR` | `str` | Module author attribution |
| `run(**kwargs)` | `callable` | Executes the module. Returns a `dict` (structured result). May also print output. |

Every module below `modules/exploit/` must additionally expose `METADATA` and
a no argument `requirements()` function. `METADATA` uses the versioned schema
below. The loader rejects missing or unknown fields, incorrect built-in types,
duplicates, unsupported tokens, invalid CVEs, invalid version bounds, module
name mismatches, and aliases that disagree with the metadata.

```python
METADATA = {
    "schema": 1,
    "name": "my_exploit",
    "description": "One-line exploit description.",
    "authors": ("Researcher Name",),
    "platforms": ("macos",),
    "capabilities": ("lpe",),
    "cves": ("CVE-2026-12345",),
    "compatibility": {
        "macos": {"minimum": "13.0", "maximum": "15.7.9"},
    },
}
```

The exact schema-1 fields are:

| Field | Type | Rules |
| ----- | ---- | ----- |
| `schema` | `int` | Must be `1`. Booleans are rejected. |
| `name` | `str` | 1–64 ASCII letters, numbers, `_` or `-`. Must match the filename. |
| `description` | `str` | Non-empty printable text, at most 500 characters |
| `authors` | `tuple[str, ...]` | Non empty, unique, at most 16 entries. |
| `platforms` | `tuple[str, ...]` | Non empty, unique supported platform tokens. |
| `capabilities` | `tuple[str, ...]` | Non empty, unique supported capability tokens. |
| `cves` | `tuple[str, ...]` | Unique canonical CVE identifiers. May be empty. |
| `compatibility` | `dict` | Exactly one entry per declared platform, with inclusive `minimum` and `maximum` versions. |

Schema 1 supports the `macos` platform and these capabilities:
`arbitrary_file_write`, `code_execution`, `kernel_read`, `kernel_write`, `lpe`,
`persistence`, `sip_bypass`, and `tcc_bypass`. Extending these closed sets or
adding metadata fields requires a schema update.

`NAME` must match the module filename without `.py`. `DESCRIPTION` and `AUTHOR`
must both be non empty. The loader validates these fields before caching a
module. This prevents ambiguous module identities and output log collisions.

`NAME`, `DESCRIPTION`, and `AUTHOR` remain compatibility aliases and must be
derived from `METADATA`. `requirements()` returns a dictionary containing an
actual boolean `ok`. A failed result must also contain a non empty printable
`error`. The loader wraps this function to enforce the result contract.
Exploit modules with real preconditions must also validate them in `run()` so
direct script execution is equally protected. A module with no preconditions
may return `{"ok": true}` unconditionally.

Every bundled module accepts `output=false` or `output=true`. With
`output=true`, `stdout` and `stderr` are still displayed and a plain text copy
is written under an advisory lock with mode `0666` to `<module_name>.log` on
the shared RAM disk. The result includes `log_file` and `log_ramdisk_created`.
ANSI color codes are removed from the stored log. Any local user who can reach
the mountpoint can read or modify these files. For `daemonize`, output capture
automatically uses `exit_parent=false`. An explicit `exit_parent=true` is
rejected because the parent must remain alive long enough to finalize the log.

The RAM disk deliberately uses a cross-user permission model. Its path is
`/private/tmp/<128-bit-random-token>/T/.9bites_ram`. The token and `T`
directories are `0755`, the mounted root is world-writable (`1777`), and every
framework created log, export, and daemon control file is world readable and
world writable (`0666`). The sticky bit prevents one user from deleting another
user's files. It does not protect their contents. The random token reduces
accidental discovery but is not an access-control boundary.

Before creating a disk, the framework checks both `hdiutil` and the global
mount table. An existing `.9bites_ram` mounted at either
`/tmp/<token>/T/.9bites_ram` or its canonical `/private/tmp/...` path is
reused, including a mount created by another login session. A plain directory
with that name is not enough. It must be a writable virtual disk image mounted
at the expected path and contain the read-only ownership marker written during
framework creation. Removal applies the same checks, so `remove_all=true`
means all marker-verified framework RAM disks, not every `ram://` image on the
host. An older same-name image without the marker is not reused or removed. It
must be detached manually before creating a marker-owned disk. Creation accepts
sizes from 1 through 4096 MiB.

```bash
python3 9bites_framework.py run auxiliary/recon/get_users output=true
```

The same module can be executed three ways:

```bash
# 1) Directly as a script.
python3 modules/auxiliary/recon/get_current_user.py

# 2) Through the framework CLI / console.
python3 9bites_framework.py run auxiliary/recon/get_current_user
```

```python
# 3) From another module / Python code.
from ninebites import run_module
who = run_module("auxiliary/recon/get_current_user")
```

Each module bootstraps `lib/` onto `sys.path` itself (and sets
`sys.dont_write_bytecode = True`), so direct execution works without installing
anything. All bundled modules currently sit three directory levels below the
project root, so they use the same three `".."` components.

## Library API (`ninebites`)

Importable after adding `lib/` to `sys.path` (the entry point does this
automatically). Constants `ROOT` (project root, or the archive path in zipapp
mode) and `MODULES_DIR` (`<root>/modules`, which is virtual in zipapp mode).

### Loader functions

| Function | Description |
| -------- | ----------- |
| `list_modules()` | Returns a sorted list of all module paths under `modules/`. |
| `module_file(name)` | Resolves a module path to its source origin. This is an absolute file path in source-tree mode and `<archive>.pyz/modules/...` in zipapp mode. Raises `KeyError` if missing. |
| `load_module(name)` | Imports and returns the module object for a framework path like `"auxiliary/recon/get_current_user"`. It validates `NAME`, `DESCRIPTION`, `AUTHOR`, and `run`; exploit modules must also have valid schema-1 `METADATA` and a parameterless `requirements()`. Cache population is serialized and safe across forks. |
| `run_module(name, **kwargs)` | Loads the module and calls `run(**kwargs)`. Raises `TypeError` if the result is not a dictionary. |
| `result_failed(result)` | Returns `True` when a structured result contains `error` or has `ok` set to `False`. |

## Writing a new module

1. Create `modules/<category>/<sub>/<my_module>.py` (directories under
   `modules/` are scanned recursively. Files starting with `_` are ignored).
2. Follow the contract:

   ```python
   #!/usr/bin/env python3
   """one line summary."""

   import os
   import sys

   sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "lib"))
   sys.dont_write_bytecode = True

   from ninebites import log_info, module_output, paint, PS

   NAME = "my_module"
   DESCRIPTION = "What this module does."
   AUTHOR = "Researcher Name)"


   @module_output(NAME)
   def run(**kwargs):
       log_info(f"working on {paint('target', 'cyan')}...")
       return {"result": 42}


   if __name__ == "__main__":
       run()
   ```

   Exploit modules must also define validated metadata. When the module has
   actual preconditions, enforce them before performing the exploit action.

   ```python
   from ninebites import validate_metadata, validate_requirements_result

   METADATA = validate_metadata(
       {
           "schema": 1,
           "name": "my_exploit",
           "description": "What this exploit does.",
           "authors": ("Researcher Name",),
           "platforms": ("macos",),
           "capabilities": ("lpe",),
           "cves": (),
           "compatibility": {
               "macos": {"minimum": "13.0", "maximum": "15.7.9"},
           },
       },
       expected_name="my_exploit",
   )
   NAME = METADATA["name"]
   DESCRIPTION = METADATA["description"]
   AUTHOR = METADATA["authors"][0]


   def requirements():
       return validate_requirements_result(
           {"ok": True, "detail": "host is supported"}
       )


   @module_output(NAME)
   def run(**kwargs):
       checked = validate_requirements_result(requirements())
       if not checked["ok"]:
           return {
               "ok": False,
               "requirements": checked,
               "error": checked.get("error", "requirements not met"),
           }
       # Exploit actions begin only after this point.
       return {"ok": True, "requirements": checked}
   ```

   Adjust the number of `".."` segments so the path resolves to `lib/` (three
   for `modules/<category>/<sub>/`, four for `modules/<category>/<sub>/<sub2>/`).
3. It is immediately available:

   ```bash
   python3 9bites_framework.py list
   python3 9bites_framework.py run <category>/<sub>/<my_module>
   ```
