"""Validation helpers for versioned module metadata."""

import re

METADATA_SCHEMA_VERSION = 1

_METADATA_KEYS = frozenset({
    "schema",
    "name",
    "description",
    "authors",
    "platforms",
    "capabilities",
    "cves",
    "compatibility",
})
_COMPATIBILITY_KEYS = frozenset({"minimum", "maximum"})
_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_TOKEN_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_CVE_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")
_VERSION_RE = re.compile(
    r"^(?:0|[1-9][0-9]{0,3})"
    r"(?:\.(?:0|[1-9][0-9]{0,3})){0,2}$"
)

SUPPORTED_PLATFORMS = frozenset({"macos"})
SUPPORTED_CAPABILITIES = frozenset({
    "arbitrary_file_write",
    "code_execution",
    "kernel_read",
    "kernel_write",
    "lpe",
    "persistence",
    "sip_bypass",
    "tcc_bypass",
})

__all__ = [
    "METADATA_SCHEMA_VERSION",
    "SUPPORTED_CAPABILITIES",
    "SUPPORTED_PLATFORMS",
    "macos_version_key",
    "validate_metadata",
    "validate_requirements_result",
]


def _text(field, value, *, maximum):
    if type(value) is not str:
        raise TypeError(f"{field} must be a string")
    if not value or value != value.strip():
        raise ValueError(f"{field} must be non-empty without outer whitespace")
    if len(value) > maximum:
        raise ValueError(f"{field} must not exceed {maximum} characters")
    if not value.isprintable():
        raise ValueError(f"{field} must contain only printable characters")
    return value


def _string_tuple(field, value, *, maximum_items, item_length):
    if type(value) is not tuple:
        raise TypeError(f"{field} must be a tuple")
    if not value:
        raise ValueError(f"{field} must not be empty")
    if len(value) > maximum_items:
        raise ValueError(
            f"{field} must not contain more than {maximum_items} items"
        )

    checked = tuple(
        _text(f"{field}[{index}]", item, maximum=item_length)
        for index, item in enumerate(value)
    )
    if len(set(checked)) != len(checked):
        raise ValueError(f"{field} must not contain duplicates")
    return checked


def macos_version_key(version):
    """Return a comparable three-integer macOS version, or None if invalid."""
    if type(version) is not str or not _VERSION_RE.fullmatch(version):
        return None
    numbers = tuple(int(part) for part in version.split("."))
    return numbers + (0,) * (3 - len(numbers))


def validate_metadata(metadata, *, expected_name=None):
    """Validate schema-v1 metadata and return the original dictionary.

    Exact built-in container types keep the format predictable and simple to
    serialize. Unknown fields require a schema update.
    """
    if type(metadata) is not dict:
        raise TypeError("METADATA must be a dictionary")
    if any(type(key) is not str for key in metadata):
        raise TypeError("METADATA keys must be strings")

    keys = set(metadata)
    missing = sorted(_METADATA_KEYS - keys)
    unknown = sorted(keys - _METADATA_KEYS)
    if missing:
        raise ValueError(f"METADATA is missing fields: {', '.join(missing)}")
    if unknown:
        raise ValueError(f"METADATA has unknown fields: {', '.join(unknown)}")

    schema = metadata["schema"]
    if type(schema) is not int:
        raise TypeError("METADATA.schema must be an integer")
    if schema != METADATA_SCHEMA_VERSION:
        raise ValueError(
            f"unsupported METADATA.schema {schema}; "
            f"expected {METADATA_SCHEMA_VERSION}"
        )

    name = metadata["name"]
    if type(name) is not str or not _NAME_RE.fullmatch(name):
        raise ValueError(
            "METADATA.name must contain 1-64 letters, numbers, '_' or '-'"
        )
    if expected_name is not None and name != expected_name:
        raise ValueError(
            f"METADATA.name {name!r} does not match module name "
            f"{expected_name!r}"
        )

    _text("METADATA.description", metadata["description"], maximum=500)
    _string_tuple(
        "METADATA.authors",
        metadata["authors"],
        maximum_items=16,
        item_length=200,
    )

    platforms = _string_tuple(
        "METADATA.platforms",
        metadata["platforms"],
        maximum_items=8,
        item_length=64,
    )
    for platform in platforms:
        if not _TOKEN_RE.fullmatch(platform):
            raise ValueError(f"invalid platform token: {platform!r}")
        if platform not in SUPPORTED_PLATFORMS:
            raise ValueError(f"unsupported platform: {platform!r}")

    capabilities = _string_tuple(
        "METADATA.capabilities",
        metadata["capabilities"],
        maximum_items=32,
        item_length=64,
    )
    for capability in capabilities:
        if not _TOKEN_RE.fullmatch(capability):
            raise ValueError(f"invalid capability token: {capability!r}")
        if capability not in SUPPORTED_CAPABILITIES:
            raise ValueError(f"unsupported capability: {capability!r}")

    cves = metadata["cves"]
    if type(cves) is not tuple:
        raise TypeError("METADATA.cves must be a tuple")
    if len(cves) > 64:
        raise ValueError("METADATA.cves must not contain more than 64 items")
    checked_cves = []
    for index, cve in enumerate(cves):
        _text(f"METADATA.cves[{index}]", cve, maximum=32)
        if not _CVE_RE.fullmatch(cve):
            raise ValueError(f"invalid CVE identifier: {cve!r}")
        checked_cves.append(cve)
    if len(set(checked_cves)) != len(checked_cves):
        raise ValueError("METADATA.cves must not contain duplicates")

    compatibility = metadata["compatibility"]
    if type(compatibility) is not dict:
        raise TypeError("METADATA.compatibility must be a dictionary")
    if any(type(key) is not str for key in compatibility):
        raise TypeError("METADATA.compatibility keys must be strings")
    compatibility_keys = set(compatibility)
    if compatibility_keys != set(platforms):
        missing_platforms = sorted(set(platforms) - compatibility_keys)
        unknown_platforms = sorted(compatibility_keys - set(platforms))
        details = []
        if missing_platforms:
            details.append(f"missing {', '.join(missing_platforms)}")
        if unknown_platforms:
            details.append(f"unknown {', '.join(unknown_platforms)}")
        raise ValueError(
            "METADATA.compatibility platform mismatch: " + "; ".join(details)
        )

    for platform in platforms:
        bounds = compatibility[platform]
        field = f"METADATA.compatibility.{platform}"
        if type(bounds) is not dict:
            raise TypeError(f"{field} must be a dictionary")
        if any(type(key) is not str for key in bounds):
            raise TypeError(f"{field} keys must be strings")
        bound_keys = set(bounds)
        missing_bounds = sorted(_COMPATIBILITY_KEYS - bound_keys)
        unknown_bounds = sorted(bound_keys - _COMPATIBILITY_KEYS)
        if missing_bounds:
            raise ValueError(
                f"{field} is missing fields: {', '.join(missing_bounds)}"
            )
        if unknown_bounds:
            raise ValueError(
                f"{field} has unknown fields: {', '.join(unknown_bounds)}"
            )

        minimum = bounds["minimum"]
        maximum = bounds["maximum"]
        minimum_key = macos_version_key(minimum)
        maximum_key = macos_version_key(maximum)
        if minimum_key is None:
            raise ValueError(f"{field}.minimum is not a valid macOS version")
        if maximum_key is None:
            raise ValueError(f"{field}.maximum is not a valid macOS version")
        if minimum_key > maximum_key:
            raise ValueError(f"{field}.minimum must not exceed maximum")

    return metadata


def validate_requirements_result(result):
    """Validate and return an exploit requirements result."""
    if type(result) is not dict:
        raise TypeError("requirements() must return a dictionary")
    if "ok" not in result:
        raise ValueError("requirements() result must contain 'ok'")
    if type(result["ok"]) is not bool:
        raise TypeError("requirements() result 'ok' must be a boolean")
    if not result["ok"]:
        if "error" not in result:
            raise ValueError(
                "failed requirements() result must contain 'error'")
    invalid_key = any(
        type(key) is not str or not _TOKEN_RE.fullmatch(key)
        for key in result
    )
    if invalid_key:
        raise TypeError(
            "requirements() result keys must be lowercase identifier strings"
        )
    if "error" in result:
        _text("requirements() result error", result["error"], maximum=500)
    return result
