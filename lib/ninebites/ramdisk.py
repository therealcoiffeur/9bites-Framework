"""Shared helpers for 9bites modules (currently: the RAM disk)."""


def ensure_ramdisk(size_mb=10):
    """Return (mountpoint, created) for the shared 9bites RAM disk.

    Reuses the marker-verified disk if one is mounted, otherwise creates it
    via post/actions/create_ram_disk (same logic as the output capture).
    """
    from . import load_module, run_module

    ram_module = load_module("post/actions/create_ram_disk")
    _device, mountpoint = ram_module._find_ramdisk(ram_module.DEFAULT_NAME)
    created = False
    if not mountpoint:
        result = run_module(
            "post/actions/create_ram_disk",
            name=ram_module.DEFAULT_NAME,
            size_mb=size_mb,
        )
        mountpoint = result.get("mountpoint")
        created = bool(result.get("created"))
        if not mountpoint:
            raise RuntimeError(
                result.get("error", "RAM disk creation failed")
            )
    return mountpoint, created
