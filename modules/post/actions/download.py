#!/usr/bin/env python3
"""Download a file over HTTP/HTTPS to the 9bites RAM disk.

Fetches `url` from HTTP/HTTPS only. Redirects are followed but must stay on
HTTP/HTTPS and writes the body to the shared 9bites RAM disk, creating the
disk first when needed. The output file is `name` (default to the last
path component). The body is streamed to a temporary file and atomically
renamed into place with mode 0666, like every framework file on the RAM
disk (a SHA-256 of the downloaded bytes is returned). TLS certificate
verification is always disabled for HTTPS URLs.

Parameters:
    url        Required, http:// or https:// URL.
    name       Output file name on the RAM disk (default: URL basename).
    size_mb    RAM disk size used only when the disk must be created
               (1-4096, default 10).
    max_bytes  Abort when the body exceeds this many bytes (0 = no explicit
               cap. The RAM disk size still bounds the file).
    timeout    Socket timeout in seconds (1-600, default 30).

Run directly:
    python3 modules/post/actions/download.py http://127.0.0.1:8000/file.extension

Run via framework:
    python3 9bites_framework.py run post/actions/download url=http://127.0.0.1:8000/file.extension
    python3 9bites_framework.py run post/actions/download url=http://127.0.0.1:8000/file.extension name=tool max_bytes=10485760

Call from a module:
    from ninebites import run_module
    run_module("post/actions/download", url="http://127.0.0.1:8000/file.extension")
"""

import hashlib
import http.client
import os
import re
import ssl
import stat
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 "..", "..", "..", "lib"),
)
sys.dont_write_bytecode = True

from ninebites import log_info, log_success, log_warning, module_output

NAME = "download"
DESCRIPTION = "Download a file over HTTP/HTTPS to the 9bites RAM disk."
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"

USER_AGENT = "9bites-framework/0.1"
CHUNK = 65536
MAX_NAME = 255
MAX_SIZE_MB = 4096
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
CONTROL_RE = re.compile(r"[\x00-\x20\x7f]")


class _HttpRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow redirects only while they stay on http/https."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme not in ("http", "https"):
            raise urllib.error.URLError(
                f"refusing redirect to unsupported scheme: {newurl!r}"
            )
        return super().redirect_request(
            req, fp, code, msg, headers, newurl
        )


def _as_int(value, name, low, high, default):
    if value is None or (isinstance(value, str) and not value.strip()):
        return default
    try:
        number = int(value)
    except (TypeError, ValueError):
        number = None
    if isinstance(value, bool) or number is None or not low <= number <= high:
        raise ValueError(
            f"{name} must be an integer from {low} through {high}"
        )
    return number


def _check_url(url):
    url = str(url).strip()
    if not url:
        raise ValueError(
            "url is required, e.g. url=https://example.com/file"
        )
    if CONTROL_RE.search(url):
        raise ValueError("url contains whitespace or control characters")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise ValueError("url must use http or https")
    if not parts.netloc or not parts.hostname:
        raise ValueError("url must include a host")
    return url


def _default_name(url):
    path = urllib.parse.urlsplit(url).path
    base = os.path.basename(urllib.parse.unquote(path))
    if (
        len(base) <= MAX_NAME
        and not base.startswith(".")
        and NAME_RE.fullmatch(base)
    ):
        return base
    return "download.bin"


def _safe_name(name):
    name = str(name).strip()
    if not name:
        return None
    if (
        len(name) > MAX_NAME
        or name.startswith(".")
        or not NAME_RE.fullmatch(name)
    ):
        raise ValueError(
            "name must be 1-255 chars of letters, numbers, '.', '_' or '-' "
            "and must not start with '.'"
        )
    return name


def _ensure_ramdisk(size_mb):
    """Return (mountpoint, created) for the shared framework RAM disk."""
    from ninebites import load_module, run_module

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


def _open_url(url, timeout):
    # TLS verification is deliberately off: endpoints are operator-controlled
    # and frequently use self-signed certificates.
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(
        _HttpRedirectHandler(),
        urllib.request.HTTPSHandler(context=context),
    )
    request = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT}
    )
    return opener.open(request, timeout=timeout)


def _discard(descriptor, temp_path):
    if descriptor is not None and descriptor >= 0:
        try:
            os.close(descriptor)
        except OSError:
            pass
    if temp_path:
        try:
            os.unlink(temp_path)
        except OSError:
            pass


@module_output(NAME)
def run(url="", name="", size_mb=10, max_bytes=0, timeout=30):
    try:
        url = _check_url(url)
        name = _safe_name(name) or _default_name(url)
        size_mb = _as_int(size_mb, "size_mb", 1, MAX_SIZE_MB, 10)
        max_bytes = _as_int(
            max_bytes, "max_bytes", 0, MAX_SIZE_MB * 1024 * 1024, 0
        )
        timeout = _as_int(timeout, "timeout", 1, 600, 30)
    except ValueError as e:
        log_warning(f"download: {e}")
        return {"ok": False, "error": str(e)}

    try:
        mountpoint, created = _ensure_ramdisk(size_mb)
    except (OSError, RuntimeError) as e:
        log_warning(f"download: {e}")
        return {"ok": False, "error": str(e)}

    final_path = os.path.join(mountpoint, name)
    try:
        existing = os.lstat(final_path)
    except FileNotFoundError:
        existing = None
    except OSError as e:
        log_warning(f"download: {e}")
        return {"ok": False, "error": str(e)}
    if existing is not None and (
        not stat.S_ISREG(existing.st_mode) or existing.st_uid != os.getuid()
    ):
        error = f"refusing to replace unsafe existing file: {final_path}"
        log_warning(f"download: {error}")
        return {"ok": False, "error": error}

    log_info(f"download: {url}")
    descriptor = None
    temp_path = None
    status = None
    final_url = None
    content_type = None
    digest = hashlib.sha256()
    written = 0
    try:
        descriptor, temp_path = tempfile.mkstemp(
            prefix=f".{name}.", suffix=".part", dir=mountpoint
        )
        os.fchmod(descriptor, 0o666)  # nosec B103
        with os.fdopen(descriptor, "wb") as target:
            descriptor = -1
            with _open_url(url, timeout) as response:
                status = getattr(response, "status", 200)
                content_type = response.headers.get("Content-Type")
                final_url = response.geturl()
                length = response.headers.get("Content-Length")
                if (
                    max_bytes
                    and length
                    and length.isdigit()
                    and int(length) > max_bytes
                ):
                    raise ValueError(
                        f"remote file is {length} bytes, "
                        f"over max_bytes={max_bytes}"
                    )
                while True:
                    chunk = response.read(CHUNK)
                    if not chunk:
                        break
                    written += len(chunk)
                    if max_bytes and written > max_bytes:
                        raise ValueError(
                            f"download exceeded max_bytes={max_bytes}"
                        )
                    digest.update(chunk)
                    target.write(chunk)
            target.flush()
            os.fsync(target.fileno())
        os.replace(temp_path, final_path)
        temp_path = None
    except urllib.error.HTTPError as e:
        _discard(descriptor, temp_path)
        error = f"HTTP {e.code} for {url}: {e.reason}"
        log_warning(f"download: {error}")
        return {"ok": False, "url": url, "status": e.code, "error": error}
    except (OSError, ValueError, http.client.HTTPException) as e:
        _discard(descriptor, temp_path)
        log_warning(f"download: {e}")
        return {"ok": False, "url": url, "error": str(e)}

    log_success(
        f"download: {written} bytes -> {final_path} "
        f"(sha256 {digest.hexdigest()})"
    )
    return {
        "ok": True,
        "url": url,
        "final_url": final_url,
        "status": status,
        "content_type": content_type,
        "name": name,
        "path": final_path,
        "bytes": written,
        "sha256": digest.hexdigest(),
        "ramdisk": mountpoint,
        "ramdisk_created": created,
    }


if __name__ == "__main__":
    run(url=sys.argv[1] if len(sys.argv) > 1 else "")
