#!/usr/bin/env python3
"""Inventory the current user's ~/.ssh directory.

Lists public keys, private keys, and authorized_keys entries, showing the
full content of each key. Also warns when the directory or private key files
have unsafe permissions.

Run directly:
    python3 modules/post/loot/get_ssh_keys.py

Run via framework:
    python3 9bites_framework.py run post/loot/get_ssh_keys

Call from a module:
    from ninebites import run_module
    keys = run_module("post/loot/get_ssh_keys")
"""

import base64
import binascii
import hashlib
import os
import pwd
import re
import sys

sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 "..", "..", "..", "lib"),
)
sys.dont_write_bytecode = True

from ninebites import log_info, log_warning, module_output

NAME = "get_ssh_keys"
DESCRIPTION = (
    "Inventory ~/.ssh: public keys with SHA256 fingerprints, private keys "
    "with format/encryption and full key material, authorized_keys, and "
    "unsafe permissions."
)
AUTHOR = "Frederick Kaludis (@Coiffeur0x90)"

SSH_DIR_NAME = ".ssh"
_KEY_TYPE_RE = re.compile(r"(ssh|ecdsa|sk)-[A-Za-z0-9@.\-]+")
_OPENSSH_MAGIC = b"openssh-key-v1\x00"


def _key_blob_info(token):
    """If *token* is a base64 public-key blob, return (type, fingerprint)."""
    try:
        blob = base64.b64decode(token, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(blob) < 4:
        return None
    length = int.from_bytes(blob[:4], "big")
    if not 0 < length <= 64 or len(blob) < 4 + length:
        return None
    key_type = blob[4:4 + length].decode(errors="replace")
    if not _KEY_TYPE_RE.fullmatch(key_type):
        return None
    digest = base64.b64encode(hashlib.sha256(blob).digest())
    return key_type, "SHA256:" + digest.rstrip(b"=").decode()


def _parse_pubkey_line(line):
    """Parse '[options] type base64 [comment]' into a record, or None."""
    tokens = line.split()
    for index, token in enumerate(tokens):
        info = _key_blob_info(token)
        if info is None:
            continue
        key_type, fingerprint = info
        return {
            "type": key_type,
            "fingerprint": fingerprint,
            "key": token,
            "comment": " ".join(tokens[index + 1:]) or None,
            "options": bool(tokens) and tokens[0] != key_type,
        }
    return None


def _private_key_info(path):
    """Return {'format', 'encrypted', 'cipher'} for a private key, or None.

    Only the header block is read; key material never leaves this function.
    """
    try:
        with open(path, "rb") as f:
            head = f.read(8192)
    except OSError:
        return None
    text = head.decode(errors="replace")
    if "-----BEGIN OPENSSH PRIVATE KEY-----" in text:
        body = "".join(
            line for line in text.splitlines() if not line.startswith("-----")
        )
        encrypted = None
        cipher = None
        try:
            blob = base64.b64decode(body)
            if blob.startswith(_OPENSSH_MAGIC):
                offset = len(_OPENSSH_MAGIC)
                length = int.from_bytes(blob[offset:offset + 4], "big")
                cipher = blob[offset + 4:offset + 4 + length].decode(
                    errors="replace"
                )
                encrypted = cipher != "none"
        except (binascii.Error, ValueError, IndexError):
            pass
        return {
            "format": "openssh",
            "encrypted": encrypted,
            "cipher": cipher if encrypted else None,
        }
    m = re.search(r"-----BEGIN ([A-Z0-9 ]+) PRIVATE KEY-----", text)
    if m:
        header_block = text.split("-----END")[0]
        encrypted = "ENCRYPTED" in header_block
        return {
            "format": m.group(1).lower().replace(" ", "_"),
            "encrypted": encrypted,
            "cipher": None,
        }
    return None


@module_output(NAME)
def run():
    try:
        home = pwd.getpwuid(os.getuid()).pw_dir
    except KeyError:
        home = os.path.expanduser("~")
    ssh_dir = os.path.join(home, SSH_DIR_NAME)

    result = {
        "ssh_dir": ssh_dir,
        "public_keys": [],
        "private_keys": [],
        "authorized_keys": None,
        "other_files": [],
        "permission_warnings": [],
    }

    if not os.path.isdir(ssh_dir):
        result["note"] = f"no {ssh_dir} directory"
        log_info(f"SSH: no {ssh_dir} directory")
        return result

    dir_mode = os.stat(ssh_dir).st_mode & 0o777
    if dir_mode & 0o022:
        result["permission_warnings"].append(
            f"{ssh_dir} is group/world-writable (mode {oct(dir_mode)})"
        )

    for name in sorted(os.listdir(ssh_dir)):
        path = os.path.join(ssh_dir, name)
        if os.path.islink(path) or not os.path.isfile(path):
            result["other_files"].append(
                name + ("/" if os.path.isdir(path) else ""))
            continue

        if name == "authorized_keys":
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    content = f.read()
            except OSError as e:
                result["authorized_keys"] = {"path": path, "error": str(e)}
                continue
            lines = content.splitlines()
            keys = []
            for line in lines:
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                info = _parse_pubkey_line(stripped)
                if info:
                    keys.append(info)
            result["authorized_keys"] = {
                "path": path,
                "count": len(keys),
                "keys": keys,
                "raw": content.strip(),
            }
            continue

        if name.endswith(".pub"):
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    content = f.read()
            except OSError:
                continue
            lines = [ln.strip() for ln in content.splitlines() if ln.strip()]
            info = _parse_pubkey_line(lines[0]) if lines else None
            if info:
                info["path"] = path
                info["raw"] = content.strip()
                result["public_keys"].append(info)
            continue

        private = _private_key_info(path)
        if private is not None:
            private["path"] = path
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    private["raw"] = f.read().strip()
            except OSError:
                private["raw"] = None
            result["private_keys"].append(private)
            try:
                mode = os.stat(path).st_mode & 0o777
                if mode & 0o077:
                    result["permission_warnings"].append(
                        f"{path} is group/world-accessible (mode {oct(mode)})"
                    )
            except OSError:
                pass
            continue

        result["other_files"].append(name)

    log_info(f"SSH directory: {ssh_dir}")
    for key in result["public_keys"]:
        comment = f" ({key['comment']})" if key["comment"] else ""
        print(
            f"    public {os.path.basename(key['path'])} "
            f"{key['type']} {key['fingerprint']} {key['key']}{comment}"
        )
        for raw_line in key["raw"].splitlines():
            print(f"        {raw_line}")
    for key in result["private_keys"]:
        if key["encrypted"] is True:
            state = "encrypted" + \
                (f" ({key['cipher']})" if key["cipher"] else "")
        elif key["encrypted"] is False:
            state = "unencrypted"
        else:
            state = "encryption unknown"
        print(
            f"    private {os.path.basename(key['path'])} "
            f"format={key['format']} {state}"
        )
        if key.get("raw"):
            for raw_line in key["raw"].splitlines():
                print(f"        {raw_line}")
    authorized = result["authorized_keys"]
    if authorized:
        if "error" in authorized:
            print(f"    authorized_keys: unreadable ({authorized['error']})")
        else:
            print(f"    authorized_keys: {authorized['count']} key(s)")
            for key in authorized["keys"]:
                comment = f" ({key['comment']})" if key["comment"] else ""
                options = " [options]" if key["options"] else ""
                print(
                    f"        {key['type']} {key['fingerprint']} {key['key']}"
                    f"{comment}{options}"
                )
            for raw_line in authorized["raw"].splitlines():
                print(f"        {raw_line}")
    if result["other_files"]:
        print(f"    other files: {', '.join(result['other_files'])}")
    for warning in result["permission_warnings"]:
        log_warning(f"SSH permissions: {warning}")

    return result


if __name__ == "__main__":
    run()
