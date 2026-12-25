"""Loopback IPC discovery (`rigmesh.ipc.v1`) and token validation with symlink refusal."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

IPC_SCHEMA = "rigmesh.ipc.v1"
IPC_HOST = "127.0.0.1"
INFO_FILE = "ipc.json"
TOKEN_FILE = "ipc-token"
TOKEN_PATTERN = re.compile(r"^[0-9a-f]{64}$")


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def validate_token_filename(name: Any) -> bool:
    if not isinstance(name, str) or not name:
        return False
    if name in {".", ".."}:
        return False
    if "/" in name or "\\" in name or ":" in name or "\x00" in name:
        return False
    return os.path.basename(name) == name


def validate_ipc_info(data: Any) -> dict[str, Any]:
    """Validate a decoded `rigmesh.ipc.v1` object; raise ValueError on any violation."""
    if not isinstance(data, dict):
        raise ValueError("ipc info must be a JSON object")
    if data.get("schema") != IPC_SCHEMA:
        raise ValueError("schema must equal rigmesh.ipc.v1")
    if data.get("host") != IPC_HOST:
        raise ValueError("host must be literal IPv4 loopback 127.0.0.1")
    port = data.get("port")
    if not _is_strict_int(port) or port < 1 or port > 65535:
        raise ValueError("port must be an integer between 1 and 65535")
    pid = data.get("pid")
    if not _is_strict_int(pid) or pid < 1:
        raise ValueError("pid must be a positive integer")
    token_file = data.get("token_file")
    if not validate_token_filename(token_file):
        raise ValueError("token_file must be a bare filename without path traversal")
    return {
        "schema": IPC_SCHEMA,
        "host": IPC_HOST,
        "port": port,
        "pid": pid,
        "php_version": data["php_version"] if isinstance(data.get("php_version"), str) else "",
        "started_unix": data["started_unix"] if _is_strict_int(data.get("started_unix")) else 0,
        "token_file": token_file,
    }


def validate_ipc_token(token: Any) -> str:
    """Validate that token is strictly 64 lowercase hexadecimal characters."""
    if not isinstance(token, str) or TOKEN_PATTERN.fullmatch(token) is None:
        raise ValueError("token must be exactly 64 lowercase hex characters")
    return token


def _read_regular_file_no_symlink(path: Path) -> str:
    if os.path.islink(path):
        raise ValueError(f"Refusing symlink IPC file: {path.name}")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(path), flags)
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            return fh.read()
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def read_ipc_info(state_dir: str | os.PathLike[str]) -> dict[str, Any]:
    """Read and validate `<state_dir>/ipc.json`, refusing symlinks."""
    base = Path(state_dir)
    if os.path.islink(base):
        raise ValueError("Refusing symlink IPC state directory")
    info_path = base / INFO_FILE
    raw = _read_regular_file_no_symlink(info_path)
    try:
        decoded = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError("Malformed ipc.json") from exc
    return validate_ipc_info(decoded)


def read_ipc_token(state_dir: str | os.PathLike[str], token_file: str = TOKEN_FILE) -> str:
    """Read and validate `<state_dir>/<token_file>`, refusing symlinks and traversal."""
    if not validate_token_filename(token_file):
        raise ValueError("token_file must be a bare filename without path traversal")
    base = Path(state_dir)
    if os.path.islink(base):
        raise ValueError("Refusing symlink IPC state directory")
    token_path = base / token_file
    raw = _read_regular_file_no_symlink(token_path).strip()
    return validate_ipc_token(raw)
