"""Canonical zero-dependency Python SDK for Rigmesh."""
from .client import RigmeshClient
from .framing import (
    DEFAULT_MAX_HEADER_BYTES,
    DEFAULT_MAX_PAYLOAD_BYTES,
    Frame,
    FramingError,
    MAGIC,
    PREFIX_BYTES,
    decode_single,
    drain_frames,
    encode_frame,
)
from .ipc import (
    INFO_FILE,
    IPC_HOST,
    IPC_SCHEMA,
    TOKEN_FILE,
    read_ipc_info,
    read_ipc_token,
    validate_ipc_info,
    validate_ipc_token,
)

__all__ = [
    "DEFAULT_MAX_HEADER_BYTES",
    "DEFAULT_MAX_PAYLOAD_BYTES",
    "Frame",
    "FramingError",
    "INFO_FILE",
    "IPC_HOST",
    "IPC_SCHEMA",
    "MAGIC",
    "PREFIX_BYTES",
    "RigmeshClient",
    "TOKEN_FILE",
    "decode_single",
    "drain_frames",
    "encode_frame",
    "read_ipc_info",
    "read_ipc_token",
    "validate_ipc_info",
    "validate_ipc_token",
]
