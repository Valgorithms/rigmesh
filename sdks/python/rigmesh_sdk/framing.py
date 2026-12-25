"""RM01 binary wire framing codec matching Rigmesh FrameCodec."""
from __future__ import annotations

import json
import struct
from dataclasses import dataclass
from typing import Any

MAGIC = b"RM01"
PREFIX_BYTES = 12
DEFAULT_MAX_HEADER_BYTES = 262_144
DEFAULT_MAX_PAYLOAD_BYTES = 16_777_216


class FramingError(ValueError):
    """Raised when an RM01 frame violates magic, length, or JSON rules."""


@dataclass(frozen=True, slots=True)
class Frame:
    header: dict[str, Any] | list[Any]
    payload: bytes = b""


def encode_frame(
    header: dict[str, Any] | list[Any],
    payload: bytes = b"",
    max_header_bytes: int = DEFAULT_MAX_HEADER_BYTES,
    max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES,
) -> bytes:
    """Encode header and raw payload into RM01 wire bytes (matching PHP FrameCodec)."""
    if max_header_bytes <= 0 or max_payload_bytes < 0:
        raise FramingError("Invalid frame size limits.")
    if not isinstance(header, (dict, list)):
        raise FramingError("Frame header must decode to an object/array.")
    # ensure_ascii=True emits lowercase \uXXXX escapes and leaves '/' unescaped, matching PHP json_encode.
    header_raw = json.dumps(header, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    if len(header_raw) > max_header_bytes:
        raise FramingError(f"Header exceeds max size ({len(header_raw)} > {max_header_bytes}).")
    if len(payload) > max_payload_bytes:
        raise FramingError(f"Payload exceeds max size ({len(payload)} > {max_payload_bytes}).")
    return MAGIC + struct.pack(">II", len(header_raw), len(payload)) + header_raw + payload


def drain_frames(
    buffer: bytearray,
    max_header_bytes: int = DEFAULT_MAX_HEADER_BYTES,
    max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES,
) -> list[Frame]:
    """Extract all complete frames from a mutable bytearray, retaining any trailing partial bytes."""
    frames: list[Frame] = []
    offset = 0
    total = len(buffer)

    while total - offset >= PREFIX_BYTES:
        if bytes(buffer[offset : offset + 4]) != MAGIC:
            raise FramingError("Invalid frame magic.")
        header_len, payload_len = struct.unpack(">II", buffer[offset + 4 : offset + 12])
        if header_len <= 0 or header_len > max_header_bytes:
            raise FramingError(f"Frame header length out of bounds: {header_len}.")
        if payload_len > max_payload_bytes:
            raise FramingError(f"Frame payload length out of bounds: {payload_len}.")

        frame_size = PREFIX_BYTES + header_len + payload_len
        if total - offset < frame_size:
            break

        header_raw = bytes(buffer[offset + PREFIX_BYTES : offset + PREFIX_BYTES + header_len])
        payload = bytes(buffer[offset + PREFIX_BYTES + header_len : offset + frame_size])

        try:
            decoded = json.loads(header_raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise FramingError("Malformed JSON frame header.") from exc

        if not isinstance(decoded, (dict, list)):
            raise FramingError("Frame header must decode to an object/array.")

        frames.append(Frame(header=decoded, payload=payload))
        offset += frame_size

    if offset > 0:
        del buffer[:offset]

    return frames


def decode_single(
    data: bytes,
    max_header_bytes: int = DEFAULT_MAX_HEADER_BYTES,
    max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES,
) -> Frame:
    """Decode exactly one complete RM01 frame with no trailing bytes."""
    buf = bytearray(data)
    frames = drain_frames(buf, max_header_bytes=max_header_bytes, max_payload_bytes=max_payload_bytes)
    if len(frames) != 1 or len(buf) != 0:
        raise FramingError("Expected exactly one complete frame.")
    return frames[0]
