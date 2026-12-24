"""Zero-dependency Python client for a local rigmesh Node RM01 loopback IPC server.

Applications such as stream-avatar call request()/run_with_fallback() without implementing
networking, discovery, security, or placement logic themselves.
"""
from __future__ import annotations

import json
import socket
import struct
from dataclasses import dataclass
from typing import Any, Callable

MAGIC = b"RM01"
PREFIX_BYTES = 12


@dataclass(frozen=True, slots=True)
class IpcFrame:
    header: dict[str, Any]
    payload: bytes = b""


class RigmeshClient:
    """Short-lived synchronous loopback IPC client speaking RM01 frames."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0, token: str = "", timeout: float = 2.0) -> None:
        self.host = host
        self.port = port
        self.token = token
        self.timeout = timeout

    def request(self, op: str, params: dict[str, Any] | None = None, payload: bytes = b"") -> IpcFrame:
        if self.port <= 0:
            raise ConnectionError("rigmesh IPC port is not configured.")
        if not self.token:
            raise PermissionError("rigmesh IPC auth token is required.")

        header: dict[str, Any] = {"op": op, "token": self.token}
        if params:
            header.update(params)

        header_raw = json.dumps(header, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        wire = MAGIC + struct.pack(">II", len(header_raw), len(payload)) + header_raw + payload

        with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
            sock.settimeout(self.timeout)
            sock.sendall(wire)
            prefix = self._recv_exact(sock, PREFIX_BYTES)
            if prefix[:4] != MAGIC:
                raise ValueError("Invalid RM01 frame magic from rigmesh IPC server.")
            header_len, payload_len = struct.unpack(">II", prefix[4:12])
            if header_len <= 0 or header_len > 262_144 or payload_len > 16_777_216:
                raise ValueError("RM01 frame size out of bounds.")
            reply_header_raw = self._recv_exact(sock, header_len)
            reply_payload = self._recv_exact(sock, payload_len) if payload_len else b""

        reply_header = json.loads(reply_header_raw.decode("utf-8"))
        if not isinstance(reply_header, dict):
            raise ValueError("RM01 reply header must be a JSON object.")
        if "error" in reply_header:
            raise RuntimeError(str(reply_header["error"]))
        return IpcFrame(header=reply_header, payload=reply_payload)

    def status(self) -> dict[str, Any]:
        return self.request("status").header

    def inventory(self) -> dict[str, Any]:
        return self.request("inventory").header

    def doctor(self) -> dict[str, Any]:
        return self.request("doctor").header

    def run_with_fallback(
        self,
        workload_id: str,
        payload: bytes,
        local_fallback: Callable[[bytes], bytes],
    ) -> tuple[bytes, str]:
        """Try running workload via rigmesh IPC; fall back locally on any error or timeout.

        Returns (result_bytes, executed_on) where executed_on is 'rigmesh' or 'local-fallback'.
        """
        try:
            reply = self.request("run", {"workload_id": workload_id}, payload)
            return reply.payload, str(reply.header.get("executed_on", "rigmesh"))
        except (OSError, ValueError, RuntimeError, PermissionError):
            return local_fallback(payload), "local-fallback"

    @staticmethod
    def _recv_exact(sock: socket.socket, count: int) -> bytes:
        buf = bytearray()
        while len(buf) < count:
            chunk = sock.recv(count - len(buf))
            if not chunk:
                raise ConnectionError("rigmesh IPC server closed connection early.")
            buf.extend(chunk)
        return bytes(buf)


__all__ = ["IpcFrame", "MAGIC", "PREFIX_BYTES", "RigmeshClient"]
