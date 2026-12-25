"""Zero-dependency loopback RM01 IPC client with bsm.* and job.* helpers."""
from __future__ import annotations

import socket
from pathlib import Path
from typing import Any

from .framing import DEFAULT_MAX_HEADER_BYTES, DEFAULT_MAX_PAYLOAD_BYTES, Frame, FramingError, PREFIX_BYTES, decode_single, encode_frame
from .ipc import IPC_HOST, read_ipc_info, read_ipc_token, validate_ipc_token


class RigmeshClient:
    """Synchronous loopback-only RM01 client for local Rigmesh nodes."""

    def __init__(self, host: str = IPC_HOST, port: int = 0, token: str = "", timeout: float = 2.0) -> None:
        if host != IPC_HOST:
            raise ValueError("host must be literal IPv4 loopback 127.0.0.1")
        self.host = host
        self.port = port
        self.token = token
        self.timeout = timeout

    @classmethod
    def from_state_dir(cls, state_dir: str | Path, timeout: float = 2.0) -> RigmeshClient:
        info = read_ipc_info(state_dir)
        token = read_ipc_token(state_dir, info["token_file"])
        return cls(host=info["host"], port=info["port"], token=token, timeout=timeout)

    def send_request(self, op: str, params: dict[str, Any] | None = None, payload: bytes = b"") -> Frame:
        if not isinstance(self.port, int) or isinstance(self.port, bool) or self.port < 1 or self.port > 65535:
            raise ConnectionError("rigmesh IPC port is not configured.")
        if not self.token:
            raise PermissionError("rigmesh IPC auth token is required.")

        header: dict[str, Any] = {"op": op, "token": self.token}
        if params:
            header.update(params)

        wire = encode_frame(header, payload)
        with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
            sock.settimeout(self.timeout)
            sock.sendall(wire)
            prefix = self._recv_exact(sock, PREFIX_BYTES)
            if len(prefix) != PREFIX_BYTES:
                raise FramingError("Expected exactly one complete frame.")
            header_len = int.from_bytes(prefix[4:8], "big")
            payload_len = int.from_bytes(prefix[8:12], "big")
            if prefix[:4] != b"RM01":
                raise FramingError("Invalid frame magic.")
            if header_len <= 0 or header_len > DEFAULT_MAX_HEADER_BYTES:
                raise FramingError(f"Frame header length out of bounds: {header_len}.")
            if payload_len > DEFAULT_MAX_PAYLOAD_BYTES:
                raise FramingError(f"Frame payload length out of bounds: {payload_len}.")
            body = self._recv_exact(sock, header_len + payload_len)

        reply = decode_single(prefix + body)
        if not isinstance(reply.header, dict):
            raise FramingError("RM01 reply header must be a JSON object.")
        if "error" in reply.header:
            raise RuntimeError(str(reply.header["error"]))
        return reply

    # Core helpers
    def status(self) -> dict[str, Any]:
        return dict(self.send_request("status").header)  # type: ignore[arg-type]

    def inventory(self) -> dict[str, Any]:
        return dict(self.send_request("inventory").header)  # type: ignore[arg-type]

    def metrics(self) -> dict[str, Any]:
        return dict(self.send_request("metrics").header)  # type: ignore[arg-type]

    def capabilities(self) -> dict[str, Any]:
        return dict(self.send_request("capabilities").header)  # type: ignore[arg-type]

    # bsm.* helpers
    def bsm_call(self, sub_op: str, params: dict[str, Any] | None = None, payload: bytes = b"") -> Frame:
        op = sub_op if sub_op.startswith("bsm.") else f"bsm.{sub_op}"
        return self.send_request(op, params, payload)

    def bsm_status(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        return dict(self.bsm_call("bsm.status", params).header)  # type: ignore[arg-type]

    def bsm_start(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        return dict(self.bsm_call("bsm.start", params).header)  # type: ignore[arg-type]

    def bsm_stop(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        return dict(self.bsm_call("bsm.stop", params).header)  # type: ignore[arg-type]

    def bsm_logs(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        return dict(self.bsm_call("bsm.logs", params).header)  # type: ignore[arg-type]

    # job.* helpers
    def job_submit(
        self,
        workload_id: str,
        params: dict[str, Any] | None = None,
        *,
        job_id: str | None = None,
        timeout_seconds: int | None = None,
        heartbeat_timeout_seconds: int | None = None,
        initial_log: str | None = None,
    ) -> dict[str, Any]:
        req: dict[str, Any] = {"workload_id": workload_id}
        if params is not None:
            req["params"] = params
        if job_id is not None:
            req["job_id"] = job_id
        if timeout_seconds is not None:
            req["timeout_seconds"] = timeout_seconds
        if heartbeat_timeout_seconds is not None:
            req["heartbeat_timeout_seconds"] = heartbeat_timeout_seconds
        if initial_log is not None:
            req["initial_log"] = initial_log
        return dict(self.send_request("job.submit", req).header)  # type: ignore[arg-type]

    def job_status(
        self,
        job_id: str | None = None,
        *,
        state: str | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        req: dict[str, Any] = {}
        if job_id is not None:
            req["job_id"] = job_id
        if state is not None:
            req["state"] = state
        if limit is not None:
            req["limit"] = limit
        return dict(self.send_request("job.status", req).header)  # type: ignore[arg-type]

    def job_logs(self, job_id: str, limit: int = 200, offset: int = 0) -> dict[str, Any]:
        return dict(self.send_request("job.logs", {"job_id": job_id, "limit": limit, "offset": offset}).header)  # type: ignore[arg-type]

    def job_cancel(self, job_id: str, reason: str = "canceled") -> dict[str, Any]:
        return dict(self.send_request("job.cancel", {"job_id": job_id, "reason": reason}).header)  # type: ignore[arg-type]

    def job_artifacts(self, job_id: str) -> dict[str, Any]:
        return dict(self.send_request("job.artifacts", {"job_id": job_id}).header)  # type: ignore[arg-type]

    @staticmethod
    def validate_token(token: str) -> str:
        return validate_ipc_token(token)

    @staticmethod
    def _recv_exact(sock: socket.socket, count: int) -> bytes:
        buf = bytearray()
        while len(buf) < count:
            chunk = sock.recv(count - len(buf))
            if not chunk:
                raise ConnectionError("rigmesh IPC server closed connection early.")
            buf.extend(chunk)
        return bytes(buf)
