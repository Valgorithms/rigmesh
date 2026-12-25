"""Zero-dependency loopback RM01 IPC client with persistent keep-alive and full op helpers."""
from __future__ import annotations

import os
import socket
import threading
import time
from pathlib import Path
from typing import Any, Callable

from .framing import (
    DEFAULT_MAX_HEADER_BYTES,
    DEFAULT_MAX_PAYLOAD_BYTES,
    Frame,
    FramingError,
    MAGIC,
    PREFIX_BYTES,
    decode_single,
    encode_frame,
)
from .ipc import IPC_HOST, read_ipc_info, read_ipc_token, validate_ipc_token


class RigmeshClient:
    """Thread-safe synchronous loopback-only RM01 client for local Rigmesh nodes."""

    def __init__(
        self,
        host: str = IPC_HOST,
        port: int = 0,
        token: str = "",
        timeout: float = 2.0,
        persistent: bool = True,
    ) -> None:
        if host != IPC_HOST:
            raise ValueError("host must be literal IPv4 loopback 127.0.0.1")
        self.host = host
        self.port = port
        self.token = token
        self.timeout = timeout
        self.persistent = persistent
        self.connects = 0
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None

    def __enter__(self) -> RigmeshClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        """Close the persistent IPC socket if open (safe to call repeatedly)."""
        with self._lock:
            self._close_socket_locked()

    def _close_socket_locked(self) -> None:
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def _open_socket_locked(self, timeout: float | None = None) -> socket.socket:
        effective = self.timeout if timeout is None else timeout
        sock = socket.create_connection((self.host, self.port), timeout=effective)
        sock.settimeout(effective)
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        self.connects += 1
        return sock

    @classmethod
    def from_state_dir(
        cls,
        state_dir: str | Path,
        timeout: float = 2.0,
        persistent: bool = True,
    ) -> RigmeshClient:
        info = read_ipc_info(state_dir)
        token = read_ipc_token(state_dir, info["token_file"])
        return cls(
            host=info["host"],
            port=info["port"],
            token=token,
            timeout=timeout,
            persistent=persistent,
        )

    @classmethod
    def from_env_or_state_dir(
        cls,
        state_dir: str | os.PathLike[str] | None = None,
        timeout: float = 2.0,
        persistent: bool = True,
    ) -> RigmeshClient:
        """Discover IPC endpoint from explicit state_dir, RIGMESH_STATE_DIR, or RIGMESH_IPC_PORT/TOKEN."""
        resolved_dir = state_dir if state_dir is not None else os.environ.get("RIGMESH_STATE_DIR")
        if resolved_dir:
            return cls.from_state_dir(Path(resolved_dir), timeout=timeout, persistent=persistent)

        port_raw = os.environ.get("RIGMESH_IPC_PORT", "").strip()
        if not port_raw or not port_raw.isdigit():
            raise ValueError("RIGMESH_STATE_DIR or valid integer RIGMESH_IPC_PORT is required.")
        port = int(port_raw)
        if port < 1 or port > 65535:
            raise ValueError("RIGMESH_IPC_PORT must be between 1 and 65535.")

        token = os.environ.get("RIGMESH_IPC_TOKEN", "").strip()
        if not token:
            raise PermissionError("RIGMESH_IPC_TOKEN is required when state_dir is not set.")

        return cls(host=IPC_HOST, port=port, token=token, timeout=timeout, persistent=persistent)

    def send_request(self, op: str, params: dict[str, Any] | None = None, payload: bytes = b"") -> Frame:
        if not isinstance(self.port, int) or isinstance(self.port, bool) or self.port < 1 or self.port > 65535:
            raise ConnectionError("rigmesh IPC port is not configured.")
        if not self.token:
            raise PermissionError("rigmesh IPC auth token is required.")

        header: dict[str, Any] = {"op": op, "token": self.token}
        if self.persistent and op != "shutdown":
            header["keep_alive"] = True
        if params:
            header.update(params)

        wire = encode_frame(header, payload)
        deadline = time.monotonic() + max(0.0, float(self.timeout))
        remaining = max(0.0, deadline - time.monotonic())
        if not self._lock.acquire(timeout=remaining):
            raise TimeoutError(f"rigmesh IPC lock timed out after {self.timeout:.3f}s waiting for op '{op}'.")
        try:
            reply = self._exchange_locked(wire, deadline=deadline)
        finally:
            self._lock.release()

        if not isinstance(reply.header, dict):
            raise FramingError("RM01 reply header must be a JSON object.")
        if "error" in reply.header:
            raise RuntimeError(str(reply.header["error"]))
        return reply

    def request(self, op: str, params: dict[str, Any] | None = None, payload: bytes = b"") -> Frame:
        """Alias for send_request() returning the decoded RM01 Frame."""
        return self.send_request(op, params, payload)

    def _exchange_locked(self, wire: bytes, deadline: float | None = None) -> Frame:
        def _remaining() -> float:
            if deadline is None:
                return self.timeout
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("rigmesh IPC request timed out.")
            return left

        if not self.persistent:
            self._close_socket_locked()
            rem = _remaining()
            sock = self._open_socket_locked(timeout=_remaining())
            try:
                return self._round_trip(sock, wire, deadline=deadline)
            finally:
                try:
                    sock.close()
                except OSError:
                    pass

        for attempt in range(2):
            reused = self._sock is not None
            sock = self._sock
            if sock is None:
                sock = self._open_socket_locked(timeout=_remaining())
                self._sock = sock

            try:
                return self._round_trip(sock, wire, deadline=deadline)
            except FramingError:
                self._close_socket_locked()
                raise
            except TimeoutError:
                self._close_socket_locked()
                raise
            except OSError:
                self._close_socket_locked()
                if reused and attempt == 0:
                    continue
                raise

        raise ConnectionError("rigmesh IPC request failed after reconnect attempt.")

    def _round_trip(self, sock: socket.socket, wire: bytes, deadline: float | None = None) -> Frame:
        if deadline is not None:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("rigmesh IPC request timed out.")
            sock.settimeout(left)
        sock.sendall(wire)
        prefix = self._recv_exact(sock, PREFIX_BYTES, deadline=deadline)
        if len(prefix) != PREFIX_BYTES:
            raise FramingError("Expected exactly one complete frame.")
        if prefix[:4] != MAGIC:
            raise FramingError("Invalid frame magic.")
        header_len = int.from_bytes(prefix[4:8], "big")
        payload_len = int.from_bytes(prefix[8:12], "big")
        if header_len <= 0 or header_len > DEFAULT_MAX_HEADER_BYTES:
            raise FramingError(f"Frame header length out of bounds: {header_len}.")
        if payload_len > DEFAULT_MAX_PAYLOAD_BYTES:
            raise FramingError(f"Frame payload length out of bounds: {payload_len}.")
        body = self._recv_exact(sock, header_len + payload_len, deadline=deadline)
        return decode_single(prefix + body)

    # Core helpers
    def status(self) -> dict[str, Any]:
        return dict(self.send_request("status").header)  # type: ignore[arg-type]

    def inventory(self) -> dict[str, Any]:
        return dict(self.send_request("inventory").header)  # type: ignore[arg-type]

    def metrics(self) -> dict[str, Any]:
        return dict(self.send_request("metrics").header)  # type: ignore[arg-type]

    def doctor(self) -> dict[str, Any]:
        return dict(self.send_request("doctor").header)  # type: ignore[arg-type]

    def capabilities(self) -> dict[str, Any]:
        return dict(self.send_request("capabilities").header)  # type: ignore[arg-type]

    def run(self, workload_id: str, payload: bytes = b"") -> Frame:
        return self.send_request("run", {"workload_id": workload_id}, payload)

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
            reply = self.run(workload_id, payload)
            header = reply.header if isinstance(reply.header, dict) else {}
            return reply.payload, str(header.get("executed_on", "rigmesh"))
        except (OSError, ValueError, RuntimeError, PermissionError):
            return local_fallback(payload), "local-fallback"

    def delegate(
        self,
        workload_id: str,
        payload: bytes,
        capability_requirement: dict[str, Any] | None = None,
        prefer_higher_score: bool = False,
        local_fallback: Callable[[bytes], bytes] | None = None,
    ) -> tuple[bytes, dict[str, Any]]:
        """Delegate a capability-constrained workload to a capable rigmesh peer.

        Only runs local_fallback if explicitly supplied AND allow_degraded_local_fallback
        is enabled on capability_requirement (never masks a hard capability miss).
        """
        params: dict[str, Any] = {
            "workload_id": workload_id,
            "prefer_higher_score": prefer_higher_score,
        }
        if capability_requirement is not None:
            params["capability_requirement"] = capability_requirement
        allow_degraded = bool((capability_requirement or {}).get("allow_degraded_local_fallback", False))
        try:
            reply = self.send_request("delegate", params, payload)
            return reply.payload, dict(reply.header)  # type: ignore[arg-type]
        except (OSError, ValueError, RuntimeError, PermissionError) as exc:
            if local_fallback is not None and allow_degraded:
                return local_fallback(payload), {
                    "ok": True,
                    "executed_on": "degraded-local-fallback",
                    "error": str(exc),
                }
            raise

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

    # storage-* helpers
    def storage_shares(self) -> dict[str, Any]:
        return dict(self.send_request("storage-shares").header)  # type: ignore[arg-type]

    def storage_list(self, share_id: str, path: str = "") -> dict[str, Any]:
        return dict(self.send_request("storage-list", {"share_id": share_id, "path": path}).header)  # type: ignore[arg-type]

    def storage_stat(self, share_id: str, path: str, include_hash: bool = False) -> dict[str, Any]:
        return dict(self.send_request("storage-stat", {"share_id": share_id, "path": path, "include_hash": include_hash}).header)  # type: ignore[arg-type]

    def storage_read(self, share_id: str, path: str, offset: int = 0, length: int = 1_048_576) -> Frame:
        return self.send_request("storage-read", {"share_id": share_id, "path": path, "offset": offset, "length": length})

    def storage_write(self, share_id: str, path: str, data: bytes) -> dict[str, Any]:
        return dict(self.send_request("storage-write", {"share_id": share_id, "path": path}, data).header)  # type: ignore[arg-type]

    def storage_delete(self, share_id: str, path: str, recursive: bool = False) -> dict[str, Any]:
        return dict(self.send_request("storage-delete", {"share_id": share_id, "path": path, "recursive": recursive}).header)  # type: ignore[arg-type]

    def storage_pool(self) -> dict[str, Any]:
        return dict(self.send_request("storage-pool").header)  # type: ignore[arg-type]

    def storage_pool_put(self, key: str, data: bytes) -> dict[str, Any]:
        return dict(self.send_request("storage-pool-put", {"key": key}, data).header)  # type: ignore[arg-type]

    def storage_pool_get(self, key: str) -> Frame:
        return self.send_request("storage-pool-get", {"key": key})

    # ram-* helpers
    def ram_pool(self) -> dict[str, Any]:
        return dict(self.send_request("ram-pool").header)  # type: ignore[arg-type]

    def ram_region_create(self, region_id: str, size_bytes: int) -> dict[str, Any]:
        return dict(self.send_request("ram-region-create", {"region_id": region_id, "size_bytes": size_bytes}).header)  # type: ignore[arg-type]

    def ram_write(self, region_id: str, offset: int, data: bytes) -> dict[str, Any]:
        return dict(self.send_request("ram-write", {"region_id": region_id, "offset": offset}, data).header)  # type: ignore[arg-type]

    def ram_read(self, region_id: str, offset: int, length: int) -> Frame:
        return self.send_request("ram-read", {"region_id": region_id, "offset": offset, "length": length})

    def ram_region_destroy(self, region_id: str) -> dict[str, Any]:
        return dict(self.send_request("ram-region-destroy", {"region_id": region_id}).header)  # type: ignore[arg-type]

    # guest-* helpers
    def guest_invite(
        self,
        scopes: list[str] | None = None,
        allowed_applications: list[str] | None = None,
        ttl_seconds: int = 3600,
        idle_timeout_seconds: int = 900,
        max_bitrate_kbps: int = 25000,
        wan_allowed: bool = False,
        trust_tier: str = "time_boxed_guest",
    ) -> dict[str, Any]:
        params: dict[str, Any] = {
            "trust_tier": trust_tier,
            "ttl_seconds": ttl_seconds,
            "idle_timeout_seconds": idle_timeout_seconds,
            "max_bitrate_kbps": max_bitrate_kbps,
            "wan_allowed": wan_allowed,
        }
        if scopes is not None:
            params["scopes"] = scopes
        if allowed_applications is not None:
            params["allowed_applications"] = allowed_applications
        return dict(self.send_request("guest-invite", params).header)  # type: ignore[arg-type]

    def guest_list(self) -> dict[str, Any]:
        return dict(self.send_request("guest-list").header)  # type: ignore[arg-type]

    def guest_kick(self, session_id: str | None = None, all_guests: bool = False) -> dict[str, Any]:
        params: dict[str, Any] = {"all": all_guests}
        if session_id is not None:
            params["session_id"] = session_id
        return dict(self.send_request("guest-kick", params).header)  # type: ignore[arg-type]

    # peripherals-* helpers
    def peripherals_status(self) -> dict[str, Any]:
        return dict(self.send_request("peripherals-status").header)  # type: ignore[arg-type]

    def peripherals_focus(self, target_peer_id: str | None = None, edge: str | None = None) -> dict[str, Any]:
        params: dict[str, Any] = {}
        if target_peer_id is not None:
            params["target_peer_id"] = target_peer_id
        if edge is not None:
            params["edge"] = edge
        return dict(self.send_request("peripherals-focus", params).header)  # type: ignore[arg-type]

    def peripherals_send(
        self,
        event: dict[str, Any],
        peer_id: str = "local-ipc",
        application_id: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"event": event, "peer_id": peer_id}
        if application_id is not None:
            params["application_id"] = application_id
        return dict(self.send_request("peripherals-send", params).header)  # type: ignore[arg-type]

    def peripherals_release_all(self) -> dict[str, Any]:
        return dict(self.send_request("peripherals-release-all").header)  # type: ignore[arg-type]

    # stream-* helpers
    def stream_status(self) -> dict[str, Any]:
        return dict(self.send_request("stream-status").header)  # type: ignore[arg-type]

    def stream_open(
        self,
        application_id: str,
        profile: dict[str, Any] | None = None,
        peer_id: str = "local-ipc",
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"application_id": application_id, "peer_id": peer_id}
        if profile is not None:
            params["profile"] = profile
        return dict(self.send_request("stream-open", params).header)  # type: ignore[arg-type]

    def stream_feedback(self, feedback: dict[str, Any]) -> dict[str, Any]:
        return dict(self.send_request("stream-feedback", {"feedback": feedback}).header)  # type: ignore[arg-type]

    def stream_request_idr(self, session_id: str) -> dict[str, Any]:
        return dict(self.send_request("stream-request-idr", {"session_id": session_id}).header)  # type: ignore[arg-type]

    def stream_close(self, session_id: str) -> dict[str, Any]:
        return dict(self.send_request("stream-close", {"session_id": session_id}).header)  # type: ignore[arg-type]

    # audio-* helpers
    def audio_devices(self) -> dict[str, Any]:
        return dict(self.send_request("audio-devices").header)  # type: ignore[arg-type]

    def audio_state(self) -> dict[str, Any]:
        return dict(self.send_request("audio-state").header)  # type: ignore[arg-type]

    def audio_meters(self) -> dict[str, Any]:
        return dict(self.send_request("audio-meters").header)  # type: ignore[arg-type]

    def audio_strip_set(self, strip_id: str, **fields: Any) -> dict[str, Any]:
        return dict(self.send_request("audio-strip-set", {"strip_id": strip_id, "updates": dict(fields)}).header)  # type: ignore[arg-type]

    def audio_bus_set(self, bus_id: str, **fields: Any) -> dict[str, Any]:
        return dict(self.send_request("audio-bus-set", {"bus_id": bus_id, "updates": dict(fields)}).header)  # type: ignore[arg-type]

    def audio_route_set(
        self,
        strip_id: str,
        bus_id: str,
        enabled: bool,
        send_gain_db: float = 0.0,
        pre_fader: bool = False,
    ) -> dict[str, Any]:
        return dict(
            self.send_request(
                "audio-route-set",
                {
                    "strip_id": strip_id,
                    "bus_id": bus_id,
                    "enabled": enabled,
                    "send_gain_db": send_gain_db,
                    "pre_fader": pre_fader,
                },
            ).header  # type: ignore[arg-type]
        )

    def audio_mix_minus(self, bus_id: str, exclude_strip_id: str | None = None) -> dict[str, Any]:
        return dict(
            self.send_request(
                "audio-mix-minus",
                {"bus_id": bus_id, "exclude_strip_id": exclude_strip_id},
            ).header  # type: ignore[arg-type]
        )

    def audio_scene_load(self, scene: str) -> dict[str, Any]:
        return dict(self.send_request("audio-scene-load", {"scene": scene}).header)  # type: ignore[arg-type]

    def audio_read(
        self,
        device_id: str,
        frame_count: int | None = None,
        sample_rate_hz: int = 48_000,
        channels: int = 2,
        *,
        frames: int | None = None,
    ) -> Frame:
        if frame_count is not None and frames is not None and frame_count != frames:
            raise ValueError("Pass either frame_count or frames, not conflicting values.")
        raw_count = frame_count if frame_count is not None else (frames if frames is not None else 480)
        if isinstance(raw_count, bool) or not isinstance(raw_count, int):
            raise ValueError("frame_count must be an integer.")
        clamped = max(1, min(16_384, raw_count))
        return self.send_request(
            "audio-read",
            {
                "device_id": device_id,
                "frame_count": clamped,
                "sample_rate_hz": sample_rate_hz,
                "channels": channels,
            },
        )

    def audio_write(
        self,
        device_id: str,
        pcm_bytes: bytes,
        sample_rate_hz: int = 48_000,
        channels: int = 2,
    ) -> dict[str, Any]:
        return dict(
            self.send_request(
                "audio-write",
                {
                    "device_id": device_id,
                    "sample_rate_hz": sample_rate_hz,
                    "channels": channels,
                },
                pcm_bytes,
            ).header  # type: ignore[arg-type]
        )

    def audio_panic_mute(self) -> dict[str, Any]:
        return dict(self.send_request("audio-panic-mute").header)  # type: ignore[arg-type]

    @staticmethod
    def validate_token(token: str) -> str:
        return validate_ipc_token(token)

    @staticmethod
    def _recv_exact(sock: socket.socket, count: int, deadline: float | None = None) -> bytes:
        buf = bytearray()
        while len(buf) < count:
            if deadline is not None:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TimeoutError("rigmesh IPC request timed out.")
                sock.settimeout(left)
            chunk = sock.recv(count - len(buf))
            if not chunk:
                raise ConnectionError("rigmesh IPC server closed connection early.")
            buf.extend(chunk)
        return bytes(buf)
