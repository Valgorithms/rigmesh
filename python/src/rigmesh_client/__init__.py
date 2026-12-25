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

    def storage_shares(self) -> dict[str, Any]:
        return self.request("storage-shares").header

    def storage_list(self, share_id: str, path: str = "") -> dict[str, Any]:
        return self.request("storage-list", {"share_id": share_id, "path": path}).header

    def storage_stat(self, share_id: str, path: str, include_hash: bool = False) -> dict[str, Any]:
        return self.request("storage-stat", {"share_id": share_id, "path": path, "include_hash": include_hash}).header

    def storage_read(self, share_id: str, path: str, offset: int = 0, length: int = 1_048_576) -> IpcFrame:
        return self.request("storage-read", {"share_id": share_id, "path": path, "offset": offset, "length": length})

    def storage_write(self, share_id: str, path: str, data: bytes) -> dict[str, Any]:
        return self.request("storage-write", {"share_id": share_id, "path": path}, data).header

    def storage_delete(self, share_id: str, path: str, recursive: bool = False) -> dict[str, Any]:
        return self.request("storage-delete", {"share_id": share_id, "path": path, "recursive": recursive}).header

    def storage_pool(self) -> dict[str, Any]:
        return self.request("storage-pool").header

    def storage_pool_put(self, key: str, data: bytes) -> dict[str, Any]:
        return self.request("storage-pool-put", {"key": key}, data).header

    def storage_pool_get(self, key: str) -> IpcFrame:
        return self.request("storage-pool-get", {"key": key})

    def ram_pool(self) -> dict[str, Any]:
        return self.request("ram-pool").header

    def ram_region_create(self, region_id: str, size_bytes: int) -> dict[str, Any]:
        return self.request("ram-region-create", {"region_id": region_id, "size_bytes": size_bytes}).header

    def ram_write(self, region_id: str, offset: int, data: bytes) -> dict[str, Any]:
        return self.request("ram-write", {"region_id": region_id, "offset": offset}, data).header

    def ram_read(self, region_id: str, offset: int, length: int) -> IpcFrame:
        return self.request("ram-read", {"region_id": region_id, "offset": offset, "length": length})

    def ram_region_destroy(self, region_id: str) -> dict[str, Any]:
        return self.request("ram-region-destroy", {"region_id": region_id}).header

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
        return self.request("guest-invite", params).header

    def guest_list(self) -> dict[str, Any]:
        return self.request("guest-list").header

    def guest_kick(self, session_id: str | None = None, all_guests: bool = False) -> dict[str, Any]:
        params: dict[str, Any] = {"all": all_guests}
        if session_id is not None:
            params["session_id"] = session_id
        return self.request("guest-kick", params).header

    def peripherals_status(self) -> dict[str, Any]:
        return self.request("peripherals-status").header

    def peripherals_focus(self, target_peer_id: str | None = None, edge: str | None = None) -> dict[str, Any]:
        params: dict[str, Any] = {}
        if target_peer_id is not None:
            params["target_peer_id"] = target_peer_id
        if edge is not None:
            params["edge"] = edge
        return self.request("peripherals-focus", params).header

    def peripherals_send(self, event: dict[str, Any], peer_id: str = "local-ipc", application_id: str | None = None) -> dict[str, Any]:
        params: dict[str, Any] = {"event": event, "peer_id": peer_id}
        if application_id is not None:
            params["application_id"] = application_id
        return self.request("peripherals-send", params).header

    def peripherals_release_all(self) -> dict[str, Any]:
        return self.request("peripherals-release-all").header

    def stream_status(self) -> dict[str, Any]:
        return self.request("stream-status").header

    def stream_open(
        self,
        application_id: str,
        profile: dict[str, Any] | None = None,
        peer_id: str = "local-ipc",
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"application_id": application_id, "peer_id": peer_id}
        if profile is not None:
            params["profile"] = profile
        return self.request("stream-open", params).header

    def stream_feedback(self, feedback: dict[str, Any]) -> dict[str, Any]:
        return self.request("stream-feedback", {"feedback": feedback}).header

    def stream_request_idr(self, session_id: str) -> dict[str, Any]:
        return self.request("stream-request-idr", {"session_id": session_id}).header

    def stream_close(self, session_id: str) -> dict[str, Any]:
        return self.request("stream-close", {"session_id": session_id}).header

    def audio_devices(self) -> dict[str, Any]:
        return self.request("audio-devices").header

    def audio_state(self) -> dict[str, Any]:
        return self.request("audio-state").header

    def audio_meters(self) -> dict[str, Any]:
        return self.request("audio-meters").header

    def audio_strip_set(self, strip_id: str, **fields: Any) -> dict[str, Any]:
        return self.request("audio-strip-set", {"strip_id": strip_id, "updates": dict(fields)}).header

    def audio_bus_set(self, bus_id: str, **fields: Any) -> dict[str, Any]:
        return self.request("audio-bus-set", {"bus_id": bus_id, "updates": dict(fields)}).header

    def audio_route_set(
        self,
        strip_id: str,
        bus_id: str,
        enabled: bool,
        send_gain_db: float = 0.0,
        pre_fader: bool = False,
    ) -> dict[str, Any]:
        return self.request(
            "audio-route-set",
            {
                "strip_id": strip_id,
                "bus_id": bus_id,
                "enabled": enabled,
                "send_gain_db": send_gain_db,
                "pre_fader": pre_fader,
            },
        ).header

    def audio_mix_minus(self, bus_id: str, exclude_strip_id: str | None = None) -> dict[str, Any]:
        return self.request(
            "audio-mix-minus",
            {"bus_id": bus_id, "exclude_strip_id": exclude_strip_id},
        ).header

    def audio_scene_load(self, scene: str) -> dict[str, Any]:
        return self.request("audio-scene-load", {"scene": scene}).header

    def audio_read(
        self,
        device_id: str,
        frames: int = 480,
        sample_rate_hz: int = 48_000,
        channels: int = 2,
    ) -> IpcFrame:
        return self.request(
            "audio-read",
            {
                "device_id": device_id,
                "frames": frames,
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
        return self.request(
            "audio-write",
            {
                "device_id": device_id,
                "sample_rate_hz": sample_rate_hz,
                "channels": channels,
            },
            pcm_bytes,
        ).header

    def audio_panic_mute(self) -> dict[str, Any]:
        return self.request("audio-panic-mute").header

    def capabilities(self) -> dict[str, Any]:
        return self.request("capabilities").header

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
            reply = self.request("delegate", params, payload)
            return reply.payload, dict(reply.header)
        except (OSError, ValueError, RuntimeError, PermissionError) as exc:
            if local_fallback is not None and allow_degraded:
                return local_fallback(payload), {
                    "ok": True,
                    "executed_on": "degraded-local-fallback",
                    "error": str(exc),
                }
            raise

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
