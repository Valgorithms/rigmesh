from __future__ import annotations

import json
import socket
import struct
import threading
import unittest

from rigmesh_client import Frame, IpcFrame, MAGIC, PREFIX_BYTES, RigmeshClient


def _start_mock_server(expected_token: str) -> tuple[socket.socket, int, threading.Thread]:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]

    def serve() -> None:
        for _ in range(3):
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with conn:
                prefix = conn.recv(12)
                if len(prefix) < 12 or prefix[:4] != MAGIC:
                    continue
                h_len, p_len = struct.unpack(">II", prefix[4:12])
                hdr = json.loads(conn.recv(h_len).decode("utf-8"))
                payload = conn.recv(p_len) if p_len else b""
                if hdr.get("token") != expected_token:
                    out_h = json.dumps({"error": "unauthorized"}).encode("utf-8")
                    out_p = b""
                elif hdr.get("op") == "status":
                    out_h = json.dumps({"ok": True, "network_exposed": False}).encode("utf-8")
                    out_p = b""
                elif hdr.get("op") == "custom.op":
                    # App-registered op (Node::registerIpcOp); handlers never see the token.
                    reply = {k: v for k, v in hdr.items() if k != "token"}
                    out_h = json.dumps({"ok": True, "seen": reply}).encode("utf-8")
                    out_p = payload[::-1]
                elif hdr.get("op") == "custom.fail":
                    out_h = json.dumps({"error": "handler failed"}).encode("utf-8")
                    out_p = b""
                else:
                    out_h = json.dumps({"ok": True, "executed_on": "rigmesh"}).encode("utf-8")
                    out_p = payload.upper()
                conn.sendall(MAGIC + struct.pack(">II", len(out_h), len(out_p)) + out_h + out_p)

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return srv, port, t


class RigmeshClientTest(unittest.TestCase):
    def test_authenticated_round_trip_auth_rejection_and_local_fallback(self) -> None:
        srv, port, _ = _start_mock_server("secret-tok")
        try:
            good = RigmeshClient("127.0.0.1", port, "secret-tok", timeout=2.0)
            st = good.status()
            self.assertTrue(st["ok"])
            self.assertFalse(st["network_exposed"])

            res, where = good.run_with_fallback("ml.small_rt", b"hello", lambda b: b"local:" + b)
            self.assertEqual(res, b"HELLO")
            self.assertEqual(where, "rigmesh")

            bad = RigmeshClient("127.0.0.1", port, "wrong-tok", timeout=2.0)
            res2, where2 = bad.run_with_fallback("ml.small_rt", b"hi", lambda b: b"local:" + b)
            self.assertEqual(res2, b"local:hi")
            self.assertEqual(where2, "local-fallback")
        finally:
            srv.close()

    def test_custom_op_request(self) -> None:
        srv, port, _ = _start_mock_server("secret-tok")
        try:
            client = RigmeshClient("127.0.0.1", port, "secret-tok", timeout=2.0)
            reply = client.request("custom.op", {"value": 7}, b"abc")
            self.assertTrue(reply.header["ok"])
            self.assertEqual(reply.header["seen"], {"op": "custom.op", "keep_alive": True, "value": 7})
            self.assertEqual(reply.payload, b"cba")

            with self.assertRaises(RuntimeError) as ctx:
                client.request("custom.fail")
            self.assertEqual(str(ctx.exception), "handler failed")
        finally:
            srv.close()

    def test_disconnected_server_falls_back_locally(self) -> None:
        client = RigmeshClient("127.0.0.1", 0, "tok")
        res, where = client.run_with_fallback("ml.small_rt", b"abc", lambda b: b"fallback:" + b)
        self.assertEqual(res, b"fallback:abc")
        self.assertEqual(where, "local-fallback")

    def test_storage_and_pool_ipc_ops(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        port = srv.getsockname()[1]

        def serve() -> None:
            files: dict[tuple[str, str], bytes] = {}
            objs: dict[str, bytes] = {}
            for _ in range(9):
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                with conn:
                    prefix = conn.recv(12)
                    if len(prefix) < 12 or prefix[:4] != MAGIC:
                        continue
                    h_len, p_len = struct.unpack(">II", prefix[4:12])
                    hdr = json.loads(conn.recv(h_len).decode("utf-8"))
                    payload = conn.recv(p_len) if p_len else b""
                    op = hdr.get("op")
                    out_p = b""
                    if op == "storage-shares":
                        out_h = {"ok": True, "shares": [{"share_id": "models"}]}
                    elif op == "storage-write":
                        files[(hdr["share_id"], hdr["path"])] = payload
                        out_h = {"ok": True, "entry": {"path": hdr["path"], "size_bytes": len(payload)}}
                    elif op == "storage-list":
                        out_h = {"ok": True, "entries": [{"path": p} for (s, p) in files if s == hdr["share_id"]]}
                    elif op == "storage-stat":
                        b = files[(hdr["share_id"], hdr["path"])]
                        out_h = {"ok": True, "entry": {"path": hdr["path"], "size_bytes": len(b)}}
                    elif op == "storage-read":
                        out_p = files[(hdr["share_id"], hdr["path"])]
                        out_h = {"ok": True, "length": len(out_p), "eof": True}
                    elif op == "storage-delete":
                        deleted = files.pop((hdr["share_id"], hdr["path"]), None) is not None
                        out_h = {"ok": True, "deleted": deleted}
                    elif op == "storage-pool":
                        out_h = {"ok": True, "pool": {"available": True, "object_count": len(objs)}}
                    elif op == "storage-pool-put":
                        objs[hdr["key"]] = payload
                        out_h = {"ok": True, "object": {"key": hdr["key"], "size_bytes": len(payload)}}
                    elif op == "storage-pool-get":
                        out_p = objs[hdr["key"]]
                        out_h = {"ok": True, "key": hdr["key"], "length": len(out_p)}
                    else:
                        out_h = {"error": f"unexpected op: {op}"}
                    hdr_raw = json.dumps(out_h).encode("utf-8")
                    conn.sendall(MAGIC + struct.pack(">II", len(hdr_raw), len(out_p)) + hdr_raw + out_p)

        threading.Thread(target=serve, daemon=True).start()
        try:
            c = RigmeshClient("127.0.0.1", port, "secret-tok", timeout=2.0)
            self.assertEqual(c.storage_shares()["shares"][0]["share_id"], "models")
            self.assertEqual(c.storage_write("models", "a.bin", b"1234")["entry"]["size_bytes"], 4)
            self.assertEqual(c.storage_list("models")["entries"][0]["path"], "a.bin")
            self.assertEqual(c.storage_stat("models", "a.bin")["entry"]["size_bytes"], 4)
            self.assertEqual(c.storage_read("models", "a.bin").payload, b"1234")
            self.assertTrue(c.storage_delete("models", "a.bin")["deleted"])
            self.assertEqual(c.storage_pool_put("k1", b"pooled")["object"]["size_bytes"], 6)
            self.assertEqual(c.storage_pool()["pool"]["object_count"], 1)
            self.assertEqual(c.storage_pool_get("k1").payload, b"pooled")
        finally:
            srv.close()

    def test_ram_pool_ipc_ops(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(6)
        port = srv.getsockname()[1]

        def serve() -> None:
            mem: dict[str, bytearray] = {}
            for _ in range(5):
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                with conn:
                    prefix = conn.recv(12)
                    if len(prefix) < 12 or prefix[:4] != MAGIC:
                        continue
                    h_len, p_len = struct.unpack(">II", prefix[4:12])
                    hdr = json.loads(conn.recv(h_len).decode("utf-8"))
                    payload = conn.recv(p_len) if p_len else b""
                    op = hdr.get("op")
                    out_p = b""
                    if op == "ram-region-create":
                        mem[hdr["region_id"]] = bytearray(hdr["size_bytes"])
                        out_h = {"ok": True, "region": {"region_id": hdr["region_id"], "size_bytes": hdr["size_bytes"]}}
                    elif op == "ram-write":
                        off = hdr["offset"]
                        mem[hdr["region_id"]][off:off + len(payload)] = payload
                        out_h = {"ok": True, "bytes_written": len(payload)}
                    elif op == "ram-read":
                        off = hdr["offset"]
                        ln = hdr["length"]
                        out_p = bytes(mem[hdr["region_id"]][off:off + ln])
                        out_h = {"ok": True, "length": len(out_p)}
                    elif op == "ram-pool":
                        out_h = {"ok": True, "pool": {"available": True, "region_count": len(mem)}}
                    elif op == "ram-region-destroy":
                        out_h = {"ok": True, "destroyed": mem.pop(hdr["region_id"], None) is not None}
                    else:
                        out_h = {"error": f"unexpected op: {op}"}
                    hdr_raw = json.dumps(out_h).encode("utf-8")
                    conn.sendall(MAGIC + struct.pack(">II", len(hdr_raw), len(out_p)) + hdr_raw + out_p)

        threading.Thread(target=serve, daemon=True).start()
        try:
            c = RigmeshClient("127.0.0.1", port, "secret-tok", timeout=2.0)
            self.assertEqual(c.ram_region_create("r0", 4096)["region"]["size_bytes"], 4096)
            self.assertEqual(c.ram_write("r0", 128, b"ram-data")["bytes_written"], 8)
            self.assertEqual(c.ram_read("r0", 128, 8).payload, b"ram-data")
            self.assertEqual(c.ram_pool()["pool"]["region_count"], 1)
            self.assertTrue(c.ram_region_destroy("r0")["destroyed"])
        finally:
            srv.close()

    def test_guest_ipc_ops(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]

        def serve() -> None:
            guests: dict[str, dict[str, object]] = {}
            for _ in range(4):
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                with conn:
                    prefix = conn.recv(12)
                    if len(prefix) < 12 or prefix[:4] != MAGIC:
                        continue
                    h_len, p_len = struct.unpack(">II", prefix[4:12])
                    hdr = json.loads(conn.recv(h_len).decode("utf-8"))
                    if p_len:
                        conn.recv(p_len)
                    op = hdr.get("op")
                    if op == "guest-invite":
                        sid = "guest_abc"
                        guests[sid] = {"session_id": sid, "wan_allowed": bool(hdr.get("wan_allowed", False))}
                        out_h = {"ok": True, "grant": {"session_id": sid, "invite_code": "AAAA-BBBB-CCCC-DDDD"}}
                    elif op == "guest-list":
                        out_h = {"ok": True, "guests": list(guests.values())}
                    elif op == "guest-kick" and not hdr.get("all"):
                        sid = str(hdr.get("session_id", ""))
                        out_h = {"ok": True, "kicked": guests.pop(sid, None) is not None}
                    elif op == "guest-kick" and hdr.get("all"):
                        count = len(guests)
                        guests.clear()
                        out_h = {"ok": True, "kicked_count": count}
                    else:
                        out_h = {"error": f"unexpected op: {op}"}
                    hdr_raw = json.dumps(out_h).encode("utf-8")
                    conn.sendall(MAGIC + struct.pack(">II", len(hdr_raw), 0) + hdr_raw)

        threading.Thread(target=serve, daemon=True).start()
        try:
            c = RigmeshClient("127.0.0.1", port, "secret-tok", timeout=2.0)
            inv = c.guest_invite(scopes=["stream_view", "input_gamepad"], allowed_applications=["demo"], wan_allowed=True)
            self.assertEqual(inv["grant"]["session_id"], "guest_abc")
            self.assertEqual(len(c.guest_list()["guests"]), 1)
            self.assertTrue(c.guest_kick("guest_abc")["kicked"])
            self.assertEqual(c.guest_kick(all_guests=True)["kicked_count"], 0)
        finally:
            srv.close()

    def test_capability_delegation_ipc_ops(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]

        def serve() -> None:
            for _ in range(3):
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                with conn:
                    prefix = conn.recv(12)
                    if len(prefix) < 12 or prefix[:4] != MAGIC:
                        continue
                    h_len, p_len = struct.unpack(">II", prefix[4:12])
                    hdr = json.loads(conn.recv(h_len).decode("utf-8"))
                    payload = conn.recv(p_len) if p_len else b""
                    op = hdr.get("op")
                    out_p = b""
                    if op == "capabilities":
                        out_h = {"ok": True, "local": {"peer_id": "local", "features": ["hevc_nvenc"]}, "peers": {"peer_count": 1}}
                    elif op == "delegate":
                        req = hdr.get("capability_requirement") or {}
                        if "apple" in (req.get("required_vendors") or []):
                            out_h = {"ok": False, "error": "no capable peer", "executed_on": "none"}
                        else:
                            out_h = {"ok": True, "executed_on": "remote", "executed_peer_id": "peer_rtx"}
                            out_p = payload.upper()
                    else:
                        out_h = {"error": f"unexpected op: {op}"}
                    hdr_raw = json.dumps(out_h).encode("utf-8")
                    conn.sendall(MAGIC + struct.pack(">II", len(hdr_raw), len(out_p)) + hdr_raw + out_p)

        threading.Thread(target=serve, daemon=True).start()
        try:
            c = RigmeshClient("127.0.0.1", port, "secret-tok", timeout=2.0)
            caps = c.capabilities()
            self.assertEqual(caps["local"]["features"], ["hevc_nvenc"])
            res, meta = c.delegate("encode.av1", b"frame", {"required_vendors": ["nvidia"], "required_features": ["av1_nvenc"]})
            self.assertEqual(res, b"FRAME")
            self.assertEqual(meta["executed_on"], "remote")
            self.assertEqual(meta["executed_peer_id"], "peer_rtx")

            with self.assertRaises(RuntimeError):
                c.delegate("metal.op", b"x", {"required_vendors": ["apple"]}, local_fallback=lambda b: b"degraded")
        finally:
            srv.close()

    def test_peripherals_ipc_ops(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]

        def serve() -> None:
            active_peer = "desktop"
            for _ in range(4):
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                with conn:
                    prefix = conn.recv(12)
                    if len(prefix) < 12 or prefix[:4] != MAGIC:
                        continue
                    h_len, p_len = struct.unpack(">II", prefix[4:12])
                    hdr = json.loads(conn.recv(h_len).decode("utf-8"))
                    if p_len:
                        conn.recv(p_len)
                    op = hdr.get("op")
                    if op == "peripherals-status":
                        out_h = {"ok": True, "attached": True, "active_peer_id": active_peer}
                    elif op == "peripherals-focus":
                        active_peer = str(hdr.get("target_peer_id") or ("laptop" if hdr.get("edge") == "right" else active_peer))
                        out_h = {"ok": True, "active_peer_id": active_peer}
                    elif op == "peripherals-send":
                        out_h = {"ok": True, "accepted": True, "kind": hdr["event"]["kind"]}
                    elif op == "peripherals-release-all":
                        out_h = {"ok": True, "released_events": 2}
                    else:
                        out_h = {"error": f"unexpected op: {op}"}
                    hdr_raw = json.dumps(out_h).encode("utf-8")
                    conn.sendall(MAGIC + struct.pack(">II", len(hdr_raw), 0) + hdr_raw)

        threading.Thread(target=serve, daemon=True).start()
        try:
            c = RigmeshClient("127.0.0.1", port, "secret-tok", timeout=2.0)
            self.assertTrue(c.peripherals_status()["attached"])
            self.assertEqual(c.peripherals_focus(edge="right")["active_peer_id"], "laptop")
            self.assertTrue(c.peripherals_send({"seq": 1, "timestamp_us": 10, "kind": "pointer_move_rel", "dx": 5, "dy": -2})["accepted"])
            self.assertEqual(c.peripherals_release_all()["released_events"], 2)
        finally:
            srv.close()

    def test_stream_ipc_ops(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)
        port = srv.getsockname()[1]

        def serve() -> None:
            sessions: dict[str, dict[str, object]] = {}
            for _ in range(5):
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                with conn:
                    prefix = conn.recv(12)
                    if len(prefix) < 12 or prefix[:4] != MAGIC:
                        continue
                    h_len, p_len = struct.unpack(">II", prefix[4:12])
                    hdr = json.loads(conn.recv(h_len).decode("utf-8"))
                    if p_len:
                        conn.recv(p_len)
                    op = hdr.get("op")
                    if op == "stream-status":
                        out_h = {"ok": True, "attached": True, "active_sessions": len(sessions)}
                    elif op == "stream-open":
                        sid = "strm_123"
                        sessions[sid] = {"session_id": sid, "application_id": hdr["application_id"]}
                        out_h = {"ok": True, "session": sessions[sid]}
                    elif op == "stream-feedback":
                        out_h = {"ok": True, "action": "severe_drop_tier_down", "idr_requested": True}
                    elif op == "stream-request-idr":
                        out_h = {"ok": True, "session": {"session_id": hdr["session_id"], "idr_pending": True}}
                    elif op == "stream-close":
                        out_h = {"ok": True, "closed": sessions.pop(hdr["session_id"], None) is not None}
                    else:
                        out_h = {"error": f"unexpected op: {op}"}
                    hdr_raw = json.dumps(out_h).encode("utf-8")
                    conn.sendall(MAGIC + struct.pack(">II", len(hdr_raw), 0) + hdr_raw)

        threading.Thread(target=serve, daemon=True).start()
        try:
            c = RigmeshClient("127.0.0.1", port, "secret-tok", timeout=2.0)
            self.assertTrue(c.stream_status()["attached"])
            op = c.stream_open("demo-game")
            self.assertEqual(op["session"]["session_id"], "strm_123")
            fb = c.stream_feedback({"session_id": "strm_123", "packet_loss_percent": 6.0, "rtt_ms": 140.0})
            self.assertTrue(fb["idr_requested"])
            self.assertTrue(c.stream_request_idr("strm_123")["session"]["idr_pending"])
            self.assertTrue(c.stream_close("strm_123")["closed"])
        finally:
            srv.close()

    def test_audio_ipc_ops(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(12)
        port = srv.getsockname()[1]

        def serve() -> None:
            pcm_buf: dict[str, bytes] = {}
            master_muted = False
            active_scene = "default"
            for _ in range(11):
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                with conn:
                    prefix = conn.recv(12)
                    if len(prefix) < 12 or prefix[:4] != MAGIC:
                        continue
                    h_len, p_len = struct.unpack(">II", prefix[4:12])
                    hdr = json.loads(conn.recv(h_len).decode("utf-8"))
                    payload = conn.recv(p_len) if p_len else b""
                    op = hdr.get("op")
                    out_p = b""
                    if op == "audio-devices":
                        out_h = {"ok": True, "devices": [{"device_id": "mic-1", "direction": "capture"}]}
                    elif op == "audio-state":
                        out_h = {
                            "ok": True,
                            "master_muted": master_muted,
                            "active_scene": active_scene,
                            "inputs": [{"channel_id": "IN1"}],
                            "buses": [{"channel_id": "B2"}],
                        }
                    elif op == "audio-meters":
                        out_h = {"ok": True, "strips": {"IN1": {"peak_db": -12.0}}, "buses": {"B2": {"peak_db": -18.0}}}
                    elif op == "audio-strip-set":
                        out_h = {"ok": True, "strip_id": hdr["strip_id"], "updates": hdr["updates"]}
                    elif op == "audio-bus-set":
                        out_h = {"ok": True, "bus_id": hdr["bus_id"], "updates": hdr["updates"]}
                    elif op == "audio-route-set":
                        out_h = {
                            "ok": True,
                            "route": {
                                "strip_id": hdr["strip_id"],
                                "bus_id": hdr["bus_id"],
                                "enabled": hdr["enabled"],
                                "send_gain_db": hdr["send_gain_db"],
                                "pre_fader": hdr["pre_fader"],
                            },
                        }
                    elif op == "audio-mix-minus":
                        out_h = {
                            "ok": True,
                            "bus_id": hdr["bus_id"],
                            "exclude_strip_id": hdr["exclude_strip_id"],
                        }
                    elif op == "audio-scene-load":
                        active_scene = hdr["scene"]
                        out_h = {"ok": True, "scene": active_scene}
                    elif op == "audio-write":
                        pcm_buf[hdr["device_id"]] = payload
                        out_h = {"ok": True, "written_bytes": len(payload), "sample_rate_hz": hdr["sample_rate_hz"]}
                    elif op == "audio-read":
                        out_p = pcm_buf[hdr["device_id"]]
                        out_h = {
                            "ok": True,
                            "device_id": hdr["device_id"],
                            "frame_count": hdr["frame_count"],
                            "channels": hdr["channels"],
                        }
                    elif op == "audio-panic-mute":
                        master_muted = True
                        out_h = {"ok": True, "master_muted": True}
                    else:
                        out_h = {"error": f"unexpected op: {op}"}
                    hdr_raw = json.dumps(out_h).encode("utf-8")
                    conn.sendall(MAGIC + struct.pack(">II", len(hdr_raw), len(out_p)) + hdr_raw + out_p)

        threading.Thread(target=serve, daemon=True).start()
        try:
            c = RigmeshClient("127.0.0.1", port, "secret-tok", timeout=2.0)
            self.assertEqual(c.audio_devices()["devices"][0]["device_id"], "mic-1")
            self.assertEqual(c.audio_state()["inputs"][0]["channel_id"], "IN1")
            self.assertEqual(c.audio_meters()["strips"]["IN1"]["peak_db"], -12.0)
            strip_res = c.audio_strip_set("IN1", gain_db=-3.5, muted=False)
            self.assertEqual(strip_res["strip_id"], "IN1")
            self.assertEqual(strip_res["updates"], {"gain_db": -3.5, "muted": False})
            bus_res = c.audio_bus_set("B1", gain_db=0.0, limiter_enabled=True)
            self.assertEqual(bus_res["bus_id"], "B1")
            self.assertTrue(bus_res["updates"]["limiter_enabled"])
            route_res = c.audio_route_set("IN1", "B1", True, send_gain_db=-2.0, pre_fader=True)
            self.assertEqual(
                route_res["route"],
                {"strip_id": "IN1", "bus_id": "B1", "enabled": True, "send_gain_db": -2.0, "pre_fader": True},
            )
            self.assertEqual(c.audio_mix_minus("B2", "VIRT3")["exclude_strip_id"], "VIRT3")
            self.assertEqual(c.audio_scene_load("streaming")["scene"], "streaming")
            self.assertEqual(c.audio_write("virt-chat", b"\x01\x02\x03\x04", sample_rate_hz=48_000, channels=2)["written_bytes"], 4)
            read_frame = c.audio_read("virt-chat", frames=2, sample_rate_hz=48_000, channels=2)
            self.assertEqual(read_frame.payload, b"\x01\x02\x03\x04")
            self.assertEqual(read_frame.header["frame_count"], 2)
            self.assertTrue(c.audio_panic_mute()["master_muted"])
        finally:
            srv.close()

    def test_shim_reexports_canonical_rigmesh_sdk(self) -> None:
        from rigmesh_sdk import (
            Frame as SdkFrame,
            MAGIC as SdkMagic,
            PREFIX_BYTES as SdkPrefixBytes,
            RigmeshClient as SdkRigmeshClient,
        )

        self.assertIs(RigmeshClient, SdkRigmeshClient)
        self.assertIs(Frame, SdkFrame)
        self.assertIs(IpcFrame, SdkFrame)
        self.assertEqual(MAGIC, SdkMagic)
        self.assertEqual(PREFIX_BYTES, SdkPrefixBytes)


if __name__ == "__main__":
    unittest.main()
