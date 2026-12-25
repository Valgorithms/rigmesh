from __future__ import annotations

import base64
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path

SDK_ROOT = Path(__file__).resolve().parents[1]
CONFORMANCE_PATH = SDK_ROOT.parent / "conformance" / "rm01-conformance.json"
if str(SDK_ROOT) not in sys.path:
    sys.path.insert(0, str(SDK_ROOT))

from rigmesh_sdk import (  # noqa: E402
    FramingError,
    RigmeshClient,
    decode_single,
    drain_frames,
    encode_frame,
    read_ipc_info,
    read_ipc_token,
    validate_ipc_info,
    validate_ipc_token,
)


class PythonSdkConformanceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.spec = json.loads(CONFORMANCE_PATH.read_text(encoding="utf-8"))

    def test_valid_frames_round_trip_exact_wire_hex(self) -> None:
        for vec in self.spec["valid_frames"]:
            with self.subTest(name=vec["name"]):
                payload = base64.b64decode(vec["payload_base64"])
                expected_wire = bytes.fromhex(vec["wire_hex"])
                encoded = encode_frame(vec["header"], payload)
                self.assertEqual(encoded, expected_wire)

                decoded = decode_single(expected_wire)
                self.assertEqual(decoded.header, vec["header"])
                self.assertEqual(decoded.payload, payload)

    def test_stream_drain_partial_and_concatenated(self) -> None:
        frames = [
            encode_frame(v["header"], base64.b64decode(v["payload_base64"]))
            for v in self.spec["valid_frames"]
        ]
        stream = b"".join(frames)
        buf = bytearray()
        collected = []
        for idx in range(0, len(stream), 7):
            buf.extend(stream[idx : idx + 7])
            collected.extend(drain_frames(buf))
        self.assertEqual(len(buf), 0)
        self.assertEqual(len(collected), len(self.spec["valid_frames"]))
        for got, vec in zip(collected, self.spec["valid_frames"]):
            self.assertEqual(got.header, vec["header"])
            self.assertEqual(got.payload, base64.b64decode(vec["payload_base64"]))

    def test_invalid_frames_match_expected_errors(self) -> None:
        for vec in self.spec["invalid_frames"]:
            with self.subTest(name=vec["name"]):
                wire = bytes.fromhex(vec["wire_hex"])
                with self.assertRaises(FramingError) as ctx:
                    decode_single(wire)
                self.assertEqual(str(ctx.exception), vec["expected_error"])

    def test_ipc_info_and_token_conformance(self) -> None:
        valid_info = validate_ipc_info(self.spec["ipc_info_valid"])
        self.assertEqual(valid_info["host"], "127.0.0.1")
        self.assertEqual(valid_info["port"], 47821)

        for vec in self.spec["ipc_info_invalid"]:
            with self.subTest(name=vec["name"]):
                with self.assertRaises(ValueError):
                    validate_ipc_info(vec["info"])

        self.assertEqual(validate_ipc_token(self.spec["ipc_token_valid"]), self.spec["ipc_token_valid"])
        for vec in self.spec["ipc_token_invalid"]:
            with self.subTest(name=vec["name"]):
                with self.assertRaises(ValueError):
                    validate_ipc_token(vec["token"])

    def test_ipc_file_symlink_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            real_info = base / "real.json"
            real_info.write_text(json.dumps(self.spec["ipc_info_valid"]), encoding="utf-8")
            real_tok = base / "real-tok"
            real_tok.write_text(self.spec["ipc_token_valid"], encoding="utf-8")

            link_info = base / "ipc.json"
            link_tok = base / "ipc-token"
            os.symlink(real_info, link_info)
            os.symlink(real_tok, link_tok)

            with self.assertRaises(ValueError):
                read_ipc_info(base)
            with self.assertRaises(ValueError):
                read_ipc_token(base)

    def test_loopback_mock_round_trip_bsm_and_job_helpers(self) -> None:
        token = self.spec["ipc_token_valid"]
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        port = srv.getsockname()[1]
        jobs: dict[str, dict[str, object]] = {}

        def serve() -> None:
            for _ in range(7):
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                with conn:
                    buf = bytearray()
                    while True:
                        chunk = conn.recv(4096)
                        if not chunk:
                            return
                        buf.extend(chunk)
                        frames = drain_frames(buf)
                        if frames:
                            hdr = frames[0].header
                            assert isinstance(hdr, dict)
                            if hdr.get("token") != token:
                                reply = {"error": "unauthorized"}
                            elif hdr["op"] == "bsm.status":
                                reply = {"ok": True, "service": "running"}
                            elif hdr["op"] == "job.submit":
                                jid = str(hdr.get("job_id") or "job_1")
                                jobs[jid] = {"job_id": jid, "workload_id": hdr["workload_id"], "state": "queued"}
                                reply = {"ok": True, "job": jobs[jid]}
                            elif hdr["op"] == "job.status":
                                reply = {"ok": True, "job": jobs[hdr["job_id"]]}
                            elif hdr["op"] == "job.logs":
                                reply = {"ok": True, "lines": [{"message": "started"}]}
                            elif hdr["op"] == "job.artifacts":
                                reply = {"ok": True, "artifacts": [{"checkpoint_id": "ckpt_1"}]}
                            elif hdr["op"] == "job.cancel":
                                jobs[hdr["job_id"]]["state"] = "canceled"
                                reply = {"ok": True, "job": jobs[hdr["job_id"]]}
                            elif hdr["op"] == "status":
                                reply = {"ok": True, "schema": "rigmesh.node.status.v1"}
                            else:
                                reply = {"error": "unknown op"}
                            conn.sendall(encode_frame(reply))
                            break

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                info = dict(self.spec["ipc_info_valid"])
                info["port"] = port
                (base / "ipc.json").write_text(json.dumps(info), encoding="utf-8")
                (base / "ipc-token").write_text(token, encoding="utf-8")

                client = RigmeshClient.from_state_dir(base, timeout=2.0)
                self.assertTrue(client.status()["ok"])
                self.assertEqual(client.bsm_status()["service"], "running")
                sub = client.job_submit("demo.work", {"k": 1}, job_id="job_py_1")
                self.assertEqual(sub["job"]["state"], "queued")
                self.assertEqual(client.job_status("job_py_1")["job"]["workload_id"], "demo.work")
                self.assertEqual(client.job_logs("job_py_1")["lines"][0]["message"], "started")
                self.assertEqual(client.job_artifacts("job_py_1")["artifacts"][0]["checkpoint_id"], "ckpt_1")
                self.assertEqual(client.job_cancel("job_py_1", "done")["job"]["state"], "canceled")
        finally:
            srv.close()
            t.join(timeout=2.0)

    def test_persistent_keep_alive_reconnect_and_env_discovery(self) -> None:
        token = self.spec["ipc_token_valid"]
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        port = srv.getsockname()[1]

        accepts = 0
        lock = threading.Lock()
        drop_next = threading.Event()
        stop = threading.Event()

        def handle_conn(conn: socket.socket) -> None:
            with conn:
                buf = bytearray()
                while not stop.is_set():
                    try:
                        chunk = conn.recv(4096)
                    except OSError:
                        return
                    if not chunk:
                        return
                    buf.extend(chunk)
                    frames = drain_frames(buf)
                    for frame in frames:
                        hdr = frame.header
                        assert isinstance(hdr, dict)
                        if hdr.get("token") != token:
                            reply = {"error": "unauthorized"}
                            out_p = b""
                        elif hdr["op"] == "status":
                            reply = {"ok": True, "schema": "rigmesh.node.status.v1"}
                            out_p = b""
                        elif hdr["op"] == "run":
                            reply = {"ok": True, "executed_on": "rigmesh"}
                            out_p = frame.payload.upper()
                        elif hdr["op"] == "delegate":
                            req = hdr.get("capability_requirement") or {}
                            if req.get("required_features") == ["missing"]:
                                reply = {"ok": False, "error": "no capable peer"}
                                out_p = b""
                            else:
                                reply = {"ok": True, "executed_on": "remote"}
                                out_p = frame.payload[::-1]
                        elif hdr["op"] == "stream-status":
                            reply = {"ok": True, "attached": True, "active_sessions": 0}
                            out_p = b""
                        elif hdr["op"] == "audio-read":
                            reply = {"ok": True, "device_id": hdr["device_id"], "frame_count": hdr["frame_count"]}
                            out_p = b"\x00\x01\x02\x03"
                        else:
                            reply = {"error": f"unknown op: {hdr['op']}"}
                            out_p = b""
                        conn.sendall(encode_frame(reply, out_p))
                        if drop_next.is_set():
                            drop_next.clear()
                            return

        def serve() -> None:
            nonlocal accepts
            srv.settimeout(0.2)
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    return
                with lock:
                    accepts += 1
                threading.Thread(target=handle_conn, args=(conn,), daemon=True).start()

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        orig_env = {
            k: os.environ.get(k)
            for k in ("RIGMESH_STATE_DIR", "RIGMESH_IPC_PORT", "RIGMESH_IPC_TOKEN")
        }
        try:
            with RigmeshClient("127.0.0.1", port, token, timeout=2.0, persistent=True) as client:
                self.assertTrue(client.status()["ok"])
                self.assertTrue(client.stream_status()["attached"])
                self.assertEqual(client.audio_read("mic-1", frames=2).payload, b"\x00\x01\x02\x03")
                self.assertEqual(client.audio_read("mic-1", frame_count=4).header["frame_count"], 4)
                res, where = client.run_with_fallback("ml.small", b"abc", lambda b: b"local")
                self.assertEqual((res, where), (b"ABC", "rigmesh"))
                d_res, d_meta = client.delegate("enc.av1", b"xyz")
                self.assertEqual((d_res, d_meta["executed_on"]), (b"zyx", "remote"))
                with self.assertRaises(RuntimeError):
                    client.delegate(
                        "enc.missing",
                        b"x",
                        {"required_features": ["missing"]},
                        local_fallback=lambda b: b"degraded",
                    )
                deg_res, deg_meta = client.delegate(
                    "enc.missing",
                    b"x",
                    {"required_features": ["missing"], "allow_degraded_local_fallback": True},
                    local_fallback=lambda b: b"degraded:" + b,
                )
                self.assertEqual(deg_res, b"degraded:x")
                self.assertEqual(deg_meta["executed_on"], "degraded-local-fallback")
                self.assertEqual(client.connects, 1)
                with lock:
                    self.assertEqual(accepts, 1)

                # Trigger server-side disconnect right after this reply, then verify one-shot reconnect.
                drop_next.set()
                self.assertTrue(client.status()["ok"])
                self.assertTrue(client.status()["ok"])
                self.assertEqual(client.connects, 2)
                with lock:
                    self.assertEqual(accepts, 2)

                # Concurrent threads share the single persistent socket safely via locking.
                errors: list[Exception] = []

                def worker() -> None:
                    try:
                        for _ in range(5):
                            out, w = client.run_with_fallback("ml.t", b"ping", lambda b: b"fail")
                            assert out == b"PING" and w == "rigmesh"
                    except Exception as exc:  # noqa: BLE001
                        errors.append(exc)

                threads = [threading.Thread(target=worker) for _ in range(4)]
                for th in threads:
                    th.start()
                for th in threads:
                    th.join(timeout=3.0)
                self.assertEqual(errors, [])
                self.assertEqual(client.connects, 2)

            # Non-persistent mode opens a new connection per request.
            with RigmeshClient("127.0.0.1", port, token, timeout=2.0, persistent=False) as short_client:
                self.assertTrue(short_client.status()["ok"])
                self.assertTrue(short_client.status()["ok"])
                self.assertEqual(short_client.connects, 2)

            # from_env_or_state_dir: explicit state_dir, RIGMESH_STATE_DIR, and PORT/TOKEN fallback.
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                info = dict(self.spec["ipc_info_valid"])
                info["port"] = port
                (base / "ipc.json").write_text(json.dumps(info), encoding="utf-8")
                (base / "ipc-token").write_text(token, encoding="utf-8")

                os.environ["RIGMESH_STATE_DIR"] = str(base)
                os.environ.pop("RIGMESH_IPC_PORT", None)
                os.environ.pop("RIGMESH_IPC_TOKEN", None)
                with RigmeshClient.from_env_or_state_dir(timeout=2.0) as env_state_client:
                    self.assertTrue(env_state_client.status()["ok"])

                os.environ.pop("RIGMESH_STATE_DIR", None)
                os.environ["RIGMESH_IPC_PORT"] = str(port)
                os.environ["RIGMESH_IPC_TOKEN"] = token
                with RigmeshClient.from_env_or_state_dir(timeout=2.0) as env_port_client:
                    self.assertTrue(env_port_client.status()["ok"])

                with RigmeshClient.from_env_or_state_dir(state_dir=base, timeout=2.0) as explicit_client:
                    self.assertTrue(explicit_client.status()["ok"])

                os.environ.pop("RIGMESH_IPC_PORT", None)
                os.environ.pop("RIGMESH_IPC_TOKEN", None)
                with self.assertRaises(ValueError):
                    RigmeshClient.from_env_or_state_dir()

            # Deadline-bounded lock acquisition times out when another caller holds _lock.
            with RigmeshClient("127.0.0.1", port, token, timeout=0.08, persistent=True) as locked_client:
                locked_client._lock.acquire()
                try:
                    with self.assertRaises(TimeoutError):
                        locked_client.status()
                finally:
                    locked_client._lock.release()
        finally:
            stop.set()
            srv.close()
            t.join(timeout=2.0)
            for k, v in orig_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


if __name__ == "__main__":
    unittest.main()
