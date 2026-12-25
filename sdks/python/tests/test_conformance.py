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


if __name__ == "__main__":
    unittest.main()
