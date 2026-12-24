from __future__ import annotations

import json
import socket
import struct
import threading
import unittest

from rigmesh_client import MAGIC, RigmeshClient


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

    def test_disconnected_server_falls_back_locally(self) -> None:
        client = RigmeshClient("127.0.0.1", 0, "tok")
        res, where = client.run_with_fallback("ml.small_rt", b"abc", lambda b: b"fallback:" + b)
        self.assertEqual(res, b"fallback:abc")
        self.assertEqual(where, "local-fallback")


if __name__ == "__main__":
    unittest.main()
