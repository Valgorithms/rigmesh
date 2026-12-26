# Hardware & WAN Validation Checklist (Windows Desktop + Two-Network)

This checklist turns the remaining `untested` items from cloud CI into `measured` local results without leaking IPs, SSIDs, hostnames, or usernames into public repos.

## 1. Prerequisites

1. **PHP 8.6.x** with `curl`, `mbstring`, `openssl`, `sockets`, `sodium`, `zip`, `zlib` enabled (`php components/rigmesh-env/bin/rigmesh-env doctor`).
2. **Composer 2.x** and `composer install` inside `rigmesh`.
3. **CMake + Visual Studio Build Tools (MSVC)** *(optional)* — only needed to build `rigmesh_hid_bridge.exe` from source; otherwise `scripts/validate-windows.ps1` auto-downloads the latest prebuilt `rigmesh-hid-bridge-*-windows-x86_64.exe` from `Valgorithms/rigmesh-peripherals` releases and verifies it against `SHA256SUMS.txt`.
4. **ffmpeg** on `PATH` with your GPU vendor encoder (`hevc_nvenc`/`h264_nvenc`, `h264_amf`, `h264_qsv`, or `libx264`).
5. *(Optional, for live Windows virtual gamepad)* Install **ViGEmBus** separately — `hid_bridge_win32.c` reports gamepad status as `vigembus-untested` until wired to a live ViGEmBus target.

## 2. One-Command Baseline Validation (Windows PowerShell)

```powershell
.\scripts\validate-windows.ps1 -Samples 10 -OutFile .\validation-local.json
```

If CMake is present, this builds `components\rigmesh-peripherals\native\hid_bridge\build\Release\rigmesh_hid_bridge.exe` and runs `ctest -C Release --output-on-failure -V`; otherwise it downloads and SHA-256-verifies the latest prebuilt Windows binary (pass `-SkipHidDownload` for fully offline runs). It then runs `php bin/rigmesh validate-hardware` and prints a pass / untested / fail checklist table. Loopback baseline runs report `public_wan_tested: false` and `provenance: "measured"` with all IP addresses redacted as `[REDACTED]`.

## 3. Live GPU Video Encoder Benchmark

```powershell
.\scripts\validate-windows.ps1 -BenchEncoders -Samples 10 -OutFile .\validation-encoders.json
```

Runs a 1-second `1280x720@60` synthetic `lavfi` test encode (`testsrc2`) per detected video encoder and records `elapsed_ms` and `effective_fps`. Passing encoders are labeled `measured`; failed encoders stay `untested` with sanitized error output.

## 4. Live Desktop Input Injection (`SendInput()`) & Panic Chord

Run **only** on an interactive Windows desktop session (not over an unattended lock screen):

```powershell
.\scripts\validate-windows.ps1 -LiveHid -OutFile .\validation-hid.json
```

- Sends a harmless relative cursor nudge (`+1, 0` then `-1, 0`) followed by `RELEASE_ALL`.
- **Manual panic-chord test:** hold `Ctrl` + `Alt` + `ScrollLock` against an active `PeripheralServer` session and confirm `emergency_stopped: true` and zero stuck keys or mouse buttons.

## 5. Two-Network WAN Test (Direct UDP Hole-Punch vs Blind Relay)

Use a **second network** (for example, a phone cellular hotspot or a friend's PC on another ISP) — testing two machines on the same Wi-Fi does not validate residential NAT traversal.

### A. Start a self-hosted blind relay (on a reachable host or VPS)

```powershell
php bin/rigmesh serve-relay 0.0.0.0:45820
```

Note the printed `address` and `relay_peer_id` (keep public IPs out of committed logs/PRs).

### B. Run STUN Symmetric-NAT + Direct UDP vs Relay benchmark

```powershell
.\scripts\validate-windows.ps1 `
    -StunServer "stun.l.google.com:19302" `
    -StunServer2 "stun.cloudflare.com:3478" `
    -RelayServer "<relay-host>:45820" `
    -Samples 15 `
    -OutFile .\validation-wan.json
```

Optionally pass `-UdpPeer "<peer-host>:<udp-port>"` to measure direct UDP probe RTT and packet loss alongside the blind relay RTT.

- If `nat_symmetric_detected` is `true`, direct UDP hole punching is unlikely to succeed across that NAT pair and `WanConnector` will automatically use `NetworkScope::WanRelayed`.
- If `nat_symmetric_detected` is `false`, direct UDP (`NetworkScope::WanDirect`) is typically preferred for lower latency and jitter.

## 6. Hygiene & Provenance Rules

- Never commit raw `validation-*.json` files containing local paths, unredacted endpoints, or host details without reviewing them first.
- Always keep `windows`, `wsl2`, and `linux-native` runs honestly labeled — never label a WSL2 run as native Linux.
- Never claim real hardware support is verified solely because a simulated or dry-run check passed.

## 7. Measured Android × Windows Network Validation (2026-12-25/26)

All entries below reflect sanitized results between a Windows host and an Android device, with IP addresses, hostnames, usernames, SSIDs/BSSIDs, tokens, and keys omitted.

- **Android `v0.14.0` × Windows WAN (`measured`, `android` × `windows`, outer TLS 1.3 + `xchacha20-poly1305` + `256B` padding over forwarded port `45120`):** handshake `195.3 ms`, 76 KB echo `269.4 ms` (`4.62 Mbps`), directional forward-secret rekey `epoch 0 -> 1`, SOCKS5 SSRF guard (`0x02 REPLY_NOT_ALLOWED`), SOCKS5 egress (`HTTP/1.1 200 OK`), `VpnExit` (`pub_echo=OK`, `ssrf_dropped=OK`); Windows host stats matched (`bytes_tx=78188`, `bytes_rx=77934`, `vpn_dropped_packets=1`), and a subsequent multi-peer run held 2 simultaneous peers + active stream (~3.75 min) with `vpn_dropped_packets=26`.
- **Android `v0.14.4` × Windows LAN (`measured`, `android` × `windows`, outer TLS 1.3 `:45131` + `serve-network`):** handshake `100.5 ms`, 76 KB echo `106.3 ms` (`11.71 Mbps`), rekey `epoch 0 -> 1`, SOCKS5 SSRF guard + `HTTP/1.1 200 OK` egress, `VpnExit` OK. Persistent scoped Android OS `VpnService` (a `/32` public test route) stayed up cleanly (`active_peers=1`, `active_streams=1`, 10+ min). IP-free `vpn_drop_breakdown` (`rigmesh-network` PR #5, `rigmesh` PR #62) recorded `ssrf_blocked:proto_0:none` (4), `ssrf_blocked:icmpv6:none` (8), `ssrf_blocked:tcp:443` (1) — Android kernel IPv6 multicast/ICMPv6 packets cleanly dropped with zero DNS drops and zero logged IPs.
- **Android remote control (`measured`, `android` × `windows`, authenticated UDP `:45120`):** `ping` (`pong: true`), `stream_status` (`android-mediacodec-h264`), `peripheral_status` (`android-accessibility`, `live_input: true`, `91.45 ms` RTT) after enabling Android Restricted Settings → Accessibility.
- **LAN peripheral forwarding (`measured`, `windows`):** `ipp_printer` preset (default port `631`) over Windows LAN interface + TLS 1.3 + `xchacha20-poly1305` passed (`allowed_ok: true`, non-allowlisted port denied `denied_non_allowlisted: true`).
- **Native C11 TUN bridge (`measured` offline self-test, `windows`):** `rigmesh_tun_bridge.exe` downloaded from `Valgorithms/rigmesh-network` CI run `51946313877` (PR #6, commit `a535214`, `SHA256: 3B59BBDBB562E7C5E41D653228F8662B8468075CC8B2089F69A22891B8CAA1A6`) exited `0` (`rigmesh_tun_bridge self-test OK`).

### Untested / Remaining Items

- Live Windows Wintun adapter creation (`WintunCreateAdapter`) is `untested` (requires Administrator privileges, `wintun.dll` on the DLL search path / beside `rigmesh_tun_bridge.exe`, and external OS IP/route configuration).
- Android `RigmeshHostStreamService` (`UDP :45120`) currently has no `WakeLock`/`WifiLock` — under Battery Saver/screen lock it timed out on a subsequent H.264 capture attempt while ICMP and the TCP VPN stayed up.
- Android UI (`MainActivity.kt`) does not yet expose a `lan_forward` button (tested server/client SDK on Windows only; Android `v0.14.4` UI tests `loopback`, `rekey`, `internet_proxy`, and `vpn_exit`).
