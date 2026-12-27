# Hardware & WAN Validation Checklist (Windows Desktop + Two-Network)

This checklist turns the remaining `untested` items from cloud CI into `measured` local results without leaking IPs, SSIDs, hostnames, or usernames into public repos.

## 1. Prerequisites

1. **PHP 8.6.x** with `curl`, `mbstring`, `openssl`, `sockets`, `sodium`, `zip`, `zlib` enabled (`php components/rigmesh-env/bin/rigmesh-env doctor`).
2. **Composer 2.x** and `composer install` inside `rigmesh`.
3. **CMake + Visual Studio Build Tools (MSVC)** *(optional)* — only needed to build `rigmesh_hid_bridge.exe` and `rigmesh_tun_bridge.exe` from source; otherwise `scripts/validate-windows.ps1` (and `php bin/rigmesh update-binaries`) auto-download the latest prebuilt `rigmesh-hid-bridge-*-windows-x86_64.exe` from `Valgorithms/rigmesh-peripherals` and `rigmesh-tun-bridge-*-windows-x86_64.exe` from `Valgorithms/rigmesh-network` releases and verify them against `SHA256SUMS.txt`.
4. **ffmpeg** on `PATH` with your GPU vendor encoder (`hevc_nvenc`/`h264_nvenc`, `h264_amf`, `h264_qsv`, or `libx264`).
5. *(Optional, for live Windows virtual gamepad)* Install **ViGEmBus** separately — `hid_bridge_win32.c` reports gamepad status as `vigembus-untested` until wired to a live ViGEmBus target.

## 2. One-Command Baseline Validation (Windows PowerShell)

```powershell
.\scripts\validate-windows.ps1 -Samples 10 -OutFile .\validation-local.json
```

If CMake is present, this builds `components\rigmesh-peripherals\native\hid_bridge\build\Release\rigmesh_hid_bridge.exe` and `components\rigmesh-network\native\tun_bridge\build\Release\rigmesh_tun_bridge.exe` and runs `ctest -C Release --output-on-failure -V`; otherwise it downloads and SHA-256-verifies the latest prebuilt Windows binaries (pass `-SkipHidDownload` / `-SkipTunDownload` for fully offline runs). It then runs `php bin/rigmesh validate-hardware` and prints a pass / untested / fail checklist table. Loopback baseline runs report `public_wan_tested: false` and `provenance: "measured"` with all IP addresses redacted as `[REDACTED]`.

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
- **Native C11 TUN bridge releases & offline self-test (`measured`, `windows`):** `Valgorithms/rigmesh-network` publishes prebuilt Linux (`rigmesh-tun-bridge-<tag>-linux-x86_64`) and Windows (`rigmesh-tun-bridge-<tag>-windows-x86_64.exe`) binaries with `release-manifest.json` and `SHA256SUMS.txt` (`v0.4.0`, `v0.5.0`, and `v0.5.1` with `select()` Windows control-socket EOF teardown; 0 Node.js 20 CI annotations). Both `v0.4.0` (`SHA256: 1e7581b2ca073f5d1aa7b4752986e7707dd7481a6afd2e4053877b3d577a4558`) and `v0.5.1` (`SHA256: c24687d066ccce48eaf3ae7437569a5cbcbac8c4d8e1bac2027bf34367c6721d`) passed `--self-test` (`EXIT=0`).
- **Windows `serve-network` TCP `:45130` & outer TLS 1.3 `:45131` re-test (`measured`, `windows`, PHP 8.6.1, isolated state):** plain TCP `:45130` handshake `6.95 ms` (`xchacha20-poly1305`, `256B` padding) + 64 KB `echo` (`3.84 ms`, `16.27 MiB/s`); outer TLS 1.3 `:45131` handshake `6.50 ms` + 64 KB `echo` (`3.58 ms`, `17.47 MiB/s`) + directional rekey `epoch 0 -> 1` (`23.24 ms`) + post-rekey 4 KB `echo` (`3.24 ms`); SOCKS5 SSRF blocks returned `0x02` (`1.56–1.92 ms`) and live public egress returned `HTTP/1.1 200 OK` (`90.26 ms`); `VpnExit` (`async_echo`) echoed public IPv4/IPv6 packets and dropped SSRF TCP:80 with sanitized `vpn_drop_breakdown: {"ssrf_blocked:tcp:80":1}` and zero IPs in logs.
- **Live elevated Windows Wintun L3 VPN E2E (`measured`, `windows`, `is_admin: true`, `wintun.dll` beside `rigmesh_tun_bridge.exe`, outer TLS 1.3 + `xchacha20-poly1305` + `256B` padding, scoped `/32` test routes):**
  - **Client-side Wintun (`rigmesh-cli-test`, `"Rigmesh Tunnel"`, MTU `1420`):** real Windows UDP:443 round-trip and ICMP echo round-trip passed (`v0.4.0`: UDP `45.8 ms`, ICMP `21 ms`; after `v0.5.1` `select()` downlink/EOF fix: UDP `19.33 ms`, ICMP `5 ms`), while disallowed port-22 UDP (`policy_denied:udp:22`), RFC 1918 SSRF UDP (`ssrf_blocked:udp:443`), and Windows kernel interface chatter (`mDNS`/`SSDP`/`LLMNR`/`NetBIOS`/`IGMP`/`ICMPv6`, 71–72 packets) were cleanly dropped into IP-free `vpn_drop_breakdown`.
  - **Server-side Wintun (`rigmesh-srv-test`, `"Rigmesh Tunnel"`, MTU `1420`):** bidirectional real Windows socket ↔ `NetworkServer`'s `NativeTunBridgeAdapter` (`WintunReceivePacket` + `WintunSendPacket`) round-trip passed (`v0.4.0`: `61.34 ms`; `v0.5.1`: `60.12 ms`), with SSRF TCP:80 and disallowed TCP:22 dropped before Wintun injection and permitted public UDP:443 injected cleanly; both temporary adapters and `/32` routes cleaned up cleanly on exit.
  - **Host-level Windows WinNAT public internet L3 VPN egress (`rigmesh-exit-test`, `v0.5.1`, temporary scoped `New-NetNat` on `10.200.204.0/24` + IPv4 forwarding, `measured`, `windows`, `is_admin: true`):** outer TLS 1.3 + `xchacha20-poly1305` + `256B` padding handshake (`23.86 ms`), live public DNS query (`UDP:53` → `1.1.1.1:53`, `example.com` `A`: `NOERROR`, `2` answers, `60.65 ms`), live public ICMP echo (`1.1.1.1`, `60.65 ms`), and live public TCP `SYN`/`SYN-ACK` (`1.1.1.1:443`, followed by clean `RST`, `60.55 ms`) all passed end-to-end through Wintun + WinNAT while live SSRF (`ssrf_blocked:tcp:80`) and disallowed port (`policy_denied:tcp:22`) probes were dropped on `NetworkServer` before reaching Wintun/WinNAT. Full cleanup verified (`New-NetNat` removed, Wintun adapter removed, egress NIC `Forwarding` restored to original `Disabled`, post-cleanup host internet verified OK).
- **Android `v0.18.2` × Windows LAN (`measured`, `android` × `windows`, driven live via Rigmesh MCP + `serve-network` outer TLS 1.3 `:45131`):**
  - **`HostPowerLocks` & `keep_awake` under screen lock (`RigmeshNodeService`, TCP `:45120`, ASUS `Ultra durable` power-saving mode active on AC power):** while locked behind Android `Keyguard` (`com.android.systemui`), `10/10` authenticated TCP probes succeeded (`0%` loss, `min 57.14 ms`, `median 108.58 ms`, `max 153.19 ms`) with `keep_awake: {active: true, pref_enabled: true}`; bounded remote lease `agent_keep_awake` (`60 s` grant → `0 s` revoke), hash-chained `agent_audit_verify` (`731` entries, `verified: true`), and agent workspace file-jail round-trip (`write`/`read`/`delete` 40 B exact SHA-256 match + `../escape.txt` traversal denial) all passed.
  - **`RigmeshHostStreamService` (`UDP :45120`, `576x1280` Video + Touch with `Wake+WiFi+Screen lock` held, ASUS `Ultra durable` mode active on AC power):** `10/10` authenticated UDP probes (`stream_status` `android-mediacodec-h264` + `ping`) succeeded (`0%` loss, `min 23.84 ms`, `median 50.81 ms`, `max 86.52 ms`); `peripheral_status` returned `android-accessibility`, `live_input: true` (`19.38 ms`); live MediaCodec H.264 `stream_open` (`139.15 ms`) → `RMMS` v1 UDP capture reassembled `28` complete H.264 frames (`2` IDR keyframes, first IDR `71,134` B in `291.19 ms`, `171,052` B across `155` datagrams in `2.5 s`) with `stream_request_idr` and `stream_close` both OK.
  - **`MainActivity` `lan_forward` UI & `:10809` local forwarder (`xchacha20-poly1305`, `256B` padding, outer TLS 1.3 `:45131`):** positive check (`Check LAN Forward Route`, allowlisted LAN port `45139`) passed (`hs=162.9 ms`, `open=35.6 ms`, `TLS=true`); negative control (non-allowlisted LAN port `45140`) returned `LAN forward rejected: policy_denied`; `Start Local LAN Forward (:10809)` bound `127.0.0.1:10809` (`serve-network` confirmed `active_peers: 1`) and tore down cleanly via `Stop Local LAN Forward`.
  - **Full 5-stage `Run Live Network Self-Test`:** handshake `100.8 ms`, 76 KB echo `41.9 ms` (`29.75 Mbps`), directional rekey `epoch 0 -> 1` OK, SOCKS5 SSRF guard (`0x02`) OK, SOCKS5 egress (`HTTP/1.1 200 OK`), `VpnExit` (`pub_echo=OK`, `ssrf_dropped=OK`), and `LanForward` (`50.1 ms` OK); Windows `serve-network` stats matched (`bytes_tx=78189`, `bytes_rx=77934`, `vpn_dropped_packets=1`, `vpn_drop_breakdown: {"ssrf_blocked:tcp:443":1}`).
- **Bluetooth PAN & RFCOMM SPP stack validation (`measured` native bridge/SDP + `simulated` full stream E2E, 2026-12-27):**
  - **Prebuilt C11 `rigmesh_bt_bridge` releases (`Valgorithms/rigmesh-network` `v0.6.0`):** GitHub Actions CI built and `ctest --self-test` passed both Linux (`rigmesh-bt-bridge-v0.6.0-linux-x86_64`, `22,064 B`, GCC `-Wall -Wextra -Wpedantic`, zero `libbluetooth-dev` dependency) and Windows (`rigmesh-bt-bridge-v0.6.0-windows-x86_64.exe`, `19,456 B`, MSVC Release, Win32 `AF_BTH` + `WSASetServiceA`) with `release-manifest.json` and `SHA256SUMS.txt`.
  - **Windows `update-binaries` & live physical Bluetooth radio SDP registration (`measured`, `windows`, two physical PCs):**
    - Primary Windows desktop (`Intel(R) Wireless Bluetooth(R)`): `php bin/rigmesh update-binaries --only=bt_bridge,tun_bridge` downloaded, SHA-256 verified, atomically installed, and `--self-test` health-checked `bt_bridge` `v0.6.0` (`EXIT=0`); live `--listen` bound RFCOMM `channel=4` and registered canonical Rigmesh SPP UUID `7a4b9c10-5e2d-4c8a-9b3f-1d6e8f0a2c41` in Windows SDP (`sdp=1`); `php bin/rigmesh serve-network --listen=off --tls-listen=off --bt-listen --profile=bluetooth` ran pure Bluetooth-only mode (`tcp_port: null`, `tls_port: null`, `listening_bluetooth: true`, `bluetooth_pan_enabled: true`) with clean zero-orphan process teardown.
    - Secondary Windows peer (`MediaTek Bluetooth Adapter`, driven via Rigmesh MCP): downloaded `rigmesh-bt-bridge-v0.6.0-windows-x86_64.exe`, verified exact `SHA256SUMS.txt` match, passed `--self-test` (`EXIT=0`), and live `--listen` bound RFCOMM `channel=4` with SDP registration (`sdp=1`).
    - Over-the-air Bluetooth SDP negative-control (`measured`, `windows` × paired `android` radio): dialing the paired Android handset with `rigmesh_bt_bridge.exe --connect-bt` + canonical SPP UUID completed over-the-air SDP lookup in `457.4 ms`, returned expected `WSAEADDRNOTAVAIL (10049)` (`EXIT=3`) while no RFCOMM server was listening on the phone, and logged `[REDACTED_MAC]` with zero raw BD_ADDR leakage.
  - **Android `v0.19.0` APK & offline piped-stream RFCOMM verification (`measured` CI + auto-updater verification):** `Valgorithms/rigmesh-android` `v0.19.0` passed `android-build` (including `BluetoothTransportTest` verifying end-to-end `NetworkTunnelClient.connectStreams()` handshake, AEAD, `net.open`/`net.ready`, 3,500 B echo across 1,024 B Bluetooth chunks, directional rekey, and MAC redaction) and `cross-runtime-interop`; on the physical Android handset, `GitHubApkUpdater` automatically detected, downloaded, and SHA-256 verified `v0.19.0` and staged the OS installer prompt after the active viewer stream ended.

### Untested / Remaining Items

- Unplugged (on-battery, off-charger) Android Battery Saver / Doze stress-testing of `HostPowerLocks` on `RigmeshNodeService` (`TCP :45120`) and `RigmeshHostStreamService` (`UDP :45120`) remains `untested` (the `Ultra durable` + screen-lock and live H.264 MediaCodec capture tests above were measured while the phone was charging on AC power, where Android/ASUS bypasses certain background-sync restrictions).
- Live over-the-air Android `v0.19.0` ↔ Windows `rigmesh_bt_bridge` RFCOMM SPP data transfer (`bluetooth_rfcomm`) remains `untested` on physical radios until a human taps **Update** on the Android OS Package Installer prompt and grants `BLUETOOTH_CONNECT` on the handset (OS security dialogs are intentionally never bypassed by automation).
- Live Windows 11 ↔ Android Bluetooth PAN NAP (`bluetooth_pan`) IP-over-Bluetooth tunnel transfer remains `untested` because Windows 11 does not expose a public non-GUI Win32/WinRT API to trigger `Connect using -> Access point` on `Bluetooth Network Connection`; Android Bluetooth tethering toggled cleanly (`Off -> Tethering -> Off`) and `BluetoothEndpoint` / `PathConnector` BT-PAN URI routing was verified offline (`simulated`).
