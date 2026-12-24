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
