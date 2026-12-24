# Two-Machine Setup (Desktop + Wi-Fi Laptop)

This guide covers sharing compute between a Windows desktop (e.g., Core i9 + discrete GPU) and a Windows laptop (e.g., Core Ultra + NPU) over **Wi-Fi**, with **no Ethernet requirement** and **no port forwarding** on ISP rental gateways (Cox / Spectrum).

## Prerequisites

1. **PHP 8.6.x** (latest stable branch; check with `php components/rigmesh-env/bin/rigmesh-env doctor`).
2. **Composer 2.x** and `composer install` in `rigmesh`.
3. **Python 3.11+** with OpenVINO (`pip install openvino numpy`) on any machine that runs ML workloads.
4. *(Optional, for remote logging & management)* Copy `.env.example` to `.env` locally with your own Discord bot token, application ID, owner user ID, and log channel ID. **Never commit `.env`.**

## Security Defaults

- Nothing listens on the network by default (`SharePolicy::localOnly()`).
- Each machine generates a persistent Ed25519 identity stored outside the repository with `0600` permissions.
- Pairing exchanges public keys explicitly using a single-use, time-bounded `PairingToken`.
- Traffic uses mutually authenticated X25519 + Ed25519 handshake and forward-secret XChaCha20-Poly1305 AEAD with monotonic replay protection.
- Worker policy controls allowed device kinds (e.g., `NPU` only), allowed workloads, max duty cycle, battery floor, and an instant emergency stop switch.

## ISP Rental Router Notes (Cox / Spectrum)

- Remote logging and management use **DiscordPHP** (outbound WebSocket/HTTPS), so **no router port forwarding** is required.
- `RouterCapabilityProbe` performs read-only UPnP discovery and never exposes unauthenticated ports to WAN.
- When testing Wi-Fi bands (`2.4`, `5`, `6` GHz including upper 6 GHz channels up to 7125 MHz, and Wi-Fi 7 `802.11be` where supported), use `WifiTelemetryParser` — SSIDs, BSSIDs, and MAC addresses are automatically stripped before logging or saving reports.

## Provenance Labeling

Every saved JSON report explicitly labels:
- `provenance`: `"measured"`, `"simulated"`, or `"untested"`
- `os_env`: `"windows"`, `"wsl2"`, or `"linux-native"`

WSL2 results must always stay labeled `"wsl2"` (not native Linux) because GPU runs over `/dev/dxg` paravirtualization and NPU/Wi-Fi/Bluetooth are unavailable inside WSL2.

## Verification Status

- Real local benchmarks on Aurora Windows (`benchmarks/results/aurora-windows-measured.json`) and WSL2 (`benchmarks/results/aurora-wsl2-measured.json`) are labeled `measured`.
- Calibrated network sweeps (`benchmarks/results/network-sweep-simulated.json`) are labeled `simulated`.
- Live two-PC Aurora <-> X16 Wi-Fi offload and live DiscordPHP gateway login (`rigmesh#3226`) remain `untested` until run with both machines online and authorized local `.env` credentials.
