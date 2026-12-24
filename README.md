# rigmesh

OS-agnostic distributed hardware-sharing and remote-control framework built on **PHP 8.6 + ReactPHP**, **DiscordPHP**, and pluggable **Python ML workers**, organized as independently reusable `git submodule` repositories.

## Architecture (Modular Submodules)

| Layer | Submodule | Role |
|---|---|---|
| **0** | `components/rigmesh-protocol` | Versioned RM01 binary wire framing, DTOs/enums, `Verdict` (`benefits`/`does_not_benefit`/`unknown`), privacy sanitizer (PHP + zero-dep Python) |
| **1** | `components/rigmesh-env` | OS-agnostic PHP 8.6 version enforcement, managed `php.ini` builder, Composer & pluggable toolchain doctor |
| **1** | `components/rigmesh-security` | Ed25519 identity, one-time pairing, rate limiting, mutual-auth X25519+Ed25519 handshake, XChaCha20-Poly1305 AEAD, capability-scoped `SharePolicy` |
| **1** | `components/rigmesh-placement` | Pure-math benchmark-driven placement verdicts (`unknown` stays local by default), contention relief, hysteresis, backoff, and failover |
| **1** | `components/rigmesh-hardware` | Runtime CPU/iGPU/dGPU/NPU discovery, telemetry, and loopback RM01 worker backends (OpenVINO/CPU) |
| **2** | `components/rigmesh-transport` | Pluggable `local`, encrypted `tcp`, `bluetooth`, and deterministic `sim` transports + Wi-Fi/router discovery + cross-OS signal/process runtime |
| **2** | `components/rigmesh-discord` | DiscordPHP sanitized log sink and capability-gated remote management plane |
| **3** | `components/rigmesh-bench` | Synthetic workload archetypes, load stressors, WSL2 `tc netem` profiles, accuracy gate, provenance-labeled contributor benchmarks |

## Quick Start (Submodule Usage)

```bash
git clone --recursive https://github.com/Valgorithms/rigmesh.git
cd rigmesh
composer install
composer test
```

Consume as a submodule in another project (either the full umbrella or any individual `Valgorithms/rigmesh-*` repository), e.g., Python applications use `python/src/rigmesh_client` against `Node::startLocalIpcServer()`:

```bash
git submodule add https://github.com/Valgorithms/rigmesh.git external/rigmesh
git submodule update --init --recursive
```

## Documentation & Benchmarks

- Two-machine Wi-Fi-first setup (no Ethernet / no port forwarding required): [docs/TWO_PC_SETUP.md](docs/TWO_PC_SETUP.md)
- Measured Aurora Windows local report (`provenance: measured`, `os_env: windows`): [benchmarks/results/aurora-windows-measured.json](benchmarks/results/aurora-windows-measured.json)
- Measured Aurora WSL2 local report (`provenance: measured`, `os_env: wsl2`): [benchmarks/results/aurora-wsl2-measured.json](benchmarks/results/aurora-wsl2-measured.json)
- Calibrated network sweep matrix (`provenance: simulated`): [benchmarks/results/network-sweep-simulated.json](benchmarks/results/network-sweep-simulated.json)

## Security & Privacy

- Nothing listens on the network by default (`SharePolicy::localOnly()`).
- Never commit `.env`, Discord tokens, SSIDs/BSSIDs, MAC/IP addresses, hostnames, or usernames.
- See `AGENTS.md` for workflow, single-worktree, offline-tests-first, and PHP-latest policies.

## License

MIT — see [LICENSE](LICENSE).
