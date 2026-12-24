# rigmesh

OS-agnostic distributed hardware-sharing and remote-control framework built on **PHP 8.6 + ReactPHP**, **DiscordPHP**, and pluggable **Python ML workers**, organized as independently reusable `git submodule` repositories.

## Architecture (Modular Submodules)

| Layer | Submodule | Role |
|---|---|---|
| **0** | `components/rigmesh-protocol` | Versioned RM01 binary wire framing, DTOs/enums, `Verdict` (`benefits`/`does_not_benefit`/`unknown`), privacy sanitizer (PHP + zero-dep Python) |
| **1** | `components/rigmesh-env` | OS-agnostic PHP 8.6 version enforcement, managed `php.ini` builder, Composer & pluggable toolchain doctor |
| **1** | `components/rigmesh-hardware` | Runtime CPU/iGPU/dGPU/NPU discovery, telemetry, and loopback RM01 worker backends (OpenVINO/CPU) |
| **1** | `components/rigmesh-security` | Ed25519 identity, one-time pairing, mutual-auth AEAD sessions, capability-scoped `SharePolicy` *(M2)* |
| **1** | `components/rigmesh-placement` | Benchmark-driven placement verdicts, hysteresis, cooldowns, and failover/migration planner *(M3)* |
| **2** | `components/rigmesh-transport` | Pluggable `local`, `tcp`, `bluetooth`, `quic`, `sim` transports + automated discovery + cross-OS process/signal layer *(M2)* |
| **2** | `components/rigmesh-discord` | DiscordPHP sanitized log sink and capability-gated remote management plane |
| **3** | `components/rigmesh-bench` | Synthetic workload archetypes, load stressors, provenance-labeled contributor benchmarks *(M3–M4)* |

## Quick Start (Submodule Usage)

```bash
git clone --recursive https://github.com/Valgorithms/rigmesh.git
cd rigmesh
composer install
composer test
```

Consume as a submodule in another project (either the full umbrella or any individual `Valgorithms/rigmesh-*` repository):

```bash
git submodule add https://github.com/Valgorithms/rigmesh.git vendor-external/rigmesh
git submodule update --init --recursive
```

## Security & Privacy

- Nothing listens on the network by default.
- Never commit `.env`, Discord tokens, SSIDs/BSSIDs, MAC/IP addresses, hostnames, or usernames.
- See `AGENTS.md` for workflow, single-worktree, offline-tests-first, and PHP-latest policies.

## License

MIT — see [LICENSE](LICENSE).
