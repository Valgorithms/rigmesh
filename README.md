# rigmesh

OS-agnostic distributed hardware-sharing and remote-control framework built on **PHP 8.6 + ReactPHP**, **DiscordPHP**, a native **C11 Vulkan ICD proxy**, an **Android Kotlin APK**, and pluggable **Python ML workers**, organized as independently reusable `git submodule` repositories.

## Architecture (Modular Submodules)

| Layer | Submodule | Role |
|---|---|---|
| **0** | `components/rigmesh-protocol` | Versioned RM01 binary wire framing, DTOs/enums (including `OsEnvironment::Android`, `DeviceKind::VirtualPool`, release/update contracts), `Verdict` (`benefits`/`does_not_benefit`/`unknown`), privacy sanitizer (PHP + zero-dep Python) |
| **1** | `components/rigmesh-env` | OS-agnostic PHP 8.6 version enforcement, Android OS detection, managed `php.ini` builder, `AutoUpdater` (GitHub Releases + SHA-256 + atomic rollback), Composer & pluggable toolchain doctor |
| **1** | `components/rigmesh-security` | Ed25519 identity, one-time pairing, rate limiting, mutual-auth X25519+Ed25519 handshake, XChaCha20-Poly1305 AEAD, capability-scoped `SharePolicy` |
| **1** | `components/rigmesh-placement` | Pure-math benchmark-driven placement verdicts (`unknown` stays local by default), contention relief, hysteresis, backoff, and failover |
| **1** | `components/rigmesh-hardware` | Runtime CPU/iGPU/dGPU/NPU discovery, telemetry, and loopback RM01 worker backends (OpenVINO/CPU) |
| **2** | `components/rigmesh-transport` | Pluggable `local`, encrypted `tcp`, `bluetooth`, and deterministic `sim` transports + Wi-Fi/router discovery + cross-OS signal/process runtime |
| **2** | `components/rigmesh-discord` | DiscordPHP sanitized log sink and capability-gated remote management plane (`status`, `inventory`, `doctor`, `stop`, `pool`, `vgpu-switch`, `update-check`, `update-apply`) |
| **3** | `components/rigmesh-bench` | Synthetic workload archetypes, load stressors, WSL2 `tc netem` profiles, accuracy gate, provenance-labeled contributor benchmarks |
| **3** | `components/rigmesh-vgpu` | `VirtualGpuPool` coordinator, host-mirrored shadow resources, live frame-boundary backend hot-switching, native C11 Vulkan ICD proxy, and anti-cheat remote-stream fallback planner |
| **3** | `components/rigmesh-android` | Kotlin/Gradle Android APK worker & pool client with wire-compatible RM01 + AEAD crypto, Vulkan/GLES/NNAPI discovery, battery/thermal guardrails, and verified GitHub Releases APK self-updater |
| **3** | `components/rigmesh-storage` | Confined storage shares (`PathConfinement`, `JailedFilesystemStore`), content-addressed chunk store, replicated `VirtualStoragePool`, and incremental `CheckpointSyncService` |
| **3** | `components/rigmesh-ram` | Cross-OS `MemoryPressureMonitor`, LZ4/zlib-capable `LocalRamSlab`, replicated `VirtualRamPool`, `RamCacheStore`, and loopback `NbdBlockServer`/`IscsiBlockServer` bridges |
| **3** | `components/rigmesh-peripherals` | Low-latency 54-byte `RMHI` v1 UDP peripheral datagram codec, capability-scoped `PeripheralServer`, `FocusRouter`, and cross-OS C11 `rigmesh_hid_bridge` (`SendInput` / `/dev/uinput`) |
| **3** | `components/rigmesh-stream` | Low-latency `RMMS` v1 media packet codec, out-of-order `FrameReassembler` with IDR recovery signaling, adaptive bitrate `StreamPresets`, and hardware capture/encode probing |
| **3** | `components/rigmesh-audio` | Multi-bus DSP `AudioMixerEngine`, `AudioPacketCodec` + `ImaAdpcmCodec`, adaptive `AudioJitterBuffer`, `AudioSceneManager`, and `WavRecorder` |
| **3** | `components/rigmesh-jobs` | Durable job queue (`JobManager`), strict allowlisted `CommandSpec`/`JobManifestLoader`, cross-OS non-blocking `AllowlistedProcessRunner`, `TcpRemoteJobForwarder`, and bounded-concurrency `JobDispatcher` |
| **3** | `components/rigmesh-client-php` | Reusable **PHP 8.2+** async RM01 loopback IPC client SDK (`RigmeshIpcClient`, `IpcDiscovery`, `PrivacyRedactor`, `HashChainAuditTrail`, `JsonStateBackup`, `ClientSelfTest`) shared across PHP 8.2–8.6 apps and bots |
| **3** | `components/rigmesh-capture` | Off-screen window capture host helper (`offscreen` default preserving GPU plane masters), integer-scale crop, shell-free `ffmpeg` builders, automated Take QA (FPS/hold/flash at playback speed), `BeatGrid`, `CutlistPlanner`, and `CaptureJobRunner` |
| **3** | `components/rigmesh-byond` | BYOND toolchain discovery, content-addressed `HermeticBuilder`, backward-compatible `request.txt` `DirectorHandshake`, multi-cam `DreamSessionSupervisor` with disconnect auto-retry, `StoryboardScheduler`, and `ByondJobRunnerRegistrar` |
| **3** | `components/rigmesh-network` | Scoped multiplexed AEAD tunnels, allowlisted LAN-peripheral forwarding, loopback `SOCKS5`/`HTTP CONNECT` exit-node proxies, adaptive public-network encryption (`RIGMESH-HS-V2` multi-cipher + bucketed padding + outer TLS 1.3 + directional rekey), SSRF/DNS-rebinding defense, and `ExitNodePool` failover |
| **3** | `components/rigmesh-video` | OS-agnostic video and still-image probing (`MediaProbe`, `CodecCapabilityProbe`), `TranscodeSpec`, GOP/keyframe-aligned `ChunkPlanner`, shell-free `FfmpegPipelineBuilder` (including lossless PNG/TIFF/`rawvideo` frame extraction), `FrameQualityAnalyzer`/`SceneCutAnalyzer`, default-closed `VideoPolicy` with opt-in forensic `OpticalVibrationAnalyzer` (zero-dep Python 3 worker), and `VideoJobRunner` (`video.*` workloads) |
| **3** | `components/rigmesh-ml` | Distributed ML model registry (`ModelRegistry`, atomic manifests, mandatory SHA-256 verification), default-closed `MlPolicy` (unsafe pickle denial, `PathConfinement` jail), binary `RM01` tensor wire codec (`TensorBuffer`, `TensorWireCodec`), `DeviceSelector` (`npu` > `dgpu` > `igpu` > `cpu`), pure-PHP `PhpLinearBackend`, ReactPHP `LoopbackMlWorkerClient`, zero-dep Python 3 worker (graceful optional `openvino`/`onnxruntime`/`torch` probing), and `MlJobRunner` (`ml.*` workloads) |
| **3** | `components/rigmesh-build` | Content-addressed hermetic build runner (`HermeticBuilder`, canonical SHA-256 `BuildKey`), default-closed `BuildPolicy` (`PathConfinement` workspace jail, toolchain allowlist, digest checks on read), `BuildArtifactCache` (`SHA256SUMS.txt` + `build-manifest.json` + prune), cross-OS `ProcOpenBuildRunner`, built-in toolchain adapters (`generic`, `cmake`, `godot`, `byond`), and `BuildJobRunner` (`build.*` workloads) |
| **3** | `components/rigmesh-mcp` | Fail-closed JSON-RPC 2.0 stdio MCP server framework (`McpServer`, `McpToolDefinition`, `McpSanitizer`) reusable across Rigmesh and external PHP apps |
| **3** | `components/rigmesh-web` | RFC 6455 WebSocket framing (`WsFrameCodec`), loopback/LAN `HostClassifier`, binary viewer control/media codec (`ViewerControlCodec`), and hardened `LoopbackAuthHelper` |
| **3** | `components/rigmesh-stream-avatar` | Opt-in loopback-only `RM01` Stream Avatar control bridge (`StreamAvatarBridge`, `LoopbackRm01ClientInterface`, `LoopbackRm01Client`) with secret/media scrubbing and DiscordPHP router wiring |
| **3** | `components/rigmesh-doctor` | Fail-closed host & mesh diagnostic and self-healing runner (`DoctorRunner`, `StateIntegrityCheck`, `AuditChainCheck`, `StaleLocksCheck`, `GitHygieneCheck`) with risk-tiered remediation |

## Virtual Pooled GPU: Honest Boundaries

- Applications targeting Vulkan (or DXVK/Zink without anti-cheat) see a single virtual GPU (`Rigmesh Virtual Pooled GPU`) backed by host-mirrored shadow resources, enabling live frame-boundary switching across local, LAN, and Android GPUs without restarting the application.
- Games protected by anti-cheat (e.g., Easy Anti-Cheat in Brawlhalla PC) block unsigned user-space Vulkan/DirectX hooks. `RemoteStreamFallbackPlanner` detects and refuses direct injection for anti-cheat targets, emitting a hardware-encoded remote-render stream specification instead.

## Auto-Updating & Automated CI Releases

- Distributable `rigmesh*` repositories include `.github/workflows/release.yml` to run verification tests and automatically publish SemVer GitHub Releases (with source/binary/APK artifacts, `release-manifest.json`, and `SHA256SUMS.txt`) when Conventional Commits (`feat:`, `fix:`, `perf:`, breaking changes) merge to `master`.
- `rigmesh-env`'s `AutoUpdater` and `rigmesh-android`'s `GitHubApkUpdater` verify `SHA256SUMS.txt` digests before applying updates, and `AutoUpdater` rolls back automatically if a post-update health check fails.

## Quick Start (Submodule Usage)

```bash
git clone --recursive https://github.com/Valgorithms/rigmesh.git
cd rigmesh
composer install
composer test
```

Consume as a submodule in another project (either the full umbrella or any individual `Valgorithms/rigmesh-*` repository), e.g., Python applications use `sdks/python/rigmesh_sdk` against `Node::startLocalIpcServer()`:

```bash
git submodule add https://github.com/Valgorithms/rigmesh.git external/rigmesh
git submodule update --init --recursive
```

## Documentation & Benchmarks

- Rigmesh Cloud coordination & merge order: [docs/COORDINATION.md](docs/COORDINATION.md)
- Two-machine Wi-Fi-first setup (no Ethernet / no port forwarding required): [docs/TWO_PC_SETUP.md](docs/TWO_PC_SETUP.md)
- Measured Aurora Windows local report (`provenance: measured`, `os_env: windows`): [benchmarks/results/aurora-windows-measured.json](benchmarks/results/aurora-windows-measured.json)
- Measured Aurora WSL2 local report (`provenance: measured`, `os_env: wsl2`): [benchmarks/results/aurora-wsl2-measured.json](benchmarks/results/aurora-wsl2-measured.json)
- Calibrated network sweep matrix (`provenance: simulated`): [benchmarks/results/network-sweep-simulated.json](benchmarks/results/network-sweep-simulated.json)

## Security & Privacy

- Nothing listens on the network by default (`SharePolicy::localOnly()`).
- Never commit `.env`, Discord tokens, SSIDs/BSSIDs, MAC/IP addresses, hostnames, or usernames.
- See `AGENTS.md` for workflow, single-worktree, offline-tests-first, Rigmesh Cloud coordination, and PHP-latest policies.

## License

MIT — see [LICENSE](LICENSE).
