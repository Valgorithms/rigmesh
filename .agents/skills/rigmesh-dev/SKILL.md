---
name: rigmesh-dev
description: Develop, verify, and submit changes to Valgorithms/rigmesh covering RM01 wire framing, rigmesh.ipc.v1, extensible IPC and scoped network ops, AEAD TCP tunnels, HostMetrics, CheckpointSyncService, StreamPresets, cross-OS Windows discipline, offline verification, and repo hygiene.
---

# Rigmesh Developer Guide

Use this skill when modifying `Valgorithms/rigmesh` or coordinating umbrella changes across its `components/*` submodules. Check `AGENTS.md` and `docs/COORDINATION.md` before starting work.

## 1. Wire & IPC Contracts

### `RM01` Binary Framing
Defined in `components/rigmesh-protocol/src/Framing/FrameCodec.php` (`Valgorithms\Rigmesh\Protocol\Framing\FrameCodec`):

- **12-byte prefix:** 4-byte ASCII magic `RM01` + big-endian `uint32` header length + big-endian `uint32` payload length.
- **Body:** UTF-8 JSON header (`JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES`) followed by raw binary payload bytes.
- **Default limits:** `DEFAULT_MAX_HEADER_BYTES = 262_144` (256 KiB), `DEFAULT_MAX_PAYLOAD_BYTES = 16_777_216` (16 MiB).
- Use `drain(string &$buffer)` for streaming sockets and `decodeSingle(string $bytes)` for decrypted inner frames.

### Local IPC Discovery (`rigmesh.ipc.v1`)
Defined in `src/Service/IpcService.php` (`Valgorithms\Rigmesh\Service\IpcService`):

- **Loopback only:** `IpcService` strictly binds `127.0.0.1` (`Node::startLocalIpcServer()` accepts `127.0.0.1`, `localhost`, or `::1`).
- **State folder artifacts (written atomically via temp file + `rename()`):**
  - `ipc-token`: 64-character lowercase hex token from `bin2hex(random_bytes(32))` (`0600` on POSIX; relies on user-profile ACLs such as `%LOCALAPPDATA%` on Windows).
  - `ipc.json`: `schema: "rigmesh.ipc.v1"`, `host: "127.0.0.1"`, `port`, `pid`, `php_version`, `started_unix`, and `token_file: "ipc-token"`. **Never** embed the token in `ipc.json`.
- **Lifecycle:** Refuses to start if `ipc.json` points to an active process accepting TCP connections on loopback. `Node::stop()` removes `ipc.json` and `ipc-token` only if they still match the stopping service's `port` and `pid`.
- **Validation:** `IpcService::readInfo($stateDir)` rejects non-loopback hosts, invalid ports/PIDs, path traversal in `token_file` (`basename()` check), and wrong schema values.

### R1 Extensible Local IPC Ops
Defined in `src/Node.php` (`Node::registerIpcOp()`):

- Signature: `registerIpcOp(string $op, callable $handler): void` where `$handler` is `callable(Frame): (Frame|PromiseInterface<Frame>)`.
- Op names must match `/^[a-z][a-z0-9_.-]{0,63}$/D`. Duplicates and names in `Node::BUILTIN_IPC_OPS` are rejected with `InvalidArgumentException`.
- Auth `token` header is checked with `hash_equals()` before dispatch and stripped from the `Frame` passed to custom handlers.
- Built-in IPC ops (`Node::BUILTIN_IPC_OPS`):
  - Core: `status`, `inventory`, `metrics`, `doctor`, `explain`, `run`, `pool`, `vgpu-switch`, `update-check`, `capabilities`, `delegate`, `shutdown`.
  - Storage: `storage-shares`, `storage-list`, `storage-stat`, `storage-read`, `storage-write`, `storage-delete`, `storage-pool`, `storage-pool-put`, `storage-pool-get`.
  - RAM: `ram-pool`, `ram-region-create`, `ram-write`, `ram-read`, `ram-region-destroy`.
  - Guests / Peripherals / Stream: `guest-invite`, `guest-list`, `guest-kick`, `peripherals-status`, `peripherals-focus`, `peripherals-send`, `peripherals-release-all`, `stream-status`, `stream-open`, `stream-feedback`, `stream-request-idr`, `stream-close`.
  - Audio / Voice: `audio-{devices,state,meters,strip-set,bus-set,route-set,mix-minus,channel-create,channel-delete,scene-list,scene-save,scene-load,record-start,record-stop,stream-open,stream-close,read,write,panic-mute,engine-start,engine-stop,auto-bind}`, `voice_router_{roster,grant,revoke,status}`. Note: `audio-read` uses `frame_count` (1–16384, default 480); `bus:<busId>` reads directly without `audio-stream-open`.
- **Keep-alive IPC & Worker Hot Paths:**
  - `Node::startLocalIpcServer()` supports opt-in `'keep_alive' => true` on request headers (stripped alongside `token` before custom handlers): replies use `$conn->write()` instead of `$conn->end()` with serialized per-connection FIFO frame execution. Legacy single-shot clients, unauthorized requests, and `shutdown` still close cleanly via `$conn->end()`, and `Node::stop()` closes tracked IPC connections after sending any initiating `shutdown` reply.
  - `src/LocalRm01WorkerClient.php` uses a persistent keep-alive TCP connection (`TCP_NODELAY` best-effort), a serialized FIFO request queue, one-shot reconnect after an idle server disconnect, and idempotent `close()`.
- Thrown errors and rejected promises return `['error' => PrivacySanitizer::sanitizeString(...)]`.

### R3 Scoped Network Ops
Defined in `src/Node.php` (`Node::registerNetworkOp()`):

- Signature: `registerNetworkOp(string $op, CapabilityScope|callable $scope, callable $handler): void` where `$scope` is a fixed `CapabilityScope` or `callable(Frame): CapabilityScope`, and `$handler` is `callable(Frame, string): (Frame|PromiseInterface<Frame>)` receiving `($frame, $remotePeerId)`.
- Same op-name pattern (`/^[a-z][a-z0-9_.-]{0,63}$/D`); rejects duplicates and `Node::BUILTIN_NETWORK_OPS` (`capabilities`, `pool_status`, `ping`, `metrics`, `run`).
- `Node::guardIncomingNetworkFrame()` enforces:
  1. Caller exists in `TrustStore`.
  2. Scope resolution (`capabilities`, `pool_status`, `ping`, `metrics` require `CapabilityScope::Observe`; custom ops resolve their fixed or per-frame scope; default fallback is `$requiredScope`, e.g. `CapabilityScope::Compute`).
  3. `SharePolicy::authorize($peer, $effectiveScope, $context)` passes before handler invocation.
- `CapabilityScope` cases (`components/rigmesh-protocol/src/Enum/CapabilityScope.php`): `observe`, `compute`, `lifecycle`, `env_manage`, `control`, `storage_read`, `storage_write`, `storage_delete`, `ram_pool_read`, `ram_pool_write`, `stream_view`, `input_pointer`, `input_keyboard`, `input_gamepad`, `input_clipboard`, `wan_relay`.

### R6 Authenticated AEAD TCP Tunnels
Defined in `src/Tunnel/TunnelServer.php` and `src/Tunnel/TunnelClient.php` (`Valgorithms\Rigmesh\Tunnel`):

- **Handshake & encryption:** Mutual X25519 + Ed25519 `SessionHandshake` (`RIGMESH-HS-V1` transcript verified against `TrustStore`) establishing a forward-secret XChaCha20-Poly1305 AEAD `SecureSession` (`[8-byte uint64 seq || ciphertext+tag]`) with strict monotonic replay rejection on TCP (64-packet sliding window applies only to UDP/WAN).
- **Server (`TunnelServer`, started via `Node::startTunnelServer($allowedTargetPorts, $uri)`):**
  - Requires `SharePolicy::$networkEnabled`.
  - Verifies `CapabilityScope::Control` (under `NetworkScope::Lan`).
  - Enforces an explicit integer allowlist of target ports (`1024..65535`) and relays only to `127.0.0.1:<targetPort>`.
- **Client (`TunnelClient`):**
  - Binds local listeners strictly on `127.0.0.1` (`remotePort` in `1024..65535`).
- **Inner RM01 ops inside `op: "aead"` frames:** `tunnel.open`, `tunnel.ready`, `tunnel.data` (chunked at `MAX_CHUNK_BYTES = 65_536`), `tunnel.eof`, `tunnel.error`. Pre-ready early buffers are capped at `262_144` bytes.

## 2. Core Modules

### `HostMetrics`
Defined in `src/System/HostMetrics.php` (schema `rigmesh.host.metrics.v1`):

- Lightweight, non-blocking headroom sampler safe inside the single-threaded ReactPHP event loop.
- `parseMeminfo(string $raw)` uses CRLF-safe regexes (`/^MemTotal:\s+(\d+)\s+kB\r?$/m`, preferring `MemAvailable` over `MemFree`, rounded to 0.1 MB).
- Logical cores: `NUMBER_OF_PROCESSORS`, `/proc/cpuinfo` on Linux, or `sysctl -n hw.ncpu` on Darwin.
- Free disk space: `disk_free_space()`; **never** includes raw filesystem paths in output.
- Returns `null` honestly when a metric cannot be measured quickly in-process (e.g., Windows memory never calls `wmic` or PowerShell).
- Sets `provenance` to `measured` when at least one metric is present, otherwise `untested` (unless overridden).

### `CheckpointSyncService`
Defined in `components/rigmesh-storage/src/CheckpointSyncService.php` (schema `rigmesh.storage.sync_plan.v1`) and wired opt-in via `Node::configureCheckpointSync(CheckpointSyncService $service)`:

- Registers both local IPC ops and R3 network ops:
  - `storage.sync_plan` (`CapabilityScope::Observe`) — moves `files` JSON into the frame payload if the serialized plan exceeds `200_000` bytes.
  - `storage.pull_chunks` (`CapabilityScope::Observe`) — returns binary payload framed as `encoding: "rm01.chunk_batch.v1"` with `chunks_index`, `missing`, and `deferred`.
  - `storage.commit_checkpoint` (`CapabilityScope::Control`).
- **Invariants:**
  - Strict `PathConfinement` with full symlink rejection, absolute-path rejection, internal staging directory blocking, and sensitive-file denial.
  - Commit-marker gating (`required_marker`): `sync_plan` returns `ready: false` and `commit_checkpoint` refuses to commit if the marker is missing.
  - Deterministic sorted directory walk and SHA-256 content-addressed chunk deduplication in `LocalChunkStore` (`MIN_CHUNK_BYTES = 4_096`, `DEFAULT_CHUNK_BYTES = 262_144`, `MAX_CHUNK_BYTES = 1_048_576`, `DEFAULT_MAX_BATCH_BYTES = 4_194_304`, `MAX_BATCH_BYTES = 16_777_216`).
  - Per-chunk and per-file SHA-256 verification inside hidden `.rigmesh-stage-<checkpointId>-<rand>` before cross-OS atomic directory swap (existing target renamed to `.rigmesh-old-<checkpointId>-<rand>`, staged dir renamed into place, backup restored on failure, old dir deleted after success).

### `rigmesh-jobs` & `rigmesh-client-php`
- **`components/rigmesh-jobs` (`Valgorithms\Rigmesh\Jobs\*`):** Provides `JobManager`, `CommandSpec`, `JobManifestLoader` (`rigmesh.jobs.manifest.v1`), `AllowlistedProcessRunner` (cross-OS temp-file stdout/stderr tailing with process-tree kill on cancel/timeout), `RunnerRegistry`, `TcpRemoteJobForwarder`, and `JobDispatcher`. Wired into `Node::configureJobDispatcher()` and `bin/rigmesh serve` (`--jobs-file`, `--jobs-config`, `--jobs-concurrency`). Exposes `job.workloads` (`Observe`) alongside `job.submit` (`Compute`), `job.status`/`job.logs`/`job.artifacts` (`Observe`), and `job.cancel` (`Control`).
- **`components/rigmesh-client-php` (`Valgorithms\Rigmesh\Client\*`):** Standalone PHP 8.2+ client SDK providing `Rm01Codec`, `IpcDiscovery`, `RigmeshIpcClient`, `PrivacyRedactor`, `ClientConfig`, `HashChainAuditTrail`, `JsonStateBackup`, and `ClientSelfTest` without requiring PHP 8.6.
- **Canonical Python SDK (`sdks/python/rigmesh_sdk/client.py`):** `RigmeshClient` is the single canonical Python RM01 client — persistent keep-alive (`keep_alive: True` when `persistent=True`, `TCP_NODELAY`, `connects` counter, one-shot reconnect, deadline-bounded lock wait across concurrent callers), `from_state_dir()` (`rigmesh.ipc.v1` with symlink refusal), `from_env_or_state_dir()`, `audio_read()` using `frame_count` (`frames` alias kept), `request()` alias, and full op coverage (`core`, `bsm_*`, `job_*`, `audio_*`, `stream_*`, `storage_*`, `ram_*`, `guest_*`, `peripherals_*`). `python/src/rigmesh_client/__init__.py` is a thin backwards-compatible re-export shim — never duplicate framing or op wrappers there.
- **`StreamAvatarBridge`, Discord 25-subcommand limit, & `RigmeshMcpServer`:** `Node::configureStreamAvatarBridge(StreamAvatarBridge $bridge)` connects strictly over loopback (`127.0.0.1`) via persistent `LocalRm01WorkerClient` and registers R1/R3 ops (`avatar.status`/`diagnose`/`chip` → `Observe`; `avatar.move`/`preset`/`stop` → `Control`, with `avatar.stop` unconditional and all responses scrubbed via `PrivacySanitizer`). Because Discord caps each top-level command at 25 subcommands (`rigmesh` already has 20 default / 24 with BSM), `rigmesh-discord` exports opt-in avatar commands under a separate root command (`CommandCatalog::AVATAR_ROOT_COMMAND = 'rigmesh-avatar'`, `includeAvatarOperatorCommands = false` by default). `RigmeshMcpServer` likewise keeps its default 8 tools unchanged when `$avatarBridge` is `null` and adds 6 opt-in `avatar_*` tools only when configured.
- **`components/rigmesh-capture` (`Valgorithms\Rigmesh\Capture\*`) & `components/rigmesh-byond` (`Valgorithms\Rigmesh\Byond\*`):** QA-gated off-screen filming pipeline (`CaptureSpec`, `FfmpegCommandBuilder`, `TakeQualityAnalyzer`, `BeatGrid`, `CutlistPlanner`, `CaptureJobRunner` for `capture.qa`/`remap`/`contact_sheet`/`assemble`; `ByondToolchain`, `HermeticBuilder`, `DirectorHandshake`, `DreamSessionSupervisor`, `StoryboardScheduler`, `ByondJobRunnerRegistrar` for `byond.build`/`film.session`/`film.batch`). See the `rigmesh-filming` skill before recording gameplay footage.

### `StreamPresets`
Defined in `src/Stream/StreamPresets.php` (schema `rigmesh.stream.preset.v1`):

- Aligns CLI, Desktop (`src/DesktopUi.html`), embedded WebGL2 viewer (`src/ViewerUi.html`), and external clients on preset IDs and caps (`160..3840` × `120..2160`, `15..120` fps, `500..50_000` kbps).
- `smooth-default`: 1280×720, 30 fps, 4,000 kbps H.264, `filter: "linear"`, `image_rendering: "auto"`, `integer_scale: false`, `audio: false` (`48_000` Hz `ima-adpcm`/`wasapi` metadata), `direct_input: true`, `input_mode: "pc"`.
- `byond-pixel-crisp`: 1280×720 (`tile_size_hint: 32`), 60 fps (`keyframe_interval_frames: 60`), 20,000 kbps H.264, `filter: "nearest"` (`gl.NEAREST` for both `TEXTURE_MIN_FILTER` and `TEXTURE_MAG_FILTER`), `image_rendering: "pixelated"` (CSS `.pixelated`), `integer_scale: true`, `audio: true` (`48_000` Hz `ima-adpcm`/`wasapi`), `direct_input: true`, `input_mode: "pc"`.
- Note: presets emit `provenance: "untested"` by default, and `toStreamProfile()` builds a `StreamProfile` with `AudioCodec::Opus`, 2 channels, `48_000` Hz.

## 3. Cross-OS Windows Discipline

- **PHP version:** Support only the latest stable PHP (`^8.6`, `ext-sodium` required).
- **ReactPHP `Connector`:** Always pass `['dns' => false, ...]` when dialing loopback or literal IPs (see `TunnelServer`, `TunnelClient`, `LocalRm01WorkerClient`).
- **`proc_open`:** Inherit the parent environment by passing `null` for `$env_vars`, use array command syntax, and pass `['bypass_shell' => true]` so Windows resolves system variables and binaries safely.
- **Line endings:** Use CRLF-safe regexes (`\r?$`) when parsing line-oriented text (e.g., `HostMetrics::parseMeminfo()`).
- **Forbidden on Windows / hot paths:**
  - NO `wmic` (or PowerShell spawns inside event-loop hot ops).
  - NO `pcntl` or POSIX-only signals; use `SignalController` and `rigmesh` cross-OS abstractions.
  - NO non-blocking anonymous pipes on Windows.
- **Honest provenance:** Label every benchmark or hardware result using `Provenance` (`measured`, `simulated`, `untested`) and exact `OsEnvironment` (`windows`, `linux-native`, `wsl2`, `macos`, `android`, `unknown`). Always label WSL2 runs `wsl2`, never `linux-native`.

## 4. Offline Verification Commands

Run offline tests locally before relying on CI or marking a PR ready. On Windows, always use `py -3` (never bare `python` or `python3`); system Python may not have `pytest`, so use `unittest`:

```bash
# PHP offline integration suite (phpunit, failOnWarning + failOnRisky)
composer test

# Python SDK, compatibility shim, and protocol tests (use `py -3` on Windows)
python3 -m unittest discover -s sdks/python/tests -v
PYTHONPATH=python/src python3 -m unittest discover -s python/tests -v
PYTHONPATH=components/rigmesh-protocol/python/src python3 -m unittest discover -s components/rigmesh-protocol/python/tests -v

# Syntax-check embedded <script> blocks in viewer/desktop HTML
python3 -c '
import pathlib, re, subprocess, tempfile
for html in ("src/ViewerUi.html", "src/DesktopUi.html"):
    text = pathlib.Path(html).read_text(encoding="utf-8")
    for block in re.findall(r"<script[^>]*>(.*?)</script>", text, re.S):
        if not block.strip():
            continue
        with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8") as tmp:
            tmp.write(block)
            tmp.flush()
            subprocess.run(["node", "--check", tmp.name], check=True)
    print(f"OK: {html}")
'
```

- **Non-symlinked Composer path repos (`"symlink": false`):** `composer.json` copies `components/rigmesh-*` into `vendor/valgorithms/<pkg>`. After bumping any submodule pointer (e.g., `rigmesh-discord`), delete the stale `vendor/valgorithms/<pkg>` directory and run `composer install` before local PHPUnit runs.

## 5. PR, Worktree & Hygiene Rules

- **Single worktree rule:** Use only one worktree per repository; delete a merged PR's worktree and all files in it before starting another.
- **PR-only & draft-to-ready flow:** All changes go through PRs against `master`. Keep PRs in draft until the offline test suite passes, then mark ready for review. Address valid CodeRabbit feedback before merging (do not wait if rate-limited).
- **Cross-repo coordination:** Inspect open PRs, branches, and issues across `Valgorithms/rigmesh*` and `docs/COORDINATION.md` first. Merge multi-repo work in topological layer order (`rigmesh-protocol` → Layer 1 → Layer 2 → Layer 3 → umbrella `rigmesh`).
- **Public repo hygiene:** Never commit secrets, Discord tokens, SSIDs/BSSIDs, MAC addresses, real LAN/WAN IPs (only loopback `127.0.0.1` / `::1` protocol literals), hostnames, usernames, or identifying machine paths in code, docs, logs, or results.
- **Staging bundles:** Only stage git bundles when pushing to the GitHub org returns HTTP 403; leave the branch committed cleanly so it can be pushed from an authorized environment.
