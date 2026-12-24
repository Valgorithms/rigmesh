# Rigmesh Cloud Coordination

**Rigmesh Cloud** is the remote Antigravity project managing this repository family — there is **no separate `rigmesh-cloud` GitHub repository**.

## Division of Responsibilities

| Environment | Owns |
|---|---|
| **Rigmesh Cloud (Linux VM)** | Offline PHP 8.6 + Python test suites, C11 Vulkan ICD proxy compilation & `libvulkan.so.1` loader verification, Kotlin/Gradle Android APK builds & wire-interop tests, CI/release workflow maintenance, and PR preparation. |
| **Local Desktop / Hardware Agent (Windows / Physical Devices)** | Real Windows runtime tests, physical CPU/iGPU/dGPU/NPU benchmarks (including OpenVINO/Vulkan), real Android phone APK installation & thermal/battery measurements, and anti-cheat compatibility checks. |

## Topological PR Merge Order

When changes span multiple repositories, merge and release in layer order:

1. Layer 0: `Valgorithms/rigmesh-protocol`
2. Layer 1: `Valgorithms/rigmesh-env`, `rigmesh-security`, `rigmesh-placement`, `rigmesh-hardware`
3. Layer 2: `Valgorithms/rigmesh-transport`, `rigmesh-discord`
4. Layer 3 / Platform: `Valgorithms/rigmesh-bench`, `rigmesh-vgpu`, `rigmesh-android`, `rigmesh-storage`, `rigmesh-ram`, `rigmesh-peripherals`, `rigmesh-stream`
5. Umbrella: `Valgorithms/rigmesh` (advance submodule pointers, run `offline-integration`)

## Before Starting Work

1. Inspect open PRs, branches, and issues across `Valgorithms/rigmesh*` so cloud and local sessions never edit the same branch or submodule concurrently.
2. Follow single-worktree and draft-to-ready PR rules in [AGENTS.md](../AGENTS.md).
3. Label every result honestly as `measured`, `simulated`, or `untested`, and specify `linux-native`, `wsl2`, `windows`, or `android`.
