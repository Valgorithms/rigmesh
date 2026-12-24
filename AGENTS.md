# Repository Guidelines

- **Single worktree rule:** Use only one worktree at a time for this repository. After a PR is merged, delete its worktree and all files in it before starting another.
- **PR-only changes:** All changes go through pull requests against `master`.
- **Draft-to-ready flow:** Keep PRs in draft until the offline test suite has been run and passes, then mark ready for review. Address valid CodeRabbit feedback before merging, but do not wait if CodeRabbit is rate-limited.
- **Offline tests first:** Run the offline test suite locally before relying on CI. GitHub Actions CI is scoped strictly to verifying PRs do not break `master`.
- **Public repo hygiene:** Never commit secrets, Discord tokens, network names (SSIDs/BSSIDs), MAC/IP addresses, hostnames, usernames, or identifying machine data in code, logs, or committed results.
- **Latest PHP only:** Support only the latest stable PHP version (`^8.6`) and prioritize upgrading when newer PHP releases become available.
- **Honest provenance:** Label every benchmark or hardware result as `measured`, `simulated`, or `untested`, and label WSL2 runs as `wsl2`, never native Linux.
- **Cross-OS discipline:** Do not rely on POSIX-only signals, `pcntl`, or non-blocking anonymous pipes on Windows; use the cross-OS abstractions defined by `rigmesh`.
- **Rigmesh Cloud coordination:** Coordinate all cross-repo milestones with the **Rigmesh Cloud** Antigravity project via GitHub PRs, Issues, Releases, and [docs/COORDINATION.md](docs/COORDINATION.md). Before starting work on any `rigmesh*` repository, inspect open PRs, branches, and issues across `Valgorithms/rigmesh*` to avoid conflicting worktrees; use cloud runs for offline Linux/PHP/Vulkan-ICD/Android-APK builds and local desktop sessions for real Windows/GPU/NPU/Android-device hardware measurements.