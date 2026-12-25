---
name: rigmesh-filming
description: Record reproducible, QA-gated in-game gameplay footage (especially BYOND DreamDaemon/DreamSeeker for Civ13 and Pocket Stronghold 13) using rigmesh-capture and rigmesh-byond with offscreen GPU rendering, hermetic build caching, disconnect auto-retry, slow-mo beat grids, and multi-PC orchestration.
---

# Rigmesh Filming (`rigmesh-capture` + `rigmesh-byond`)

Use `components/rigmesh-capture` and `components/rigmesh-byond` (instead of duplicating bespoke Win32/Python capture scripts) whenever filming isolated in-game footage across **Civ13**, **Pocket Stronghold 13**, or **Frontier Systems**.

## 1. Window Mode: Always Default to `offscreen`
- **`offscreen` (default):** Keeps the window on the real desktop parked past the right edge of all monitors (`compute_offscreen_origin`), no taskbar button, never activated. GPU plane masters, render targets, and filters render accurately (critical for Dream Seeker on BYOND 516.1693+).
- **`hidden`:** Separate unshown desktop. Dream Seeker skips plane masters and render targets there, so Civ13 maps draw incorrectly. Use only for non-graphical checks.
- **`visible`:** Standard window on the user's desktop.

## 2. Hermetic Builds & Cross-PC Reuse (`rigmesh-byond`)
- Use `ByondToolchain::discover($byondBinDir, $version)` — never hardcode user drive paths or symlinks.
- Use `HermeticBuilder` (`rigmesh.byond.build.v1`) to inject temporary staging probe `#include`s and map overrides without modifying tracked checkout files.
- Builds are cached content-addressed by `BuildKey` (`git_commit`, `byond_version`, `dme`, `probe_sha256`, `map_override`) as `(probe.dmb, probe.rsc, build-manifest.json)`. Sync cached bundles across PCs with `rigmesh-storage` `CheckpointSyncService` so you compile once and film on any paired worker.

## 3. Backward-Compatible Director Handshake
`DirectorHandshake` and `CaptureRequest` speak the exact file protocol already used by Civ13/PS13 world filming probes:
- `phase.json` (wait for `waiting_for_client`)
- `request.txt` (`still|take <name> <scale> <seconds> [extra...]`)
- `takes/<kind>_<name>.started` and `takes/<kind>_<name>.done` (atomic, symlink-safe)
- `answer.txt` (dialog auto-answer)
- `result.json`

Prepare isolated run folders via `DirectorHandshake::prepareRunDirectory(...)` (passing config line toggles such as `['#DAYNIGHT_CLIENT_TINT' => 'DAYNIGHT_CLIENT_TINT']`).

## 4. Automated Take QA Gate (`rigmesh-capture`, `rigmesh.capture.qc.v1`)
Every recorded take should pass `TakeQualityAnalyzer` (or the `capture.qa` `rigmesh-jobs` workload) using `ffmpeg` only (`framemd5` + `signalstats` — no `ffprobe` required):
- **Unique-frame FPS:** default `>= 22.0` unique fps.
- **Duplicate-frame hold:** default `<= 2` consecutive repeated frames.
- **Photosensitive flash rate:** default `<= 3.0` flashes/sec evaluated at **final film playback speed** (`playbackFps = captureFps / slowMoFactor`).
- Use `BeatGrid` + `CutlistPlanner` (`rigmesh.capture.cutlist.v1`) for BPM/bar timing and `FfmpegCommandBuilder` (shell-free array-form) for nearest-neighbor `scale=1920:1080:flags=neighbor`, slow-mo `setpts` remapping, contact sheets, and concat reel assembly.

## 5. Multi-Cam Continuity, Disconnect Auto-Retry & Multi-PC Scheduling
- **`DreamSessionSupervisor` (`rigmesh.byond.session_result.v1`):**
  - Attaches 1-to-N `CameraEndpointSpec` clients (`local` or `remote-tunnel` over `rigmesh` AEAD TCP tunnels) to one persistent `DreamDaemon` world so multiple angles/storeys of the same beat wave are filmed in a single pass with full world continuity.
  - Detects mid-take `DreamSeeker` disconnects (e.g., upper-floor turning disconnects), logs sanitized `camera_disconnect` entries under `incidents`, reconnects the dropped camera, and retries automatically up to `maxRetriesPerTake`.
  - Automatically retries `qc_failed` takes within budget before marking a take accepted.
- **`StoryboardScheduler` (`rigmesh.byond.storyboard.v1` -> `rigmesh.byond.schedule.v1`):**
  - Pins `continuity_group` shots into sequential single-world batches on one peer (no resets between takes).
  - Fans out independent acts/shots round-robin across available paired peers via `JobManager` (`byond.film.batch` with `target_peer`).
- **Job Workloads:**
  - `rigmesh-capture`: `capture.qa`, `capture.remap`, `capture.contact_sheet`, `capture.assemble` (`CaptureJobRunner::registerAll`).
  - `rigmesh-byond`: `byond.build`, `byond.film.session`, `byond.film.batch` (`ByondJobRunnerRegistrar::register`).

## 5b. Civ13 Multi-Storey & 2.5D Filming Checklist
Lessons verified from full 7-act / 42-shot offscreen filming on `maps/WIP/rave_venue.dmm`:
- **Standalone / WIP map lighting bootstrap:** Maps without a `/obj/map_metadata` datum leave `map = null`, stalling `ticker` in `GAME_STATE_PREGAME` so every `lighting_overlay` stays at `invisibility = 100` (rendering pitch black under `LIGHTING_MASK_PLANE` `BLEND_MULTIPLY` while additive `CONCERT_LIGHT_PLANE` beams still show). Follow `tests/free_view/hall_rate.dm`: instantiate `if (!map) new /obj/map_metadata/event_city` before `ticker.admin_started = TRUE; ticker.pregame_timeleft = 1`, disable `processes.time_of_day` / `TOD_may_automatically_change` / `config.daynight_on`, `spawn(0) update_lighting("Night", null, FALSE)`, wait on `created_lighting_corners_and_overlays && !processes.time_of_day_change.updating_lighting`, copy `maps/heights` into the run folder, and grant `GODMODE` to spawned actors.
- **2.5D camera mob must be `/mob/living/human`:** `client/New()` starts on `/mob/new_player`, and `code/modules/free_view/tilt.dm` (`hall_look()` / `hall_hide()`) early-returns unless `ishuman(owner.mob)`. Attach the filming client to an invisible `GODMODE` `/mob/living/human` (`alpha = 0`, `invisibility = INVISIBILITY_OBSERVER`, `density = FALSE`, `anchored = TRUE`), call `cam.update_lighting_plane()`, hide `HUD_PLANE` (`alpha = 0`), and switch storeys via `cam.loft_leave()` → `cam.forceMove(T)` → `storey_put_new(cam, storey)`.
- **Reset `free_view` bearing before returning to flat view:** `C.tilt_view(FALSE)` does not reset a rotated bearing. Call `C.free_view.turn_to(0, 360)` and settle before and after `tilt_view(FALSE)` so flat shots following 2.5D turns are north-up.
- **Map-pane settle after offscreen resize:** After placing/resizing the offscreen DreamSeeker window before a run's first take, wait (~3s) and poll `find_map(main_hwnd)` until consecutive bounds match; otherwise the first take can capture the right-hand chat sidebar.
- **Staging, DM probe hygiene, and scouting:** Skip `loft_stairs` and floor fixtures when spawning crowds; pass a real human mob to `attackby()` procs that call `user.visible_message()` (e.g., `confetti.attackby`); replace `#undef`'d file-local macros (e.g., `CONCERT_BEAT`, `CONCERT_LOOK_*`) with literals in external probes; never use C-style `{ ... }` or single-line `if (cond) stmt` in DM. Run a fast multi-bearing/multi-storey still scout pass first (also verifying sprite generators such as `create_concert.py --check` / `create_concert_solids.py --check`), and inspect contact sheets after each act before assembling the final video.

## 6. Provenance & Hygiene
- Label every result honestly (`measured`, `simulated`, or `untested`) and exact `OsEnvironment` (`windows`, `linux-native`, `wsl2`).
- Never commit secrets, tokens, hostnames, usernames, local machine paths, or copyrighted audio tracks.
- For preflight/dry-run validation of capture geometry without launching GUIs, run:
  ```bash
  py -3 components/rigmesh-capture/python/rigmesh_capture_host.py --mode offscreen --scale 4 --dry-run
  ```
