<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh;

use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Env\Updater\AutoUpdater;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;

/**
 * Downloads, SHA-256 verifies, atomically swaps, and health-checks prebuilt native binaries
 * (HID bridge, stream host, audio engine, TUN bridge, Bluetooth bridge, and optional Vulkan ICD proxy) published on GitHub Releases.
 */
final class NativeBinaryUpdater
{
    public function __construct(
        private readonly AutoUpdater $updater,
        private readonly string $repoRoot,
        private readonly OsEnvironment $osEnv,
    ) {
    }

    /**
     * @param list<array{
     *   id: string,
     *   repository: string,
     *   pattern: string,
     *   target_path: string,
     *   type?: string,
     *   health_check?: callable(string): bool
     * }>|null $targetsOverride
     * @return array<string, mixed>
     */
    public function sync(
        bool $includeVgpuIcd = false,
        bool $dryRun = false,
        ?array $targetsOverride = null,
    ): array {
        $targets = $targetsOverride ?? $this->defaultTargets($includeVgpuIcd);
        $results = [];
        $updatedCount = 0;

        foreach ($targets as $target) {
            $id = $target['id'];
            $repository = $target['repository'];
            $pattern = $target['pattern'];
            $targetPath = $target['target_path'];
            $type = $target['type'] ?? 'custom';
            $versionFile = $targetPath . '.version';
            $currentVersion = (is_file($targetPath) && is_file($versionFile))
                ? trim((string) file_get_contents($versionFile))
                : '0.0.0';
            if ($currentVersion === '') {
                $currentVersion = '0.0.0';
            }

            $check = $this->updater->check($repository, $currentVersion, $pattern);
            if ($check->status === 'error' || $check->status === 'no_release' || $check->status === 'skipped') {
                $results[$id] = [
                    'id' => $id,
                    'repository' => $repository,
                    'status' => $check->status,
                    'applied' => false,
                    'rolled_back' => false,
                    'current_version' => $currentVersion,
                    'latest_version' => $check->latestVersion,
                    'message' => $check->message,
                ];
                continue;
            }

            if (!$check->updateAvailable || $check->release === null) {
                $results[$id] = [
                    'id' => $id,
                    'repository' => $repository,
                    'status' => 'up_to_date',
                    'applied' => false,
                    'rolled_back' => false,
                    'current_version' => $check->currentVersion,
                    'latest_version' => $check->latestVersion,
                    'message' => $check->message,
                ];
                continue;
            }

            $release = $check->release;
            if ($release->assetName === null || $release->assetUrl === null) {
                $results[$id] = [
                    'id' => $id,
                    'repository' => $repository,
                    'status' => 'asset_missing',
                    'applied' => false,
                    'rolled_back' => false,
                    'current_version' => $currentVersion,
                    'latest_version' => $check->latestVersion,
                    'message' => 'No matching prebuilt binary asset found for this platform.',
                ];
                continue;
            }

            if ($dryRun) {
                $results[$id] = [
                    'id' => $id,
                    'repository' => $repository,
                    'status' => 'update_available',
                    'applied' => false,
                    'rolled_back' => false,
                    'current_version' => $currentVersion,
                    'latest_version' => $check->latestVersion,
                    'asset_name' => $release->assetName,
                    'sha256_present' => $release->sha256 !== null && $release->sha256 !== '',
                    'message' => "Would update to {$release->tagName} ({$release->assetName}).",
                ];
                continue;
            }

            $targetDir = dirname($targetPath);
            if (!is_dir($targetDir) && !mkdir($targetDir, 0750, true) && !is_dir($targetDir)) {
                $results[$id] = [
                    'id' => $id,
                    'repository' => $repository,
                    'status' => 'error',
                    'applied' => false,
                    'rolled_back' => false,
                    'current_version' => $currentVersion,
                    'latest_version' => $check->latestVersion,
                    'message' => 'Failed to create destination directory.',
                ];
                continue;
            }

            $stagingDir = $targetDir . DIRECTORY_SEPARATOR . '.rigmesh-staging-' . bin2hex(random_bytes(4));
            try {
                $verifiedPath = $this->updater->downloadAndVerify($release, $stagingDir);
                if ($this->osEnv !== OsEnvironment::Windows && in_array($type, ['hid_bridge', 'stream_host', 'audio_engine', 'tun_bridge', 'bt_bridge'], true)) {
                    @chmod($verifiedPath, 0755);
                }

                $healthCheck = $target['health_check'] ?? $this->buildDefaultHealthCheck($type);
                $swap = $this->updater->applyAtomically($verifiedPath, $targetPath, $healthCheck);

                if ($swap['applied']) {
                    if ($this->osEnv !== OsEnvironment::Windows && in_array($type, ['hid_bridge', 'stream_host', 'audio_engine', 'tun_bridge', 'bt_bridge'], true)) {
                        @chmod($targetPath, 0755);
                    }
                    file_put_contents($versionFile, (string) $check->latestVersion . "\n");
                    if ($type === 'vgpu_icd') {
                        $this->writeVulkanManifest($targetPath);
                    }
                    $updatedCount++;
                    $results[$id] = [
                        'id' => $id,
                        'repository' => $repository,
                        'status' => 'updated',
                        'applied' => true,
                        'rolled_back' => false,
                        'current_version' => $currentVersion,
                        'latest_version' => $check->latestVersion,
                        'asset_name' => $release->assetName,
                        'message' => "Updated to {$release->tagName}.",
                    ];
                } else {
                    $results[$id] = [
                        'id' => $id,
                        'repository' => $repository,
                        'status' => 'rolled_back',
                        'applied' => false,
                        'rolled_back' => $swap['rolled_back'],
                        'current_version' => $currentVersion,
                        'latest_version' => $check->latestVersion,
                        'asset_name' => $release->assetName,
                        'message' => (string) ($swap['error'] ?? 'Post-update health check failed.'),
                    ];
                }
            } catch (Throwable $e) {
                $results[$id] = [
                    'id' => $id,
                    'repository' => $repository,
                    'status' => 'error',
                    'applied' => false,
                    'rolled_back' => false,
                    'current_version' => $currentVersion,
                    'latest_version' => $check->latestVersion,
                    'asset_name' => $release->assetName,
                    'message' => PrivacySanitizer::sanitizeString($e->getMessage()),
                ];
            } finally {
                $this->removeDir($stagingDir);
            }
        }

        /** @var array<string, mixed> */
        return PrivacySanitizer::sanitizeArray([
            'schema' => 'rigmesh.binary.update.v1',
            'os_env' => $this->osEnv->value,
            'dry_run' => $dryRun,
            'updated_count' => $updatedCount,
            'results' => $results,
            'provenance' => Provenance::Measured->value,
        ]);
    }

    /**
     * Resolve canonical default targets matching the given binary IDs (with or without `rigmesh_` prefix).
     *
     * @param list<string> $ids
     * @return list<array{
     *   id: string,
     *   repository: string,
     *   pattern: string,
     *   target_path: string,
     *   type: string
     * }>
     */
    public function targetsForIds(array $ids, bool $includeVgpuIcd = false): array
    {
        if ($ids === []) {
            return [];
        }
        $normalized = [];
        foreach ($ids as $id) {
            $clean = strtolower(trim($id));
            if ($clean === '') {
                continue;
            }
            $normalized[$clean] = true;
            $stripped = preg_replace('/^rigmesh_/', '', $clean);
            if (is_string($stripped) && $stripped !== '') {
                $normalized[$stripped] = true;
            }
        }

        $selected = [];
        foreach ($this->defaultTargets($includeVgpuIcd) as $target) {
            $tid = strtolower($target['id']);
            if (isset($normalized[$tid]) || isset($normalized['rigmesh_' . $tid])) {
                $selected[] = $target;
            }
        }

        return $selected;
    }

    /**
     * @return list<array{
     *   id: string,
     *   repository: string,
     *   pattern: string,
     *   target_path: string,
     *   type: string
     * }>
     */
    private function defaultTargets(bool $includeVgpuIcd): array
    {
        $root = rtrim($this->repoRoot, '/\\');
        $targets = [];

        if ($this->osEnv === OsEnvironment::Windows) {
            $targets[] = [
                'id' => 'hid_bridge',
                'repository' => 'Valgorithms/rigmesh-peripherals',
                'pattern' => '/rigmesh-hid-bridge-.*-windows-x86_64\.exe$/',
                'target_path' => $root . DIRECTORY_SEPARATOR . 'components' . DIRECTORY_SEPARATOR . 'rigmesh-peripherals' . DIRECTORY_SEPARATOR . 'native' . DIRECTORY_SEPARATOR . 'hid_bridge' . DIRECTORY_SEPARATOR . 'build' . DIRECTORY_SEPARATOR . 'Release' . DIRECTORY_SEPARATOR . 'rigmesh_hid_bridge.exe',
                'type' => 'hid_bridge',
            ];
            $targets[] = [
                'id' => 'stream_host',
                'repository' => 'Valgorithms/rigmesh-stream',
                'pattern' => '/rigmesh-stream-host-.*-windows-x86_64\.exe$/',
                'target_path' => $root . DIRECTORY_SEPARATOR . 'components' . DIRECTORY_SEPARATOR . 'rigmesh-stream' . DIRECTORY_SEPARATOR . 'native' . DIRECTORY_SEPARATOR . 'stream_host' . DIRECTORY_SEPARATOR . 'build' . DIRECTORY_SEPARATOR . 'Release' . DIRECTORY_SEPARATOR . 'rigmesh_stream_host.exe',
                'type' => 'stream_host',
            ];
            $targets[] = [
                'id' => 'audio_engine',
                'repository' => 'Valgorithms/rigmesh-audio',
                'pattern' => '/rigmesh-audio-engine-.*-windows-x86_64\.exe$/',
                'target_path' => $root . DIRECTORY_SEPARATOR . 'components' . DIRECTORY_SEPARATOR . 'rigmesh-audio' . DIRECTORY_SEPARATOR . 'native' . DIRECTORY_SEPARATOR . 'audio_engine' . DIRECTORY_SEPARATOR . 'build' . DIRECTORY_SEPARATOR . 'Release' . DIRECTORY_SEPARATOR . 'rigmesh_audio_engine.exe',
                'type' => 'audio_engine',
            ];
            $targets[] = [
                'id' => 'tun_bridge',
                'repository' => 'Valgorithms/rigmesh-network',
                'pattern' => '/rigmesh-tun-bridge-.*-windows-x86_64\.exe$/',
                'target_path' => $root . DIRECTORY_SEPARATOR . 'components' . DIRECTORY_SEPARATOR . 'rigmesh-network' . DIRECTORY_SEPARATOR . 'native' . DIRECTORY_SEPARATOR . 'tun_bridge' . DIRECTORY_SEPARATOR . 'build' . DIRECTORY_SEPARATOR . 'Release' . DIRECTORY_SEPARATOR . 'rigmesh_tun_bridge.exe',
                'type' => 'tun_bridge',
            ];
            $targets[] = [
                'id' => 'bt_bridge',
                'repository' => 'Valgorithms/rigmesh-network',
                'pattern' => '/rigmesh-bt-bridge-.*-windows-x86_64\.exe$/',
                'target_path' => $root . DIRECTORY_SEPARATOR . 'components' . DIRECTORY_SEPARATOR . 'rigmesh-network' . DIRECTORY_SEPARATOR . 'native' . DIRECTORY_SEPARATOR . 'bt_bridge' . DIRECTORY_SEPARATOR . 'build' . DIRECTORY_SEPARATOR . 'Release' . DIRECTORY_SEPARATOR . 'rigmesh_bt_bridge.exe',
                'type' => 'bt_bridge',
            ];
            if ($includeVgpuIcd) {
                $targets[] = [
                    'id' => 'vgpu_icd',
                    'repository' => 'Valgorithms/rigmesh-vgpu',
                    'pattern' => '/rigmesh_vgpu_icd-.*-windows-x86_64\.dll$/',
                    'target_path' => $root . DIRECTORY_SEPARATOR . 'components' . DIRECTORY_SEPARATOR . 'rigmesh-vgpu' . DIRECTORY_SEPARATOR . 'native' . DIRECTORY_SEPARATOR . 'vulkan_icd' . DIRECTORY_SEPARATOR . 'build' . DIRECTORY_SEPARATOR . 'Release' . DIRECTORY_SEPARATOR . 'rigmesh_vgpu_icd.dll',
                    'type' => 'vgpu_icd',
                ];
            }
        } elseif ($this->osEnv === OsEnvironment::LinuxNative || $this->osEnv === OsEnvironment::Wsl2) {
            $targets[] = [
                'id' => 'hid_bridge',
                'repository' => 'Valgorithms/rigmesh-peripherals',
                'pattern' => '/rigmesh-hid-bridge-.*-linux-x86_64$/',
                'target_path' => $root . DIRECTORY_SEPARATOR . 'components' . DIRECTORY_SEPARATOR . 'rigmesh-peripherals' . DIRECTORY_SEPARATOR . 'native' . DIRECTORY_SEPARATOR . 'hid_bridge' . DIRECTORY_SEPARATOR . 'build' . DIRECTORY_SEPARATOR . 'rigmesh_hid_bridge',
                'type' => 'hid_bridge',
            ];
            $targets[] = [
                'id' => 'stream_host',
                'repository' => 'Valgorithms/rigmesh-stream',
                'pattern' => '/rigmesh-stream-host-.*-linux-x86_64$/',
                'target_path' => $root . DIRECTORY_SEPARATOR . 'components' . DIRECTORY_SEPARATOR . 'rigmesh-stream' . DIRECTORY_SEPARATOR . 'native' . DIRECTORY_SEPARATOR . 'stream_host' . DIRECTORY_SEPARATOR . 'build' . DIRECTORY_SEPARATOR . 'rigmesh_stream_host',
                'type' => 'stream_host',
            ];
            $targets[] = [
                'id' => 'audio_engine',
                'repository' => 'Valgorithms/rigmesh-audio',
                'pattern' => '/rigmesh-audio-engine-.*-linux-x86_64$/',
                'target_path' => $root . DIRECTORY_SEPARATOR . 'components' . DIRECTORY_SEPARATOR . 'rigmesh-audio' . DIRECTORY_SEPARATOR . 'native' . DIRECTORY_SEPARATOR . 'audio_engine' . DIRECTORY_SEPARATOR . 'build' . DIRECTORY_SEPARATOR . 'rigmesh_audio_engine',
                'type' => 'audio_engine',
            ];
            $targets[] = [
                'id' => 'tun_bridge',
                'repository' => 'Valgorithms/rigmesh-network',
                'pattern' => '/rigmesh-tun-bridge-.*-linux-x86_64$/',
                'target_path' => $root . DIRECTORY_SEPARATOR . 'components' . DIRECTORY_SEPARATOR . 'rigmesh-network' . DIRECTORY_SEPARATOR . 'native' . DIRECTORY_SEPARATOR . 'tun_bridge' . DIRECTORY_SEPARATOR . 'build' . DIRECTORY_SEPARATOR . 'rigmesh_tun_bridge',
                'type' => 'tun_bridge',
            ];
            $targets[] = [
                'id' => 'bt_bridge',
                'repository' => 'Valgorithms/rigmesh-network',
                'pattern' => '/rigmesh-bt-bridge-.*-linux-x86_64$/',
                'target_path' => $root . DIRECTORY_SEPARATOR . 'components' . DIRECTORY_SEPARATOR . 'rigmesh-network' . DIRECTORY_SEPARATOR . 'native' . DIRECTORY_SEPARATOR . 'bt_bridge' . DIRECTORY_SEPARATOR . 'build' . DIRECTORY_SEPARATOR . 'rigmesh_bt_bridge',
                'type' => 'bt_bridge',
            ];
            if ($includeVgpuIcd) {
                $targets[] = [
                    'id' => 'vgpu_icd',
                    'repository' => 'Valgorithms/rigmesh-vgpu',
                    'pattern' => '/librigmesh_vgpu_icd-.*-linux-x86_64\.so$/',
                    'target_path' => $root . DIRECTORY_SEPARATOR . 'components' . DIRECTORY_SEPARATOR . 'rigmesh-vgpu' . DIRECTORY_SEPARATOR . 'native' . DIRECTORY_SEPARATOR . 'vulkan_icd' . DIRECTORY_SEPARATOR . 'build' . DIRECTORY_SEPARATOR . 'librigmesh_vgpu_icd.so',
                    'type' => 'vgpu_icd',
                ];
            }
        }

        return $targets;
    }

    /**
     * @return callable(string): bool
     */
    private function buildDefaultHealthCheck(string $type): callable
    {
        if ($type === 'hid_bridge' || $type === 'stream_host' || $type === 'audio_engine') {
            return static function (string $path): bool {
                $pipes = [];
                $proc = @proc_open(
                    [$path, '--dry-run', '--self-test'],
                    [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                    $pipes,
                    null,
                    null,
                    ['bypass_shell' => true],
                );
                if (!is_resource($proc)) {
                    return false;
                }
                fclose($pipes[0]);
                $out = (string) stream_get_contents($pipes[1]);
                fclose($pipes[1]);
                fclose($pipes[2]);

                return proc_close($proc) === 0 && str_contains($out, 'SELF_TEST_OK');
            };
        }

        if ($type === 'tun_bridge' || $type === 'bt_bridge') {
            return static function (string $path): bool {
                $pipes = [];
                $proc = @proc_open(
                    [$path, '--self-test'],
                    [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                    $pipes,
                    null,
                    null,
                    ['bypass_shell' => true],
                );
                if (!is_resource($proc)) {
                    return false;
                }
                fclose($pipes[0]);
                $out = (string) stream_get_contents($pipes[1]);
                fclose($pipes[1]);
                fclose($pipes[2]);

                return proc_close($proc) === 0 && str_contains($out, 'self-test OK');
            };
        }

        return static fn (string $path): bool => is_file($path) && (int) filesize($path) > 0;
    }

    private function writeVulkanManifest(string $libraryPath): void
    {
        $resolved = realpath($libraryPath) ?: $libraryPath;
        $manifestPath = dirname($libraryPath) . DIRECTORY_SEPARATOR . 'rigmesh_vgpu_icd.json';
        $manifest = [
            'file_format_version' => '1.0.0',
            'ICD' => [
                'library_path' => $resolved,
                'api_version' => '1.3.0',
            ],
        ];
        $encoded = json_encode($manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        if (!is_string($encoded)) {
            throw new RuntimeException('Failed to encode Vulkan ICD manifest JSON.');
        }
        file_put_contents($manifestPath, $encoded . "\n");
    }

    private function removeDir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        foreach (scandir($dir) ?: [] as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $path = $dir . DIRECTORY_SEPARATOR . $item;
            if (is_dir($path)) {
                $this->removeDir($path);
            } else {
                @unlink($path);
            }
        }
        @rmdir($dir);
    }
}
