<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\System;

use Valgorithms\Rigmesh\Env\HostOsDetector;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;

/**
 * Lightweight, cross-OS host headroom sampler.
 *
 * Avoids `wmic`, POSIX-only signals, `pcntl`, and slow subprocesses so calls stay safe inside
 * the single-threaded ReactPHP event loop. Metrics that cannot be read quickly in-process on
 * the current OS are honestly returned as null. Raw filesystem paths are never included in output.
 */
final class HostMetrics
{
    public const string SCHEMA = 'rigmesh.host.metrics.v1';

    /**
     * Collect a sanitized snapshot of host CPU, memory, and disk headroom.
     *
     * @param string|null $diskPath Directory passed to disk_free_space() (never included in output)
     * @param (callable(): ?int)|null $coreProbe Optional injectable probe for tests
     * @param (callable(): array{total_mb: ?float, free_mb: ?float})|null $memoryProbe Optional injectable probe for tests
     * @param (callable(string): ?float)|null $diskProbe Optional injectable probe for tests
     * @return array{
     *   schema: string,
     *   logical_cores: ?int,
     *   free_memory_mb: ?float,
     *   total_memory_mb: ?float,
     *   free_disk_mb: ?float,
     *   os_env: string,
     *   provenance: string
     * }
     */
    public static function collect(
        ?string $diskPath = null,
        ?OsEnvironment $osEnv = null,
        ?Provenance $provenanceOverride = null,
        ?callable $coreProbe = null,
        ?callable $memoryProbe = null,
        ?callable $diskProbe = null,
    ): array {
        $resolvedOs = $osEnv ?? HostOsDetector::detect();
        $logicalCores = $coreProbe !== null ? self::sanitizePositiveInt($coreProbe()) : self::readLogicalCores();
        $memory = $memoryProbe !== null ? $memoryProbe() : self::readMemoryMb();
        $totalMemoryMb = self::sanitizeNonNegativeFloat($memory['total_mb'] ?? null);
        $freeMemoryMb = self::sanitizeNonNegativeFloat($memory['free_mb'] ?? null);

        $targetPath = self::resolveDiskPath($diskPath);
        $freeDiskMb = null;
        if ($targetPath !== null) {
            $freeDiskMb = $diskProbe !== null
                ? self::sanitizeNonNegativeFloat($diskProbe($targetPath))
                : self::readFreeDiskMb($targetPath);
        }

        $hasMeasurement = $logicalCores !== null
            || $freeMemoryMb !== null
            || $totalMemoryMb !== null
            || $freeDiskMb !== null;
        $provenance = $provenanceOverride ?? ($hasMeasurement ? Provenance::Measured : Provenance::Untested);

        return [
            'schema' => self::SCHEMA,
            'logical_cores' => $logicalCores,
            'free_memory_mb' => $freeMemoryMb,
            'total_memory_mb' => $totalMemoryMb,
            'free_disk_mb' => $freeDiskMb,
            'os_env' => $resolvedOs->value,
            'provenance' => $provenance->value,
        ];
    }

    /**
     * Parse Linux `/proc/meminfo` contents into total/free MB (preferring MemAvailable over MemFree).
     *
     * @return array{total_mb: ?float, free_mb: ?float}
     */
    public static function parseMeminfo(string $raw): array
    {
        $totalKb = 0;
        $availKb = 0;
        $freeKb = 0;
        if (preg_match('/^MemTotal:\s+(\d+)\s+kB\r?$/m', $raw, $m) === 1) {
            $totalKb = (int) $m[1];
        }
        if (preg_match('/^MemAvailable:\s+(\d+)\s+kB\r?$/m', $raw, $m) === 1) {
            $availKb = (int) $m[1];
        }
        if (preg_match('/^MemFree:\s+(\d+)\s+kB\r?$/m', $raw, $m) === 1) {
            $freeKb = (int) $m[1];
        }

        if ($totalKb <= 0) {
            return ['total_mb' => null, 'free_mb' => null];
        }

        $bestFreeKb = $availKb > 0 ? $availKb : $freeKb;

        return [
            'total_mb' => round($totalKb / 1024.0, 1),
            'free_mb' => $bestFreeKb >= 0 ? round($bestFreeKb / 1024.0, 1) : null,
        ];
    }

    private static function readLogicalCores(): ?int
    {
        $envCount = getenv('NUMBER_OF_PROCESSORS');
        if (is_string($envCount) && ctype_digit($envCount) && (int) $envCount > 0) {
            return (int) $envCount;
        }
        if (PHP_OS_FAMILY === 'Linux' && is_readable('/proc/cpuinfo')) {
            $content = @file_get_contents('/proc/cpuinfo');
            if (is_string($content)) {
                $count = preg_match_all('/^processor\s*:/m', $content);
                if ($count > 0) {
                    return $count;
                }
            }
        }
        if (PHP_OS_FAMILY === 'Darwin' && function_exists('proc_open')) {
            return self::readDarwinLogicalCores();
        }

        return null;
    }

    private static function readDarwinLogicalCores(): ?int
    {
        $pipes = [];
        $proc = @proc_open(
            ['sysctl', '-n', 'hw.ncpu'],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
            null,
            null,
            ['bypass_shell' => true],
        );
        if (!is_resource($proc)) {
            return null;
        }
        fclose($pipes[0]);
        $out = trim((string) stream_get_contents($pipes[1]));
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exit = proc_close($proc);
        if ($exit !== 0 || !ctype_digit($out) || (int) $out <= 0) {
            return null;
        }

        return (int) $out;
    }

    /**
     * @return array{total_mb: ?float, free_mb: ?float}
     */
    private static function readMemoryMb(): array
    {
        if (PHP_OS_FAMILY === 'Linux' && is_readable('/proc/meminfo')) {
            $raw = @file_get_contents('/proc/meminfo');
            if (is_string($raw)) {
                return self::parseMeminfo($raw);
            }
        }

        // Windows and other OSes stay non-blocking (never invoke wmic or spawn PowerShell on hot ops).
        return ['total_mb' => null, 'free_mb' => null];
    }

    private static function readFreeDiskMb(string $path): ?float
    {
        $bytes = @disk_free_space($path);
        if ($bytes === false || !is_finite((float) $bytes) || (float) $bytes < 0.0) {
            return null;
        }

        return round(((float) $bytes) / 1_048_576.0, 1);
    }

    private static function resolveDiskPath(?string $diskPath): ?string
    {
        if ($diskPath !== null && $diskPath !== '' && is_dir($diskPath)) {
            return $diskPath;
        }
        $cwd = getcwd();
        if (is_string($cwd) && $cwd !== '' && is_dir($cwd)) {
            return $cwd;
        }

        return is_dir(__DIR__) ? __DIR__ : null;
    }

    private static function sanitizePositiveInt(mixed $value): ?int
    {
        return is_int($value) && $value > 0 ? $value : null;
    }

    private static function sanitizeNonNegativeFloat(mixed $value): ?float
    {
        if (!is_int($value) && !is_float($value)) {
            return null;
        }
        $float = (float) $value;
        if (!is_finite($float) || $float < 0.0) {
            return null;
        }

        return round($float, 1);
    }
}
