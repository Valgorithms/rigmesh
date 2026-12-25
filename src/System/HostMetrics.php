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
    private const string HARDWARE_COLLECTOR_CLASS = 'Valgorithms\\Rigmesh\\Hardware\\Telemetry\\HostTelemetryCollector';

    /** @var array{idle: int, total: int}|null */
    private static ?array $lastCpuSample = null;

    /**
     * Collect a sanitized snapshot of host CPU, memory, disk, and thermal headroom.
     *
     * @param string|null $diskPath Directory passed to disk_free_space() (never included in output)
     * @param (callable(): ?int)|null $coreProbe Optional injectable probe for tests
     * @param (callable(): array{total_mb: ?float, free_mb: ?float})|null $memoryProbe Optional injectable probe for tests
     * @param (callable(string): ?float)|null $diskProbe Optional injectable probe for tests
     * @param (callable(): ?float)|null $cpuUtilProbe Optional injectable probe for tests (0.0..100.0)
     * @param (callable(): ?float)|null $thermalProbe Optional injectable probe for tests (Celsius)
     * @return array{
     *   schema: string,
     *   logical_cores: ?int,
     *   free_memory_mb: ?float,
     *   total_memory_mb: ?float,
     *   free_disk_mb: ?float,
     *   cpu_utilization_pct: ?float,
     *   free_cores: ?float,
     *   thermal_celsius: ?float,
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
        ?callable $cpuUtilProbe = null,
        ?callable $thermalProbe = null,
        bool $useHardwareCollector = false,
    ): array {
        $resolvedOs = $osEnv ?? HostOsDetector::detect();
        $delegated = $useHardwareCollector ? self::tryHardwareCollector() : null;

        $logicalCores = $coreProbe !== null
            ? self::sanitizePositiveInt($coreProbe())
            : (self::sanitizePositiveInt($delegated['logical_cores'] ?? null) ?? self::readLogicalCores());
        $memory = $memoryProbe !== null ? $memoryProbe() : self::readMemoryMb();
        $totalMemoryMb = self::sanitizeNonNegativeFloat($memory['total_mb'] ?? ($delegated['total_memory_mb'] ?? null));
        $freeMemoryMb = self::sanitizeNonNegativeFloat($memory['free_mb'] ?? ($delegated['free_memory_mb'] ?? null));

        $targetPath = self::resolveDiskPath($diskPath);
        $freeDiskMb = null;
        if ($targetPath !== null) {
            $freeDiskMb = $diskProbe !== null
                ? self::sanitizeNonNegativeFloat($diskProbe($targetPath))
                : (self::sanitizeNonNegativeFloat($delegated['free_disk_mb'] ?? null) ?? self::readFreeDiskMb($targetPath));
        }

        $cpuUtilizationPct = $cpuUtilProbe !== null
            ? self::sanitizePercentage($cpuUtilProbe())
            : (self::sanitizePercentage($delegated['cpu_utilization_pct'] ?? null) ?? self::readCpuUtilizationPct());

        $freeCores = null;
        if ($logicalCores !== null && $cpuUtilizationPct !== null) {
            $freeCores = round(max(0.0, $logicalCores * (1.0 - ($cpuUtilizationPct / 100.0))), 2);
        } elseif (isset($delegated['free_cores'])) {
            $freeCores = self::sanitizeNonNegativeFloat($delegated['free_cores'], 2);
        }

        $thermalCelsius = $thermalProbe !== null
            ? self::sanitizeThermalCelsius($thermalProbe())
            : (self::sanitizeThermalCelsius($delegated['thermal_celsius'] ?? null) ?? self::readThermalCelsius());

        $hasMeasurement = $logicalCores !== null
            || $freeMemoryMb !== null
            || $totalMemoryMb !== null
            || $freeDiskMb !== null
            || $cpuUtilizationPct !== null
            || $thermalCelsius !== null;
        $provenance = $provenanceOverride ?? ($hasMeasurement ? Provenance::Measured : Provenance::Untested);

        return [
            'schema' => self::SCHEMA,
            'logical_cores' => $logicalCores,
            'free_memory_mb' => $freeMemoryMb,
            'total_memory_mb' => $totalMemoryMb,
            'free_disk_mb' => $freeDiskMb,
            'cpu_utilization_pct' => $cpuUtilizationPct,
            'free_cores' => $freeCores,
            'thermal_celsius' => $thermalCelsius,
            'os_env' => $resolvedOs->value,
            'provenance' => $provenance->value,
        ];
    }

    /**
     * Reset the cached Linux `/proc/stat` CPU delta baseline.
     */
    public static function resetCpuBaseline(): void
    {
        self::$lastCpuSample = null;
    }

    /**
     * Parse Linux `/proc/stat` aggregate `cpu` line into idle and total jiffies.
     *
     * @return array{idle: int, total: int}|null
     */
    public static function parseProcStat(string $raw): ?array
    {
        if (preg_match('/^cpu\s+([0-9\s]+)\r?$/m', $raw, $m) !== 1) {
            return null;
        }
        $parts = preg_split('/\s+/', trim($m[1]));
        if (!is_array($parts) || count($parts) < 4) {
            return null;
        }

        $fields = [];
        // Sum user, nice, system, idle, iowait, irq, softirq, steal (kernel folds guest into user/nice).
        foreach (array_slice($parts, 0, 8) as $p) {
            if (!ctype_digit($p)) {
                return null;
            }
            $fields[] = (int) $p;
        }

        $total = array_sum($fields);
        $idle = $fields[3] + ($fields[4] ?? 0);
        if ($total <= 0) {
            return null;
        }

        return ['idle' => $idle, 'total' => $total];
    }

    /**
     * Compute CPU utilization percentage (0.0..100.0) between two `/proc/stat` samples.
     *
     * @param array{idle: int, total: int} $previous
     * @param array{idle: int, total: int} $current
     */
    public static function computeCpuUtilization(array $previous, array $current): ?float
    {
        $totalDelta = $current['total'] - $previous['total'];
        $idleDelta = $current['idle'] - $previous['idle'];
        if ($totalDelta <= 0 || $idleDelta < 0 || $idleDelta > $totalDelta) {
            return null;
        }

        return round(max(0.0, min(100.0, (1.0 - ($idleDelta / $totalDelta)) * 100.0)), 1);
    }

    /**
     * Parse a Linux `/sys/class/thermal/thermal_zone<N>/temp` reading (millidegrees Celsius).
     */
    public static function parseThermalTemp(string $raw): ?float
    {
        $trimmed = trim($raw);
        if (preg_match('/^-?\d+$/D', $trimmed) !== 1) {
            return null;
        }
        $celsius = ((float) $trimmed) / 1000.0;

        return self::sanitizeThermalCelsius($celsius);
    }

    /**
     * Read the hottest valid thermal zone in Celsius without exposing any sysfs paths.
     */
    public static function readThermalCelsius(?string $thermalBaseDir = null): ?float
    {
        if ($thermalBaseDir === null) {
            if (PHP_OS_FAMILY !== 'Linux') {
                return null;
            }
            $thermalBaseDir = '/sys/class/thermal';
        }
        if (!is_dir($thermalBaseDir)) {
            return null;
        }

        $pattern = rtrim($thermalBaseDir, '/\\') . DIRECTORY_SEPARATOR . 'thermal_zone*' . DIRECTORY_SEPARATOR . 'temp';
        $files = @glob($pattern);
        if (!is_array($files) || $files === []) {
            return null;
        }

        $max = null;
        foreach ($files as $tempFile) {
            if (!is_file($tempFile) || !is_readable($tempFile)) {
                continue;
            }
            $raw = @file_get_contents($tempFile);
            if (!is_string($raw)) {
                continue;
            }
            $c = self::parseThermalTemp($raw);
            if ($c !== null && ($max === null || $c > $max)) {
                $max = $c;
            }
        }

        return $max;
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

    /**
     * @return array<string, mixed>|null
     */
    private static function tryHardwareCollector(): ?array
    {
        $class = self::HARDWARE_COLLECTOR_CLASS;
        if (!class_exists($class)) {
            return null;
        }
        try {
            if (is_callable([$class, 'collect'])) {
                $res = $class::collect();

                return is_array($res) ? $res : null;
            }
        } catch (\Throwable) {
            return null;
        }

        return null;
    }

    private static function readCpuUtilizationPct(): ?float
    {
        if (PHP_OS_FAMILY !== 'Linux' || !is_readable('/proc/stat')) {
            return null;
        }
        $raw = @file_get_contents('/proc/stat');
        if (!is_string($raw)) {
            return null;
        }
        $sample = self::parseProcStat($raw);
        if ($sample === null) {
            return null;
        }

        $previous = self::$lastCpuSample;
        self::$lastCpuSample = $sample;
        if ($previous === null) {
            return null;
        }

        return self::computeCpuUtilization($previous, $sample);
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

    private static function sanitizeNonNegativeFloat(mixed $value, int $precision = 1): ?float
    {
        if (!is_int($value) && !is_float($value)) {
            return null;
        }
        $float = (float) $value;
        if (!is_finite($float) || $float < 0.0) {
            return null;
        }

        return round($float, $precision);
    }

    private static function sanitizePercentage(mixed $value): ?float
    {
        if (!is_int($value) && !is_float($value)) {
            return null;
        }
        $float = (float) $value;
        if (!is_finite($float) || $float < 0.0 || $float > 100.0) {
            return null;
        }

        return round($float, 1);
    }

    private static function sanitizeThermalCelsius(mixed $value): ?float
    {
        if (!is_int($value) && !is_float($value)) {
            return null;
        }
        $float = (float) $value;
        if (!is_finite($float) || $float < -50.0 || $float > 200.0) {
            return null;
        }

        return round($float, 1);
    }
}
