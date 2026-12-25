<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use Valgorithms\Rigmesh\Env\EnvDoctor;
use Valgorithms\Rigmesh\Env\PhpVersionPolicy;
use Valgorithms\Rigmesh\Env\Toolchain\PhpToolchainProvider;
use Valgorithms\Rigmesh\Hardware\Backend\PhpCpuBackend;
use Valgorithms\Rigmesh\Hardware\HardwareRegistry;
use Valgorithms\Rigmesh\Node;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\System\HostMetrics;

final class HostMetricsTest extends TestCase
{
    public function testCollectRealHostMetricsIsSanitizedAndHonest(): void
    {
        $diskDir = sys_get_temp_dir();
        $metrics = HostMetrics::collect(diskPath: $diskDir);

        self::assertSame(HostMetrics::SCHEMA, $metrics['schema']);
        self::assertContains($metrics['provenance'], ['measured', 'simulated', 'untested']);
        self::assertContains($metrics['os_env'], array_map(static fn (OsEnvironment $e): string => $e->value, OsEnvironment::cases()));

        if ($metrics['logical_cores'] !== null) {
            self::assertGreaterThan(0, $metrics['logical_cores']);
        }
        if ($metrics['free_disk_mb'] !== null) {
            self::assertGreaterThanOrEqual(0.0, $metrics['free_disk_mb']);
        }
        if (PHP_OS_FAMILY === 'Linux' && is_readable('/proc/meminfo')) {
            self::assertNotNull($metrics['total_memory_mb']);
            self::assertNotNull($metrics['free_memory_mb']);
            self::assertGreaterThan(0.0, $metrics['total_memory_mb']);
            self::assertGreaterThanOrEqual(0.0, $metrics['free_memory_mb']);
            self::assertLessThanOrEqual($metrics['total_memory_mb'], $metrics['free_memory_mb']);
            self::assertSame(Provenance::Measured->value, $metrics['provenance']);
        }

        $encoded = (string) json_encode($metrics, JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString($diskDir, $encoded);
    }

    public function testCollectWithInjectedProbesAndSanitization(): void
    {
        $measured = HostMetrics::collect(
            diskPath: sys_get_temp_dir(),
            osEnv: OsEnvironment::Windows,
            coreProbe: static fn (): int => 16,
            memoryProbe: static fn (): array => ['total_mb' => 32768.25, 'free_mb' => 12345.67],
            diskProbe: static fn (): float => 51200.44,
        );
        self::assertSame(16, $measured['logical_cores']);
        self::assertSame(32768.3, $measured['total_memory_mb']);
        self::assertSame(12345.7, $measured['free_memory_mb']);
        self::assertSame(51200.4, $measured['free_disk_mb']);
        self::assertSame(OsEnvironment::Windows->value, $measured['os_env']);
        self::assertSame(Provenance::Measured->value, $measured['provenance']);

        $untested = HostMetrics::collect(
            diskPath: sys_get_temp_dir(),
            osEnv: OsEnvironment::Unknown,
            coreProbe: static fn (): ?int => null,
            memoryProbe: static fn (): array => ['total_mb' => null, 'free_mb' => null],
            diskProbe: static fn (): ?float => null,
        );
        self::assertNull($untested['logical_cores']);
        self::assertNull($untested['total_memory_mb']);
        self::assertNull($untested['free_memory_mb']);
        self::assertNull($untested['free_disk_mb']);
        self::assertSame(Provenance::Untested->value, $untested['provenance']);

        $simulated = HostMetrics::collect(
            diskPath: sys_get_temp_dir(),
            osEnv: OsEnvironment::LinuxNative,
            provenanceOverride: Provenance::Simulated,
            coreProbe: static fn (): int => 0,
            memoryProbe: static fn (): array => ['total_mb' => -1.0, 'free_mb' => NAN],
            diskProbe: static fn (): float => INF,
        );
        self::assertNull($simulated['logical_cores']);
        self::assertNull($simulated['total_memory_mb']);
        self::assertNull($simulated['free_memory_mb']);
        self::assertNull($simulated['free_disk_mb']);
        self::assertSame(Provenance::Simulated->value, $simulated['provenance']);
    }

    public function testParseMeminfoPrefersMemAvailableAndFallsBackToMemFree(): void
    {
        $withAvail = "MemTotal:       16384000 kB\nMemFree:         2048000 kB\nMemAvailable:    8192000 kB";
        self::assertSame(
            ['total_mb' => 16000.0, 'free_mb' => 8000.0],
            HostMetrics::parseMeminfo($withAvail),
        );
        self::assertSame(
            ['total_mb' => 16000.0, 'free_mb' => 8000.0],
            HostMetrics::parseMeminfo(str_replace("\n", "\r\n", $withAvail)),
        );

        $onlyFree = "MemTotal:       8192000 kB\nMemFree:        1024000 kB";
        self::assertSame(
            ['total_mb' => 8000.0, 'free_mb' => 1000.0],
            HostMetrics::parseMeminfo($onlyFree),
        );
        self::assertSame(
            ['total_mb' => 8000.0, 'free_mb' => 1000.0],
            HostMetrics::parseMeminfo(str_replace("\n", "\r\n", $onlyFree)),
        );

        self::assertSame(
            ['total_mb' => null, 'free_mb' => null],
            HostMetrics::parseMeminfo('invalid'),
        );
    }

    public function testNodeStatusAndInventoryIncludeHostMetricsWithoutPathLeak(): void
    {
        $diskDir = sys_get_temp_dir();
        $loop = new StreamSelectLoop();
        $doctor = new EnvDoctor([
            new PhpToolchainProvider(
                policy: new PhpVersionPolicy('8.6.1'),
                versionOverride: '8.6.1',
                loadedExtensionsOverride: ['curl', 'mbstring', 'openssl', 'sockets', 'sodium', 'zip'],
            ),
        ], OsEnvironment::LinuxNative, Provenance::Simulated);
        $node = new Node(
            doctor: $doctor,
            hardware: new HardwareRegistry([new PhpCpuBackend(OsEnvironment::LinuxNative, Provenance::Simulated)]),
            loop: $loop,
            osEnv: OsEnvironment::LinuxNative,
            provenance: Provenance::Simulated,
            metricsDiskPath: $diskDir,
        );

        $status = null;
        $node->status()->then(static function (array $s) use (&$status): void {
            $status = $s;
        });
        $inv = null;
        $node->inventory()->then(static function (array $i) use (&$inv): void {
            $inv = $i;
        });

        self::assertIsArray($status);
        self::assertIsArray($status['host_metrics'] ?? null);
        self::assertSame(HostMetrics::SCHEMA, $status['host_metrics']['schema']);
        self::assertStringNotContainsString($diskDir, (string) json_encode($status['host_metrics'], JSON_THROW_ON_ERROR));

        self::assertIsArray($inv);
        self::assertIsArray($inv['host_metrics'] ?? null);
        self::assertSame(HostMetrics::SCHEMA, $inv['host_metrics']['schema']);
        self::assertStringNotContainsString($diskDir, (string) json_encode($inv['host_metrics'], JSON_THROW_ON_ERROR));
    }
}
