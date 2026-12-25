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

    public function testCpuStatThermalParsingAndOptionalCollectorFallback(): void
    {
        HostMetrics::resetCpuBaseline();
        $prevRaw = "cpu  100 0 50 850 0 0 0 0 0 0\r\n";
        $currRaw = "cpu  150 0 75 875 0 0 0 0 0 0\r\n";
        $prev = HostMetrics::parseProcStat($prevRaw);
        $curr = HostMetrics::parseProcStat($currRaw);
        self::assertSame(['idle' => 850, 'total' => 1000], $prev);
        self::assertSame(['idle' => 875, 'total' => 1100], $curr);
        self::assertSame(75.0, HostMetrics::computeCpuUtilization($prev, $curr));
        self::assertNull(HostMetrics::parseProcStat('invalid'));
        self::assertNull(HostMetrics::computeCpuUtilization($curr, $prev));

        self::assertSame(45.1, HostMetrics::parseThermalTemp("45123\r\n"));
        self::assertNull(HostMetrics::parseThermalTemp('not-a-temp'));
        self::assertNull(HostMetrics::parseThermalTemp('-274000'));

        $thermalDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-thermal-' . bin2hex(random_bytes(4));
        mkdir($thermalDir . DIRECTORY_SEPARATOR . 'thermal_zone0', 0700, true);
        mkdir($thermalDir . DIRECTORY_SEPARATOR . 'thermal_zone1', 0700, true);
        file_put_contents($thermalDir . DIRECTORY_SEPARATOR . 'thermal_zone0' . DIRECTORY_SEPARATOR . 'temp', "42500\n");
        file_put_contents($thermalDir . DIRECTORY_SEPARATOR . 'thermal_zone1' . DIRECTORY_SEPARATOR . 'temp', "61250\r\n");
        try {
            self::assertSame(61.3, HostMetrics::readThermalCelsius($thermalDir));
        } finally {
            @unlink($thermalDir . DIRECTORY_SEPARATOR . 'thermal_zone0' . DIRECTORY_SEPARATOR . 'temp');
            @unlink($thermalDir . DIRECTORY_SEPARATOR . 'thermal_zone1' . DIRECTORY_SEPARATOR . 'temp');
            @rmdir($thermalDir . DIRECTORY_SEPARATOR . 'thermal_zone0');
            @rmdir($thermalDir . DIRECTORY_SEPARATOR . 'thermal_zone1');
            @rmdir($thermalDir);
        }

        $withProbes = HostMetrics::collect(
            diskPath: sys_get_temp_dir(),
            osEnv: OsEnvironment::LinuxNative,
            coreProbe: static fn (): int => 8,
            memoryProbe: static fn (): array => ['total_mb' => 16000.0, 'free_mb' => 8000.0],
            diskProbe: static fn (): float => 50000.0,
            cpuUtilProbe: static fn (): float => 25.0,
            thermalProbe: static fn (): float => 52.4,
            useHardwareCollector: true,
        );
        self::assertSame(25.0, $withProbes['cpu_utilization_pct']);
        self::assertSame(6.0, $withProbes['free_cores']);
        self::assertSame(52.4, $withProbes['thermal_celsius']);

        $badProbes = HostMetrics::collect(
            diskPath: sys_get_temp_dir(),
            osEnv: OsEnvironment::Windows,
            coreProbe: static fn (): int => 8,
            memoryProbe: static fn (): array => ['total_mb' => null, 'free_mb' => null],
            diskProbe: static fn (): ?float => null,
            cpuUtilProbe: static fn (): float => 120.0,
            thermalProbe: static fn (): float => 999.0,
        );
        self::assertNull($badProbes['cpu_utilization_pct']);
        self::assertNull($badProbes['free_cores']);
        self::assertNull($badProbes['thermal_celsius']);
    }

    public function testNodeAuditLoggerAndGuestQuotaHooks(): void
    {
        $loop = new StreamSelectLoop();
        $serverId = \Valgorithms\Rigmesh\Security\DeviceIdentity::generate();
        $guestId = \Valgorithms\Rigmesh\Security\DeviceIdentity::generate();

        $trust = new \Valgorithms\Rigmesh\Security\TrustStore();
        $trust->trust(
            $guestId->publicKey,
            'guest',
            [\Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope::Observe],
            \Valgorithms\Rigmesh\Protocol\Enum\PeerTrustTier::TimeBoxedGuest,
        );
        $policy = new \Valgorithms\Rigmesh\Security\SharePolicy(
            networkEnabled: true,
            enabledScopes: [\Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope::Observe],
            allowGuestSharing: true,
            maxConcurrentGuests: 2,
            maxWanBitrateKbps: 25_000,
        );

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
            identity: $serverId,
            trustStore: $trust,
            policy: $policy,
        );

        $auditEntries = [];
        $node->setAuditLogger(static function (array $entry) use (&$auditEntries): void {
            $auditEntries[] = $entry;
        });

        $denyGuest = false;
        $node->setGuestQuotaChecker(static function (string $peerId, string $op, string $scope) use (&$denyGuest): array {
            if ($op === 'guest-invite') {
                return ['allowed' => true, 'clamp' => ['max_bitrate_kbps' => 5_000, 'ttl_seconds' => 600]];
            }
            if ($denyGuest) {
                return ['allowed' => false, 'reason' => 'quota limit reached'];
            }

            return ['allowed' => true];
        });

        $token = 'audit-quota-tok';
        $ipcPort = (int) parse_url($node->startLocalIpcServer($token), PHP_URL_PORT);
        $netAddr = $node->startNetworkListener(static fn (\Valgorithms\Rigmesh\Protocol\Framing\Frame $f) => new \Valgorithms\Rigmesh\Protocol\Framing\Frame(['ok' => true]), '127.0.0.1:0');

        // Unauthorized IPC emits audit entry without token leak.
        $unauth = IpcOpsTest::request($loop, $ipcPort, new \Valgorithms\Rigmesh\Protocol\Framing\Frame(['op' => 'status', 'token' => 'wrong']));
        self::assertSame(['error' => 'unauthorized'], $unauth?->header);

        // guest-invite gets clamped by quota checker.
        $invite = IpcOpsTest::request($loop, $ipcPort, new \Valgorithms\Rigmesh\Protocol\Framing\Frame([
            'op' => 'guest-invite',
            'token' => $token,
            'max_bitrate_kbps' => 25_000,
            'ttl_seconds' => 3_600,
        ]));
        self::assertTrue($invite?->header['ok'] ?? false);
        self::assertSame(5_000, $invite?->header['grant']['max_bitrate_kbps'] ?? null);

        // Network guest call allowed then denied by quota checker.
        $clientTrust = new \Valgorithms\Rigmesh\Security\TrustStore();
        $clientTrust->trust($serverId->publicKey, 'server', [\Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope::Observe]);
        $guestClient = new \Valgorithms\Rigmesh\Transport\TcpTransportClient($netAddr, $guestId, $clientTrust, 3.0, $loop);

        $send = static function () use ($guestClient, $loop): array {
            $out = null;
            $err = null;
            $timer = $loop->addTimer(3.0, static fn () => $loop->stop());
            $guestClient->sendFrame(new \Valgorithms\Rigmesh\Protocol\Framing\Frame(['op' => 'metrics']))->then(
                static function (\Valgorithms\Rigmesh\Protocol\Framing\Frame $r) use (&$out, $loop): void {
                    $out = $r;
                    $loop->stop();
                },
                static function (\Throwable $e) use (&$err, $loop): void {
                    $err = $e->getMessage();
                    $loop->stop();
                },
            );
            $loop->run();
            $loop->cancelTimer($timer);

            return ['frame' => $out, 'error' => $err];
        };

        $okNet = $send();
        self::assertNull($okNet['error']);

        $denyGuest = true;
        $deniedNet = $send();
        self::assertNotNull($deniedNet['error']);
        self::assertStringContainsString('quota limit reached', $deniedNet['error']);

        $auditJson = (string) json_encode($auditEntries, JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString($token, $auditJson);
        self::assertStringNotContainsString('wrong', $auditJson);
        self::assertGreaterThanOrEqual(4, count($auditEntries));

        $node->stop();
    }
}
