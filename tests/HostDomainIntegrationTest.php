<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use PHPUnit\Framework\TestCase;
use Valgorithms\Rigmesh\Env\EnvDoctor;
use Valgorithms\Rigmesh\Env\Toolchain\PhpToolchainProvider;
use Valgorithms\Rigmesh\Hardware\Backend\PhpCpuBackend;
use Valgorithms\Rigmesh\Hardware\HardwareRegistry;
use Valgorithms\Rigmesh\Node;
use Valgorithms\Rigmesh\PersistentNodeState;
use Valgorithms\Rigmesh\Placement\CandidateMetrics;
use Valgorithms\Rigmesh\Placement\PlacementEngine;
use Valgorithms\Rigmesh\Protocol\Dto\DeviceInfo;
use Valgorithms\Rigmesh\Protocol\Dto\WorkloadSpec;
use Valgorithms\Rigmesh\Protocol\Enum\DeviceKind;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Enum\VerdictKind;
use Valgorithms\Rigmesh\Ram\LocalRamSlab;
use Valgorithms\Rigmesh\Ram\VirtualRamPool;
use Valgorithms\Rigmesh\Storage\LocalChunkStore;
use Valgorithms\Rigmesh\Storage\VirtualStoragePool;
use Valgorithms\Rigmesh\Vgpu\PoolMember;
use Valgorithms\Rigmesh\Vgpu\VirtualGpuPool;

final class HostDomainIntegrationTest extends TestCase
{
    private string $tmpDir;

    protected function setUp(): void
    {
        $this->tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-domain-it-' . bin2hex(random_bytes(4));
        mkdir($this->tmpDir, 0750, true);
    }

    protected function tearDown(): void
    {
        if (!is_dir($this->tmpDir)) {
            return;
        }
        $it = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($this->tmpDir, \RecursiveDirectoryIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::CHILD_FIRST,
        );
        foreach ($it as $item) {
            $item->isDir() ? @rmdir($item->getPathname()) : @unlink($item->getPathname());
        }
        @rmdir($this->tmpDir);
    }

    public function testDesktopPrefsAndNodeEmitNormalizedHostDomain(): void
    {
        $state = new PersistentNodeState($this->tmpDir . '/state');
        self::assertSame('', $state->loadDesktopPrefs()['host_domain']);

        $state->saveDesktopPrefs(['host_domain' => '  Host-Alpha  ']);
        self::assertSame('host-alpha', $state->loadDesktopPrefs()['host_domain']);

        $state->saveDesktopPrefs(['host_domain' => 'bad/domain with spaces']);
        self::assertSame('', $state->loadDesktopPrefs()['host_domain']);

        $node = new Node(
            doctor: new EnvDoctor([new PhpToolchainProvider()]),
            hardware: new HardwareRegistry([new PhpCpuBackend(OsEnvironment::Windows)]),
            osEnv: OsEnvironment::Windows,
            identity: $state->loadOrCreateIdentity(),
            trustStore: $state->loadTrustStore(),
        );
        $node->setHostDomain('Host-Alpha');
        self::assertSame('host-alpha', $node->hostDomain());

        $status = null;
        $node->status()->then(static function (array $s) use (&$status): void {
            $status = $s;
        });
        self::assertNotNull($status);
        self::assertSame('host-alpha', $status['host_domain']);

        $profile = null;
        $node->localCapabilityProfile()->then(static function ($p) use (&$profile): void {
            $profile = $p;
        });
        self::assertNotNull($profile);
        self::assertSame('host-alpha', $profile->hostDomain);
        self::assertSame('host-alpha', $profile->toArray()['host_domain']);
    }

    public function testColocatedHostAndVmAntiAffinityAcrossPoolersAndPlacement(): void
    {
        $spec = new WorkloadSpec('ml.step', maxP95Ms: 25.0, maxMissRate: 0.05);
        $engine = new PlacementEngine();
        $hostLocal = new CandidateMetrics('GPU.0', null, false, 10, computeP50Ms: 10.0, computeP95Ms: 12.0, hostGpuPercent: 90.0, localContentionGpuPercent: 90.0, provenance: Provenance::Measured, hostDomain: 'host-alpha');
        $vmPeer = new CandidateMetrics('GPU.0', 'peer_vm', true, 10, wireRttP50Ms: 1.0, wireRttP95Ms: 2.0, computeP50Ms: 10.0, computeP95Ms: 12.0, hostGpuPercent: 5.0, provenance: Provenance::Measured, hostDomain: 'host-alpha');
        self::assertSame(VerdictKind::DoesNotBenefit, $engine->evaluate($spec, $hostLocal, $vmPeer)->verdict);

        $vgpu = new VirtualGpuPool(members: [
            new PoolMember('host-gpu', new DeviceInfo('GPU.0', DeviceKind::Dgpu, 'Host', 'vulkan', memoryBytes: 12_000_000_000, hostDomain: 'host-alpha'), peerId: 'peer_host', isLocal: true),
            new PoolMember('vm-gpu', new DeviceInfo('GPU.0', DeviceKind::Dgpu, 'VM', 'vulkan', memoryBytes: 12_000_000_000, hostDomain: 'host-alpha'), peerId: 'peer_vm', isLocal: false),
        ]);
        self::assertSame(12_000_000_000, $vgpu->descriptor()->aggregatedMemoryBytes);

        $ram = new VirtualRamPool('ram', 'RAM', [
            new LocalRamSlab('peer_host', 's1', 'Host', 8 * 4096, 4096, hostDomain: 'host-alpha'),
            new LocalRamSlab('peer_vm', 's2', 'VM', 8 * 4096, 4096, hostDomain: 'host-alpha'),
        ], pageSizeBytes: 4096, replicationFactor: 2);
        self::assertSame(8 * 4096, $ram->descriptor()->totalCapacityBytes);

        $storage = new VirtualStoragePool('store', 'Storage', [
            new LocalChunkStore('peer_host', $this->tmpDir . '/h', 500_000, hostDomain: 'host-alpha'),
            new LocalChunkStore('peer_vm', $this->tmpDir . '/v', 500_000, hostDomain: 'host-alpha'),
        ], replicationFactor: 2);
        self::assertSame(500_000, $storage->descriptor()->totalCapacityBytes);
    }
}
