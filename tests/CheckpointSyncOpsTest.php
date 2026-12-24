<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use SplFileInfo;
use Valgorithms\Rigmesh\Env\EnvDoctor;
use Valgorithms\Rigmesh\Env\PhpVersionPolicy;
use Valgorithms\Rigmesh\Env\Toolchain\PhpToolchainProvider;
use Valgorithms\Rigmesh\Hardware\Backend\PhpCpuBackend;
use Valgorithms\Rigmesh\Hardware\HardwareRegistry;
use Valgorithms\Rigmesh\Node;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Storage\CheckpointSyncService;
use Valgorithms\Rigmesh\Storage\LocalChunkStore;
use Valgorithms\Rigmesh\Transport\TcpTransportClient;

final class CheckpointSyncOpsTest extends TestCase
{
    private const string TOKEN = 'test-ckpt-ipc-token';

    /** @var list<string> */
    private array $tempDirs = [];

    protected function setUp(): void
    {
        if (!class_exists(CheckpointSyncService::class)) {
            self::markTestSkipped('CheckpointSyncService is not present in the pinned rigmesh-storage submodule.');
        }
    }

    protected function tearDown(): void
    {
        foreach ($this->tempDirs as $dir) {
            self::removeDir($dir);
        }
        $this->tempDirs = [];
    }

    public function testCheckpointSyncOpsOverIpcAndEncryptedR3Network(): void
    {
        $loop = new StreamSelectLoop();
        $srcRoot = $this->makeTempDir();
        $dstRoot = $this->makeTempDir();
        $dstChunkDir = $this->makeTempDir();

        // Unready slot missing save_complete.txt
        $unreadySlot = $srcRoot . DIRECTORY_SEPARATOR . 'unready';
        mkdir($unreadySlot, 0750, true);
        file_put_contents($unreadySlot . DIRECTORY_SEPARATOR . 'partial.dat', 'incomplete');

        // Ready slot with deterministic ~512 KiB file (> 128 KiB test batch cap -> 4+ batches)
        $readySlot = $srcRoot . DIRECTORY_SEPARATOR . 'ready';
        mkdir($readySlot, 0750, true);
        $payload = str_repeat(hash('sha256', 'ckpt-seed-1', true), 4_096)
            . str_repeat(hash('sha256', 'ckpt-seed-2', true), 4_096)
            . str_repeat(hash('sha256', 'ckpt-seed-3', true), 4_096)
            . str_repeat(hash('sha256', 'ckpt-seed-4', true), 4_096);
        file_put_contents($readySlot . DIRECTORY_SEPARATOR . 'state.bin', $payload);
        file_put_contents($readySlot . DIRECTORY_SEPARATOR . 'save_complete.txt', 'ok');

        $dstChunkStore = new LocalChunkStore('dst', $dstChunkDir, 16 * 1024 * 1024);
        $service = new CheckpointSyncService(['src' => $srcRoot]);
        $service->registerRoot('dst', $dstRoot, $dstChunkStore);

        $serverId = DeviceIdentity::generate();
        $obsId = DeviceIdentity::generate();
        $ctlId = DeviceIdentity::generate();

        $serverTrust = new TrustStore();
        $serverTrust->trust($obsId->publicKey, 'observer', [CapabilityScope::Observe]);
        $serverTrust->trust($ctlId->publicKey, 'controller', [CapabilityScope::Observe, CapabilityScope::Control]);

        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::Observe, CapabilityScope::Control],
        );

        $node = self::makeNode($loop, $serverId, $serverTrust, $policy);
        $node->configureCheckpointSync($service);
        // Reconfiguring must not fail with duplicate op error.
        $node->configureCheckpointSync($service);

        $ipcAddr = $node->startLocalIpcServer(self::TOKEN);
        $ipcPort = (int) parse_url($ipcAddr, PHP_URL_PORT);
        $netAddr = $node->startNetworkListener(static fn (Frame $f): Frame => new Frame(['error' => 'fallback']), '127.0.0.1:0');

        // 1. IPC: status reports attached, bad token rejected, marker gating works.
        $status = IpcOpsTest::request($loop, $ipcPort, new Frame(['op' => 'status', 'token' => self::TOKEN]));
        self::assertTrue($status?->header['checkpoint_sync_attached'] ?? false);

        $unauth = IpcOpsTest::request($loop, $ipcPort, new Frame([
            'op' => 'storage.sync_plan',
            'token' => 'wrong',
            'root' => 'src',
            'rel_path' => 'ready',
        ]));
        self::assertSame(['error' => 'unauthorized'], $unauth?->header);

        $gatedIpc = IpcOpsTest::request($loop, $ipcPort, new Frame([
            'op' => 'storage.sync_plan',
            'token' => self::TOKEN,
            'root' => 'src',
            'rel_path' => 'unready',
            'required_marker' => 'save_complete.txt',
        ]));
        self::assertTrue($gatedIpc?->header['ok'] ?? false);
        self::assertFalse($gatedIpc?->header['ready'] ?? true);
        self::assertFalse($gatedIpc?->header['marker_present'] ?? true);
        self::assertSame('save_complete.txt', $gatedIpc?->header['missing_marker'] ?? null);

        $planIpc = IpcOpsTest::request($loop, $ipcPort, new Frame([
            'op' => 'storage.sync_plan',
            'token' => self::TOKEN,
            'root' => 'src',
            'rel_path' => 'ready',
            'required_marker' => 'save_complete.txt',
            'chunk_size' => 131_072,
        ]));
        self::assertTrue($planIpc?->header['ready'] ?? false);

        // Pull chunks via IPC in 150 KiB batches.
        $allHashes = [];
        foreach ($planIpc?->header['files'] ?? [] as $f) {
            foreach ($f['chunks'] as $h) {
                $allHashes[] = $h;
            }
        }
        $pending = $allHashes;
        $ipcBatches = 0;
        while ($pending !== []) {
            $pullIpc = IpcOpsTest::request($loop, $ipcPort, new Frame([
                'op' => 'storage.pull_chunks',
                'token' => self::TOKEN,
                'root' => 'src',
                'hashes' => $pending,
                'max_batch_bytes' => 153_600,
            ]));
            self::assertTrue($pullIpc?->header['ok'] ?? false);
            self::assertSame('rm01.chunk_batch.v1', $pullIpc?->header['encoding'] ?? null);
            foreach ($pullIpc?->header['chunks_index'] ?? [] as $idx) {
                $chunkBytes = substr($pullIpc->payload, $idx['offset'], $idx['length']);
                self::assertSame($idx['hash'], hash('sha256', $chunkBytes));
                self::assertTrue($service->putChunk('dst', $idx['hash'], $chunkBytes));
            }
            $pending = $pullIpc?->header['deferred'] ?? [];
            $ipcBatches++;
        }
        self::assertGreaterThanOrEqual(4, $ipcBatches);

        $commitIpc = IpcOpsTest::request($loop, $ipcPort, new Frame([
            'op' => 'storage.commit_checkpoint',
            'token' => self::TOKEN,
            'root' => 'dst',
            'rel_path' => 'ipc-restored',
            'checkpoint_id' => 'ipc-ckpt-1',
            'required_marker' => 'save_complete.txt',
            'manifest' => ['files' => $planIpc?->header['files']],
        ]));
        self::assertTrue($commitIpc?->header['committed'] ?? false);
        self::assertSame(hash('sha256', $payload), hash_file('sha256', $dstRoot . DIRECTORY_SEPARATOR . 'ipc-restored' . DIRECTORY_SEPARATOR . 'state.bin'));

        // 2. Encrypted R3 network ops + scope enforcement.
        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'server', [CapabilityScope::Observe]);
        $obsClient = new TcpTransportClient($netAddr, $obsId, $clientTrust, 3.0, $loop);
        $ctlClient = new TcpTransportClient($netAddr, $ctlId, $clientTrust, 3.0, $loop);

        $send = static function (TcpTransportClient $client, Frame $frame) use ($loop): array {
            $out = null;
            $err = null;
            $timer = $loop->addTimer(3.0, static fn () => $loop->stop());
            $client->sendFrame($frame)->then(
                static function (Frame $r) use (&$out, $loop): void {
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

        $gatedNet = $send($obsClient, new Frame([
            'op' => 'storage.sync_plan',
            'root' => 'src',
            'rel_path' => 'unready',
            'required_marker' => 'save_complete.txt',
        ]));
        self::assertNull($gatedNet['error']);
        self::assertFalse($gatedNet['frame']?->header['ready'] ?? true);

        $planNet = $send($obsClient, new Frame([
            'op' => 'storage.sync_plan',
            'root' => 'src',
            'rel_path' => 'ready',
            'required_marker' => 'save_complete.txt',
            'chunk_size' => 131_072,
        ]));
        self::assertNull($planNet['error']);
        self::assertTrue($planNet['frame']?->header['ready'] ?? false);

        $pullNet = $send($obsClient, new Frame([
            'op' => 'storage.pull_chunks',
            'root' => 'src',
            'hashes' => [$allHashes[0]],
        ]));
        self::assertNull($pullNet['error']);
        self::assertTrue($pullNet['frame']?->header['ok'] ?? false);
        self::assertCount(1, $pullNet['frame']?->header['chunks_index'] ?? []);

        // Observer peer MUST be denied storage.commit_checkpoint (requires Control scope).
        $deniedNet = $send($obsClient, new Frame([
            'op' => 'storage.commit_checkpoint',
            'root' => 'dst',
            'rel_path' => 'net-restored',
            'checkpoint_id' => 'net-ckpt-1',
            'required_marker' => 'save_complete.txt',
            'manifest' => ['files' => $planNet['frame']?->header['files']],
        ]));
        self::assertNotNull($deniedNet['error']);
        self::assertStringContainsString("not granted scope 'control'", $deniedNet['error']);

        // Control peer can commit checkpoint cleanly (using payload JSON manifest too).
        $commitNet = $send($ctlClient, new Frame([
            'op' => 'storage.commit_checkpoint',
            'root' => 'dst',
            'rel_path' => 'net-restored',
            'checkpoint_id' => 'net-ckpt-1',
            'required_marker' => 'save_complete.txt',
        ], json_encode(['files' => $planNet['frame']?->header['files']], JSON_THROW_ON_ERROR)));
        self::assertNull($commitNet['error']);
        self::assertTrue($commitNet['frame']?->header['committed'] ?? false);
        self::assertSame(hash('sha256', $payload), hash_file('sha256', $dstRoot . DIRECTORY_SEPARATOR . 'net-restored' . DIRECTORY_SEPARATOR . 'state.bin'));

        // Refuses commit when marker is missing from manifest.
        $noMarkerNet = $send($ctlClient, new Frame([
            'op' => 'storage.commit_checkpoint',
            'root' => 'dst',
            'rel_path' => 'net-should-not-exist',
            'checkpoint_id' => 'net-ckpt-2',
            'required_marker' => 'save_complete.txt',
            'manifest' => ['files' => []],
        ]));
        self::assertNotNull($noMarkerNet['error']);
        self::assertStringContainsString('save_complete.txt', $noMarkerNet['error']);
        self::assertDirectoryDoesNotExist($dstRoot . DIRECTORY_SEPARATOR . 'net-should-not-exist');

        $node->stop();
    }

    private static function makeNode(StreamSelectLoop $loop, DeviceIdentity $id, TrustStore $trust, SharePolicy $policy): Node
    {
        $doctor = new EnvDoctor([
            new PhpToolchainProvider(
                policy: new PhpVersionPolicy('8.6.1'),
                versionOverride: '8.6.1',
                loadedExtensionsOverride: ['curl', 'mbstring', 'openssl', 'sockets', 'sodium', 'zip'],
            ),
        ], OsEnvironment::LinuxNative, Provenance::Simulated);

        return new Node(
            doctor: $doctor,
            hardware: new HardwareRegistry([new PhpCpuBackend(OsEnvironment::LinuxNative, Provenance::Simulated)]),
            loop: $loop,
            osEnv: OsEnvironment::LinuxNative,
            identity: $id,
            trustStore: $trust,
            policy: $policy,
        );
    }

    private function makeTempDir(): string
    {
        $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-node-ckpt-' . bin2hex(random_bytes(5));
        if (!@mkdir($dir, 0750, true) && !is_dir($dir)) {
            self::fail("Failed to create temp dir: {$dir}");
        }
        $this->tempDirs[] = $dir;

        return $dir;
    }

    private static function removeDir(string $dir): void
    {
        if (is_link($dir)) {
            @unlink($dir);

            return;
        }
        if (!is_dir($dir)) {
            return;
        }
        $it = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($dir, RecursiveDirectoryIterator::SKIP_DOTS),
            RecursiveIteratorIterator::CHILD_FIRST
        );
        /** @var SplFileInfo $item */
        foreach ($it as $item) {
            if ($item->isDir() && !$item->isLink()) {
                @rmdir($item->getPathname());
            } else {
                @unlink($item->getPathname());
            }
        }
        @rmdir($dir);
    }
}
