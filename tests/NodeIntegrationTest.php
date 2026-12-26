<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use React\Promise\PromiseInterface;
use RuntimeException;
use Valgorithms\Rigmesh\Discord\AuthorizationGate;
use Valgorithms\Rigmesh\Discord\MessagePublisherInterface;
use Valgorithms\Rigmesh\Env\EnvDoctor;
use Valgorithms\Rigmesh\Env\PhpVersionPolicy;
use Valgorithms\Rigmesh\Env\Toolchain\CommandResult;
use Valgorithms\Rigmesh\Env\Toolchain\CommandRunnerInterface;
use Valgorithms\Rigmesh\Env\Toolchain\ComposerToolchainProvider;
use Valgorithms\Rigmesh\Env\Toolchain\PhpToolchainProvider;
use Valgorithms\Rigmesh\Env\Updater\AutoUpdater;
use Valgorithms\Rigmesh\Env\Updater\ReleaseFetcherInterface;
use Valgorithms\Rigmesh\Hardware\Backend\LoopbackWorkerClient;
use Valgorithms\Rigmesh\Hardware\Backend\PhpCpuBackend;
use Valgorithms\Rigmesh\Hardware\BackendInterface;
use Valgorithms\Rigmesh\Hardware\HardwareRegistry;
use Valgorithms\Rigmesh\Node;
use Valgorithms\Rigmesh\Peripherals\Driver\VirtualInputInjector;
use Valgorithms\Rigmesh\Peripherals\FocusRouter;
use Valgorithms\Rigmesh\Peripherals\Model\HidEvent;
use Valgorithms\Rigmesh\Peripherals\Model\InputEventKind;
use Valgorithms\Rigmesh\Peripherals\Model\ScreenNode;
use Valgorithms\Rigmesh\Peripherals\PeripheralClient;
use Valgorithms\Rigmesh\Peripherals\PeripheralServer;
use Valgorithms\Rigmesh\Placement\CandidateMetrics;
use Valgorithms\Rigmesh\Protocol\Dto\CapabilityRequirement;
use Valgorithms\Rigmesh\Protocol\Dto\DeviceInfo;
use Valgorithms\Rigmesh\Protocol\Dto\IceCandidate;
use Valgorithms\Rigmesh\Protocol\Dto\NodeCapabilityProfile;
use Valgorithms\Rigmesh\Protocol\Dto\ReleaseInfo;
use Valgorithms\Rigmesh\Protocol\Dto\WorkloadSpec;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\DeviceKind;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\PeerTrustTier;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Enum\StorageShareMode;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Ram\LocalRamSlab;
use Valgorithms\Rigmesh\Ram\RemoteRamSlab;
use Valgorithms\Rigmesh\Ram\VirtualRamPool;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Storage\JailedFilesystemStore;
use Valgorithms\Rigmesh\Storage\LocalChunkStore;
use Valgorithms\Rigmesh\Storage\ShareConfig;
use Valgorithms\Rigmesh\Storage\StorageClient;
use Valgorithms\Rigmesh\Storage\VirtualStoragePool;
use Valgorithms\Rigmesh\Stream\Capture\SyntheticCaptureEncoder;
use Valgorithms\Rigmesh\Stream\Model\EncodedFrame;
use Valgorithms\Rigmesh\Stream\Model\MediaTrack;
use Valgorithms\Rigmesh\Stream\Model\ReceiverFeedback;
use Valgorithms\Rigmesh\Stream\Model\StreamProfile;
use Valgorithms\Rigmesh\Stream\Model\StreamSessionDescriptor;
use Valgorithms\Rigmesh\Stream\StreamClient;
use Valgorithms\Rigmesh\Stream\StreamServer;
use Valgorithms\Rigmesh\Transport\TcpTransportClient;
use Valgorithms\Rigmesh\Transport\TransportInterface;
use Valgorithms\Rigmesh\Transport\Wan\StunCodec;
use Valgorithms\Rigmesh\Transport\Wan\UdpTransportClient;
use Valgorithms\Rigmesh\Transport\Wan\WanConnector;
use Valgorithms\Rigmesh\Vgpu\PoolMember;
use Valgorithms\Rigmesh\Vgpu\VirtualGpuPool;

use function React\Promise\resolve;

final class NodeIntegrationTest extends TestCase
{
    public function testAllFourteenComponentSubmodulesAreMountedWithPhp86(): void
    {
        $root = dirname(__DIR__);
        $expectedPhp = [
            'rigmesh-protocol',
            'rigmesh-env',
            'rigmesh-security',
            'rigmesh-placement',
            'rigmesh-hardware',
            'rigmesh-transport',
            'rigmesh-discord',
            'rigmesh-bench',
            'rigmesh-vgpu',
            'rigmesh-storage',
            'rigmesh-ram',
            'rigmesh-peripherals',
            'rigmesh-stream',
        ];

        foreach ($expectedPhp as $component) {
            $dir = $root . DIRECTORY_SEPARATOR . 'components' . DIRECTORY_SEPARATOR . $component;
            self::assertDirectoryExists($dir);
            self::assertFileExists($dir . DIRECTORY_SEPARATOR . 'LICENSE');
            self::assertFileExists($dir . DIRECTORY_SEPARATOR . 'composer.json');
            $composer = json_decode((string) file_get_contents($dir . DIRECTORY_SEPARATOR . 'composer.json'), true);
            self::assertIsArray($composer);
            self::assertSame('^8.6', $composer['require']['php'] ?? null, "{$component} must target PHP ^8.6");
        }

        $androidDir = $root . DIRECTORY_SEPARATOR . 'components' . DIRECTORY_SEPARATOR . 'rigmesh-android';
        self::assertDirectoryExists($androidDir);
        self::assertFileExists($androidDir . DIRECTORY_SEPARATOR . 'LICENSE');
        self::assertFileExists($androidDir . DIRECTORY_SEPARATOR . 'settings.gradle.kts');
        self::assertFileExists($androidDir . DIRECTORY_SEPARATOR . 'app' . DIRECTORY_SEPARATOR . 'build.gradle.kts');
    }

    public function testNodeComposesEnvHardwareDiscordAndDefaultClosedPolicy(): void
    {
        $loop = new StreamSelectLoop();
        $logs = [];
        $publisher = new class ($logs) implements MessagePublisherInterface {
            /** @param list<string> $logs */
            public function __construct(private array &$logs)
            {
            }

            public function publish(string $channelId, string $content): PromiseInterface
            {
                $this->logs[] = $content;

                return resolve(null);
            }
        };

        $runner = new class implements CommandRunnerInterface {
            public function run(array $command): CommandResult
            {
                return new CommandResult(0, 'Composer version 2.9.8 2026-05-13 09:28:38');
            }
        };

        $doctor = new EnvDoctor(
            providers: [
                new PhpToolchainProvider(
                    policy: new PhpVersionPolicy('8.6.1'),
                    versionOverride: '8.6.1',
                    loadedExtensionsOverride: ['curl', 'mbstring', 'openssl', 'sockets', 'sodium', 'zip'],
                ),
                new ComposerToolchainProvider($runner),
            ],
            osEnv: OsEnvironment::Windows,
            provenance: Provenance::Simulated,
        );

        $hardware = new HardwareRegistry([new PhpCpuBackend(OsEnvironment::Windows, Provenance::Simulated)]);
        $gate = new AuthorizationGate(['owner-1'], [CapabilityScope::Observe, CapabilityScope::Lifecycle]);

        $node = new Node(
            doctor: $doctor,
            hardware: $hardware,
            gate: $gate,
            logPublisher: $publisher,
            logChannelId: 'log-chan',
            loop: $loop,
            osEnv: OsEnvironment::Windows,
            provenance: Provenance::Simulated,
        );

        // Default-closed networking guard
        try {
            $node->startNetworkListener(static fn (Frame $f, string $p): Frame => new Frame(['ok' => true]));
            self::fail('Expected default-closed SharePolicy to block startNetworkListener().');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('disables network sharing', $e->getMessage());
        }

        $policySummary = $node->policySummary();
        self::assertFalse($policySummary['network_enabled']);
        self::assertFalse($policySummary['emergency_stopped']);

        $inv = null;
        $doc = null;
        $st = null;
        $stopped = null;

        $node->commands->dispatch('owner-1', 'status')->then(static function (array $r) use (&$st): void {
            $st = $r;
        });
        $node->commands->dispatch('owner-1', 'inventory')->then(static function (array $r) use (&$inv): void {
            $inv = $r;
        });
        $node->commands->dispatch('owner-1', 'doctor')->then(static function (array $r) use (&$doc): void {
            $doc = $r;
        });
        $node->commands->dispatch('owner-1', 'stop')->then(static function (array $r) use (&$stopped): void {
            $stopped = $r;
        });

        self::assertTrue($st['ok']);
        self::assertFalse($st['data']['network_exposed']);
        self::assertTrue($inv['ok']);
        self::assertSame(1, $inv['data']['device_count']);
        self::assertTrue($doc['ok']);
        self::assertTrue($doc['data']['healthy']);
        self::assertTrue($stopped['ok']);
        self::assertTrue($node->isStopped());
        self::assertTrue($node->policySummary()['emergency_stopped']);
        self::assertCount(1, $logs);
        self::assertStringContainsString('graceful stop', $logs[0]);
    }

    public function testNodeIntegratesVirtualGpuPoolLiveSwitchingAndAutoUpdater(): void
    {
        $doctor = new EnvDoctor([
            new PhpToolchainProvider(
                policy: new PhpVersionPolicy('8.6.1'),
                versionOverride: '8.6.1',
                loadedExtensionsOverride: ['curl', 'mbstring', 'openssl', 'sockets', 'sodium', 'zip'],
            ),
        ], OsEnvironment::LinuxNative, Provenance::Simulated);

        $pool = new VirtualGpuPool(
            poolId: 'pool-umbrella',
            displayName: 'Rigmesh Virtual Pooled GPU',
            members: [
                new PoolMember(
                    backendKey: 'local:dgpu.0',
                    device: new DeviceInfo('dgpu.0', DeviceKind::Dgpu, 'Local dGPU', 'vulkan', 'Generic', null, 8_589_934_592, Provenance::Simulated, OsEnvironment::LinuxNative),
                    isLocal: true,
                ),
                new PoolMember(
                    backendKey: 'peer-phone:adreno.0',
                    device: new DeviceInfo('adreno.0', DeviceKind::Dgpu, 'Android Adreno', 'android-vulkan', 'Qualcomm', null, 4_294_967_296, Provenance::Simulated, OsEnvironment::Android),
                    peerId: 'peer-phone',
                    isLocal: false,
                ),
            ],
            osEnv: OsEnvironment::LinuxNative,
            provenance: Provenance::Simulated,
        );
        $session = $pool->openSession('demo-vk', false, 'sess-umbrella');
        $pool->allocateResource($session->sessionId, 'buf-0', 'buffer', 'state');

        $fetcher = new class implements ReleaseFetcherInterface {
            public function fetchLatest(string $repository, bool $allowPrerelease = false, ?string $assetPattern = null): ?ReleaseInfo
            {
                return new ReleaseInfo($repository, 'v0.2.0', '0.2.0', 'pkg.tar.gz', 'https://example.invalid/pkg.tar.gz', str_repeat('a', 64));
            }

            public function downloadToFile(string $url, string $destinationPath): void
            {
            }
        };

        $gate = new AuthorizationGate(['owner-1'], [CapabilityScope::Observe, CapabilityScope::Control]);
        $node = new Node(
            doctor: $doctor,
            hardware: new HardwareRegistry([$pool]),
            gate: $gate,
            osEnv: OsEnvironment::LinuxNative,
            provenance: Provenance::Simulated,
            vgpuPool: $pool,
            updater: new AutoUpdater($fetcher),
            componentVersions: ['Valgorithms/rigmesh' => '0.1.0'],
        );

        $st = null;
        $node->commands->dispatch('owner-1', 'status')->then(static function (array $r) use (&$st): void {
            $st = $r;
        });
        self::assertTrue($st['ok']);
        self::assertTrue($st['data']['vgpu_pool_attached']);
        self::assertTrue($st['data']['auto_updater_attached']);

        $poolRes = null;
        $node->commands->dispatch('owner-1', 'pool')->then(static function (array $r) use (&$poolRes): void {
            $poolRes = $r;
        });
        self::assertTrue($poolRes['ok']);
        self::assertSame(12_884_901_888, $poolRes['data']['aggregated_memory_bytes']);

        $swRes = null;
        $node->commands->dispatch('owner-1', 'vgpu-switch', [
            'session_id' => 'sess-umbrella',
            'target_backend_key' => 'peer-phone:adreno.0',
            'reason' => 'integration_live_switch',
        ])->then(static function (array $r) use (&$swRes): void {
            $swRes = $r;
        });
        self::assertTrue($swRes['ok']);
        self::assertTrue($swRes['data']['switched_without_restart']);
        self::assertSame('peer-phone:adreno.0', $swRes['data']['to_backend_key']);

        $updCheck = null;
        $node->commands->dispatch('owner-1', 'update-check')->then(static function (array $r) use (&$updCheck): void {
            $updCheck = $r;
        });
        self::assertTrue($updCheck['ok']);
        self::assertSame(1, $updCheck['data']['updates_available']);

        $updApplyDenied = null;
        $node->commands->dispatch('owner-1', 'update-apply')->then(static function (array $r) use (&$updApplyDenied): void {
            $updApplyDenied = $r;
        });
        self::assertFalse($updApplyDenied['ok']);
        self::assertStringContainsString('env_manage', $updApplyDenied['error']);
    }

    public function testEncryptedTwoNodeWorkloadOffloadAndLocalFallback(): void
    {
        $loop = new StreamSelectLoop();
        $doctor = new EnvDoctor([
            new PhpToolchainProvider(
                policy: new PhpVersionPolicy('8.6.1'),
                versionOverride: '8.6.1',
                loadedExtensionsOverride: ['curl', 'mbstring', 'openssl', 'sockets', 'sodium', 'zip'],
            ),
        ], OsEnvironment::Windows, Provenance::Simulated);
        $hw = new HardwareRegistry([new PhpCpuBackend(OsEnvironment::Windows, Provenance::Simulated)]);

        $callerId = DeviceIdentity::generate();
        $workerId = DeviceIdentity::generate();

        $workerTrust = new TrustStore();
        $workerTrust->trust($callerId->publicKey, 'aurora', [CapabilityScope::Compute]);

        $callerTrust = new TrustStore();
        $callerTrust->trust($workerId->publicKey, 'x16', [CapabilityScope::Compute]);

        $workerPolicy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::Compute],
            allowedWorkloads: ['ml.small_rt'],
            maxDutyCyclePercent: 80,
        );

        $worker = new Node(
            doctor: $doctor,
            hardware: $hw,
            loop: $loop,
            osEnv: OsEnvironment::Windows,
            provenance: Provenance::Simulated,
            identity: $workerId,
            trustStore: $workerTrust,
            policy: $workerPolicy,
        );

        $caller = new Node(
            doctor: $doctor,
            hardware: $hw,
            loop: $loop,
            osEnv: OsEnvironment::Windows,
            provenance: Provenance::Simulated,
            identity: $callerId,
            trustStore: $callerTrust,
        );

        $uri = $worker->startNetworkListener(
            static fn (Frame $req, string $peerId): Frame => new Frame(['ok' => true], 'remote:' . strtoupper($req->payload)),
            '127.0.0.1:0',
        );

        $transport = new TcpTransportClient($uri, $callerId, $callerTrust, 3.0, $loop);
        $spec = new WorkloadSpec('ml.small_rt', maxP95Ms: 25.0, maxMissRate: 0.02, accuracyTolerance: 0.02);

        $localBase = new CandidateMetrics('local:dgpu', null, false, sampleCount: 20, accuracyPassed: true, computeP50Ms: 12.0, computeP95Ms: 14.0, hostGpuPercent: 20.0, localContentionGpuPercent: 90.0, provenance: Provenance::Simulated);
        $remoteBenefits = new CandidateMetrics('peer:npu', $workerId->peerId, true, sampleCount: 20, accuracyPassed: true, wireRttP50Ms: 3.6, wireRttP95Ms: 4.8, computeP50Ms: 12.0, computeP95Ms: 14.0, hostGpuPercent: 2.5, localContentionGpuPercent: 90.0, provenance: Provenance::Simulated);
        $remoteTooSlow = new CandidateMetrics('peer:npu', $workerId->peerId, true, sampleCount: 20, accuracyPassed: true, wireRttP50Ms: 18.0, wireRttP95Ms: 24.0, computeP50Ms: 12.0, computeP95Ms: 14.0, hostGpuPercent: 2.5, localContentionGpuPercent: 90.0, provenance: Provenance::Simulated);

        $remoteRes = null;
        $localRes = null;
        $fallbackRes = null;

        $caller->runWorkload($spec, 'frame1', static fn (string $p): string => 'local:' . $p, $transport, $localBase, $remoteBenefits)
            ->then(static function (array $r) use (&$remoteRes, $caller, $spec, $transport, $localBase, $remoteTooSlow, $worker, &$localRes, &$fallbackRes, $remoteBenefits, $loop): void {
                $remoteRes = $r;

                // Does-not-benefit stays local without sending over the wire
                $caller->runWorkload($spec, 'frame2', static fn (string $p): string => 'local:' . $p, $transport, $localBase, $remoteTooSlow)
                    ->then(static function (array $r2) use (&$localRes, $worker, $caller, $spec, $transport, $localBase, $remoteBenefits, &$fallbackRes, $loop): void {
                        $localRes = $r2;

                        // Stopping worker causes automatic local fallback
                        $worker->stop();
                        $caller->runWorkload($spec, 'frame3', static fn (string $p): string => 'local:' . $p, $transport, $localBase, $remoteBenefits)
                            ->then(static function (array $r3) use (&$fallbackRes, $loop): void {
                                $fallbackRes = $r3;
                                $loop->stop();
                            });
                    });
            });

        $loop->addTimer(5.0, static function () use ($loop): void {
            $loop->stop();
        });
        $loop->run();

        self::assertIsArray($remoteRes);
        self::assertSame('remote', $remoteRes['executed_on']);
        self::assertSame('remote:FRAME1', $remoteRes['result']);

        self::assertIsArray($localRes);
        self::assertSame('local', $localRes['executed_on']);
        self::assertSame('local:frame2', $localRes['result']);

        self::assertIsArray($fallbackRes);
        self::assertSame('local-fallback', $fallbackRes['executed_on']);
        self::assertSame('local:frame3', $fallbackRes['result']);
    }

    public function testPhpLocalIpcServerTalksToPythonRigmeshClientAndWorker(): void
    {
        $python = self::findPython();
        if ($python === null) {
            self::markTestSkipped('No working Python 3 interpreter found for cross-language loopback test.');
        }

        $root = dirname(__DIR__);
        $workerScript = $root . DIRECTORY_SEPARATOR . 'components' . DIRECTORY_SEPARATOR . 'rigmesh-hardware' . DIRECTORY_SEPARATOR . 'python' . DIRECTORY_SEPARATOR . 'worker.py';
        $protocolPy = $root . DIRECTORY_SEPARATOR . 'components' . DIRECTORY_SEPARATOR . 'rigmesh-protocol' . DIRECTORY_SEPARATOR . 'python' . DIRECTORY_SEPARATOR . 'src';
        $clientPy = $root . DIRECTORY_SEPARATOR . 'python' . DIRECTORY_SEPARATOR . 'src';
        $token = bin2hex(random_bytes(16));

        // 1. Test PHP -> Python worker discovery
        $env = array_merge($_ENV, getenv() ?: [], [
            'PYTHONPATH' => $protocolPy,
            'RIGMESH_WORKER_TOKEN' => $token,
            'RIGMESH_WORKER_PORT' => '0',
        ]);

        $proc = proc_open(
            [$python, $workerScript],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
            $root,
            $env,
            ['bypass_shell' => true],
        );
        self::assertIsResource($proc);
        fclose($pipes[0]);

        $devices = null;
        $shutdownAck = null;
        $exitCode = -1;

        try {
            $readyLine = trim((string) fgets($pipes[1]));
            if (!str_starts_with($readyLine, 'READY 127.0.0.1:')) {
                proc_terminate($proc);
                $stderr = (string) stream_get_contents($pipes[2]);
                self::fail("Worker did not print READY line (got '{$readyLine}'). Stderr: {$stderr}");
            }
            $addr = substr($readyLine, strlen('READY '));

            $loop = new StreamSelectLoop();
            $client = new LoopbackWorkerClient('tcp://' . $addr, $token, 'python-worker', 5.0, $loop);

            $client->discover()->then(
                static function (array $found) use (&$devices, $client, &$shutdownAck, $loop): void {
                    $devices = $found;
                    $client->request(['op' => 'shutdown'])->then(
                        static function ($frame) use (&$shutdownAck, $loop): void {
                            $shutdownAck = $frame->header;
                            $loop->stop();
                        },
                        static function () use ($loop): void {
                            $loop->stop();
                        }
                    );
                },
                static function (\Throwable $e) use ($loop): void {
                    $loop->stop();
                    throw $e;
                }
            );

            $loop->addTimer(5.0, static function () use ($loop): void {
                $loop->stop();
            });
            $loop->run();
        } finally {
            fclose($pipes[1]);
            fclose($pipes[2]);
            if ($shutdownAck === null) {
                proc_terminate($proc);
            }
            $exitCode = proc_close($proc);
        }

        self::assertSame(0, $exitCode);
        self::assertIsArray($devices);
        self::assertNotEmpty($devices);
        self::assertTrue((bool) ($shutdownAck['stopping'] ?? false));

        // 2. Test Python rigmesh_client -> PHP Node::startLocalIpcServer()
        $ipcLoop = new StreamSelectLoop();
        $doctor = new EnvDoctor([
            new PhpToolchainProvider(
                policy: new PhpVersionPolicy('8.6.1'),
                versionOverride: '8.6.1',
                loadedExtensionsOverride: ['curl', 'mbstring', 'openssl', 'sockets', 'sodium', 'zip'],
            ),
        ], OsEnvironment::Windows, Provenance::Simulated);
        $node = new Node($doctor, new HardwareRegistry([new PhpCpuBackend(OsEnvironment::Windows, Provenance::Simulated)]), loop: $ipcLoop);
        $ipcAddr = $node->startLocalIpcServer($token, '127.0.0.1:0', static fn (string $wid, string $p): string => strtoupper($p));
        $parsedPort = (int) parse_url($ipcAddr, PHP_URL_PORT);

        $pyCode = <<<'PY'
import sys, json
sys.path.insert(0, sys.argv[1])
from rigmesh_client import RigmeshClient
c = RigmeshClient("127.0.0.1", int(sys.argv[2]), sys.argv[3], timeout=3.0)
res, where = c.run_with_fallback("ml.small_rt", b"hello-ipc", lambda b: b"local")
print(json.dumps({"res": res.decode("utf-8"), "where": where}))
PY;

        $pyProc = proc_open(
            [$python, '-c', $pyCode, $clientPy, (string) $parsedPort, $token],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pyPipes,
            $root,
            null,
            ['bypass_shell' => true],
        );
        self::assertIsResource($pyProc);
        fclose($pyPipes[0]);

        $ipcLoop->addTimer(0.5, static function () use ($node, $ipcLoop): void {
            $node->stop();
            $ipcLoop->stop();
        });
        $ipcLoop->run();

        $pyOut = trim((string) stream_get_contents($pyPipes[1]));
        $pyErr = trim((string) stream_get_contents($pyPipes[2]));
        fclose($pyPipes[1]);
        fclose($pyPipes[2]);
        $pyExit = proc_close($pyProc);

        self::assertSame(0, $pyExit, "Python rigmesh_client failed: {$pyErr}");
        $decoded = json_decode($pyOut, true);
        self::assertSame('HELLO-IPC', $decoded['res'] ?? null);
        self::assertSame('rigmesh', $decoded['where'] ?? null);
    }

    public function testNodeVgpuBridgeLocalIpcAndApplyUpdateWithRollback(): void
    {
        $loop = new StreamSelectLoop();
        $doctor = new EnvDoctor([
            new PhpToolchainProvider(
                policy: new PhpVersionPolicy('8.6.1'),
                versionOverride: '8.6.1',
                loadedExtensionsOverride: ['curl', 'mbstring', 'openssl', 'sockets', 'sodium', 'zip'],
            ),
        ], OsEnvironment::LinuxNative, Provenance::Simulated);

        $pool = new VirtualGpuPool(
            poolId: 'pool-v2',
            displayName: 'Rigmesh Virtual Pooled GPU',
            members: [
                new PoolMember('local:lvp.0', new DeviceInfo('lvp.0', DeviceKind::Dgpu, 'Local LVP 0', 'vulkan', 'Mesa', null, 8_589_934_592, Provenance::Simulated, OsEnvironment::LinuxNative), isLocal: true),
                new PoolMember('local:lvp.1', new DeviceInfo('lvp.1', DeviceKind::Dgpu, 'Local LVP 1', 'vulkan', 'Mesa', null, 8_589_934_592, Provenance::Simulated, OsEnvironment::LinuxNative), isLocal: true),
            ],
            osEnv: OsEnvironment::LinuxNative,
            provenance: Provenance::Simulated,
        );

        $newBytes = 'verified-v0.2.0-artifact-bytes';
        $newHash = hash('sha256', $newBytes);
        $fetcher = new class ($newBytes, $newHash) implements ReleaseFetcherInterface {
            public function __construct(private string $payload, private string $sha256)
            {
            }

            public function fetchLatest(string $repository, bool $allowPrerelease = false, ?string $assetPattern = null): ?ReleaseInfo
            {
                return new ReleaseInfo($repository, 'v0.2.0', '0.2.0', 'rigmesh-v0.2.0.bin', 'https://example.invalid/rigmesh-v0.2.0.bin', $this->sha256);
            }

            public function downloadToFile(string $url, string $destinationPath): void
            {
                file_put_contents($destinationPath, $this->payload);
            }
        };

        $gate = new AuthorizationGate(['owner-1'], [CapabilityScope::Observe, CapabilityScope::Control, CapabilityScope::EnvManage]);
        $node = new Node(
            doctor: $doctor,
            hardware: new HardwareRegistry([$pool]),
            gate: $gate,
            loop: $loop,
            osEnv: OsEnvironment::LinuxNative,
            provenance: Provenance::Simulated,
            vgpuPool: $pool,
            updater: new AutoUpdater($fetcher),
            componentVersions: ['Valgorithms/rigmesh' => '0.1.1'],
        );

        $token = 'umbrella-v2-token';
        $bridgeAddr = $node->startVgpuBridgeServer($token, '127.0.0.1:0');
        $ipcAddr = $node->startLocalIpcServer($token, '127.0.0.1:0');

        $codec = new \Valgorithms\Rigmesh\Protocol\Framing\FrameCodec();
        $connector = new \React\Socket\Connector(['dns' => false, 'timeout' => 2.0], $loop);
        $bridgeReplies = [];
        $ipcReplies = [];
        $doneCount = 0;

        $checkDone = static function () use (&$doneCount, $node, $loop): void {
            $doneCount++;
            if ($doneCount === 2) {
                $node->stop();
                $loop->stop();
            }
        };

        $connector->connect($bridgeAddr)->then(static function (\React\Socket\ConnectionInterface $conn) use ($codec, $token, &$bridgeReplies, $checkDone): void {
            $buf = '';
            $conn->on('data', static function (string $chunk) use ($codec, $conn, &$buf, &$bridgeReplies, $checkDone): void {
                $buf .= $chunk;
                foreach ($codec->drain($buf) as $f) {
                    $bridgeReplies[] = $f;
                }
                if (count($bridgeReplies) === 3) {
                    $conn->close();
                    $checkDone();
                }
            });
            $conn->write($codec->encode(new Frame(['op' => 'open_session', 'token' => $token, 'session_id' => 'umb-1', 'application_id' => 'vk'])));
            $conn->write($codec->encode(new Frame(['op' => 'switch_backend', 'token' => $token, 'session_id' => 'umb-1', 'target_backend_key' => 'local:lvp.1', 'reason' => 'test_switch'])));
            $conn->write($codec->encode(new Frame(['op' => 'poll_switch', 'token' => $token, 'session_id' => 'umb-1'])));
        });

        $sendIpc = static function (array $header) use ($connector, $ipcAddr, $codec, &$ipcReplies): PromiseInterface {
            return $connector->connect($ipcAddr)->then(static function (\React\Socket\ConnectionInterface $conn) use ($codec, $header, &$ipcReplies): PromiseInterface {
                $deferred = new \React\Promise\Deferred();
                $buf = '';
                $conn->on('data', static function (string $chunk) use ($codec, $conn, &$buf, &$ipcReplies, $deferred): void {
                    $buf .= $chunk;
                    $frames = $codec->drain($buf);
                    if ($frames !== []) {
                        $ipcReplies[] = $frames[0];
                        $conn->close();
                        $deferred->resolve($frames[0]);
                    }
                });
                $conn->write($codec->encode(new Frame($header)));

                return $deferred->promise();
            });
        };

        $sendIpc(['op' => 'pool', 'token' => $token])
            ->then(static fn (): PromiseInterface => $sendIpc(['op' => 'update-check', 'token' => $token]))
            ->then(static fn () => $checkDone());

        $loop->addTimer(3.0, static function () use ($node, $loop): void {
            $node->stop();
            $loop->stop();
        });
        $loop->run();

        self::assertCount(3, $bridgeReplies);
        self::assertTrue($bridgeReplies[0]->header['ok']);
        self::assertSame('local:lvp.1', $bridgeReplies[1]->header['migration']['to_backend_key']);
        self::assertSame('local:lvp.1', $bridgeReplies[2]->header['active_backend_key']);
        self::assertCount(2, $ipcReplies);
        self::assertSame(17_179_869_184, $ipcReplies[0]->header['pool']['aggregated_memory_bytes']);
        self::assertSame(1, $ipcReplies[1]->header['updates_available']);
        self::assertTrue($node->isStopped());

        // Test applyUpdate success + automatic rollback on failing health check
        $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-node-upd-' . bin2hex(random_bytes(4));
        mkdir($tmpDir, 0750, true);
        $target = $tmpDir . DIRECTORY_SEPARATOR . 'artifact.bin';
        file_put_contents($target, 'old-v0.1.1-bytes');

        try {
            $rolled = $node->applyUpdate('Valgorithms/rigmesh', $target, null, static fn (): bool => false);
            self::assertFalse($rolled['applied']);
            self::assertTrue($rolled['rolled_back']);
            self::assertSame('old-v0.1.1-bytes', file_get_contents($target));

            $applied = null;
            $node->commands->dispatch('owner-1', 'update-apply', [
                'repository' => 'Valgorithms/rigmesh',
                'target_path' => $target,
            ])->then(static function (array $r) use (&$applied): void {
                $applied = $r;
            });
            self::assertTrue($applied['ok']);
            self::assertTrue($applied['data']['applied']);
            self::assertFalse($applied['data']['rolled_back']);
            self::assertSame($newBytes, file_get_contents($target));
        } finally {
            foreach (glob($tmpDir . DIRECTORY_SEPARATOR . '*') ?: [] as $f) {
                @unlink($f);
            }
            @rmdir($tmpDir);
        }
    }

    public function testNodeIntegratesRemoteStorageServerPoolAndPythonIpc(): void
    {
        $python = self::findPython();
        if ($python === null) {
            self::markTestSkipped('No working Python 3 interpreter found for cross-language storage IPC test.');
        }

        $baseDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-node-storage-' . bin2hex(random_bytes(4));
        $shareDir = $baseDir . DIRECTORY_SEPARATOR . 'share';
        $chunkDir = $baseDir . DIRECTORY_SEPARATOR . 'chunks';
        mkdir($shareDir, 0750, true);
        mkdir($chunkDir, 0750, true);

        $loop = new StreamSelectLoop();
        $doctor = new EnvDoctor([
            new PhpToolchainProvider(
                policy: new PhpVersionPolicy('8.6.1'),
                versionOverride: '8.6.1',
                loadedExtensionsOverride: ['curl', 'mbstring', 'openssl', 'sockets', 'sodium', 'zip'],
            ),
        ], OsEnvironment::LinuxNative, Provenance::Simulated);

        $serverId = DeviceIdentity::generate();
        $clientId = DeviceIdentity::generate();

        $serverTrust = new TrustStore();
        $serverTrust->trust($clientId->publicKey, 'remote-peer', [
            CapabilityScope::StorageRead,
            CapabilityScope::StorageWrite,
            CapabilityScope::StorageDelete,
        ]);

        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'storage-node', [CapabilityScope::StorageRead]);

        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::StorageRead, CapabilityScope::StorageWrite, CapabilityScope::StorageDelete],
            allowedStorageShares: ['models'],
        );

        $store = new JailedFilesystemStore([
            new ShareConfig('models', $shareDir, 'Models', StorageShareMode::ReadWrite, quotaBytes: 1_048_576),
        ]);
        $chunkStore = new LocalChunkStore($serverId->peerId, $chunkDir, 1_048_576);
        $pool = new VirtualStoragePool('pool-node', 'Node Storage Pool', [$chunkStore], chunkSizeBytes: 4_096, replicationFactor: 1);

        $node = new Node(
            doctor: $doctor,
            hardware: new HardwareRegistry([new PhpCpuBackend(OsEnvironment::LinuxNative, Provenance::Simulated)]),
            loop: $loop,
            osEnv: OsEnvironment::LinuxNative,
            provenance: Provenance::Simulated,
            identity: $serverId,
            trustStore: $serverTrust,
            policy: $policy,
            storageStore: $store,
            storagePool: $pool,
        );

        try {
            // 1. Encrypted two-node StorageClient -> Node::startStorageNetworkListener()
            $storageAddr = $node->startStorageNetworkListener('127.0.0.1:0', $chunkStore);
            $transport = new TcpTransportClient($storageAddr, $clientId, $clientTrust, 5.0, $loop);
            $storageClient = new StorageClient($transport, chunkSizeBytes: 4_096);

            $remoteOut = null;
            $storageClient->uploadBytes('models', 'hello.txt', 'rigmesh-storage-v0.1')
                ->then(static fn () => $storageClient->downloadBytes('models', 'hello.txt'))
                ->then(static function (string $bytes) use (&$remoteOut, $loop): void {
                    $remoteOut = $bytes;
                    $loop->stop();
                });

            $loop->addTimer(4.0, static function () use ($loop): void {
                $loop->stop();
            });
            $loop->run();

            self::assertSame('rigmesh-storage-v0.1', $remoteOut);

            // 2. Python RigmeshClient -> Node::startLocalIpcServer() storage + pool ops
            $token = bin2hex(random_bytes(16));
            $ipcAddr = $node->startLocalIpcServer($token, '127.0.0.1:0');
            $port = (int) parse_url($ipcAddr, PHP_URL_PORT);
            $clientPy = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'python' . DIRECTORY_SEPARATOR . 'src';

            $pyCode = <<<'PY'
import sys, json
sys.path.insert(0, sys.argv[1])
from rigmesh_client import RigmeshClient
c = RigmeshClient("127.0.0.1", int(sys.argv[2]), sys.argv[3], timeout=3.0)
st = c.status()
shares = c.storage_shares()
w = c.storage_write("models", "py.bin", b"from-python")
r = c.storage_read("models", "py.bin")
pp = c.storage_pool_put("obj/py.bin", b"pooled-from-python")
pg = c.storage_pool_get("obj/py.bin")
p = c.storage_pool()
d = c.storage_delete("models", "py.bin")
print(json.dumps({
    "storage_attached": st["storage_attached"],
    "storage_pool_attached": st["storage_pool_attached"],
    "share_id": shares["shares"][0]["share_id"],
    "written": w["entry"]["size_bytes"],
    "read": r.payload.decode("utf-8"),
    "pool_put": pp["object"]["size_bytes"],
    "pool_get": pg.payload.decode("utf-8"),
    "pool_objs": p["pool"]["object_count"],
    "deleted": d["deleted"],
}))
PY;

            $proc = proc_open(
                [$python, '-c', $pyCode, $clientPy, (string) $port, $token],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                $pipes,
                dirname(__DIR__),
                null,
                ['bypass_shell' => true],
            );
            self::assertIsResource($proc);
            fclose($pipes[0]);

            $loop->addTimer(1.0, static function () use ($node, $loop): void {
                $node->stop();
                $loop->stop();
            });
            $loop->run();

            $pyOut = trim((string) stream_get_contents($pipes[1]));
            $pyErr = trim((string) stream_get_contents($pipes[2]));
            fclose($pipes[1]);
            fclose($pipes[2]);
            $exit = proc_close($proc);

            self::assertSame(0, $exit, "Python storage IPC failed: {$pyErr}");
            $decoded = json_decode($pyOut, true);
            self::assertTrue($decoded['storage_attached'] ?? false);
            self::assertTrue($decoded['storage_pool_attached'] ?? false);
            self::assertSame('models', $decoded['share_id'] ?? null);
            self::assertSame(11, $decoded['written'] ?? null);
            self::assertSame('from-python', $decoded['read'] ?? null);
            self::assertSame(18, $decoded['pool_put'] ?? null);
            self::assertSame('pooled-from-python', $decoded['pool_get'] ?? null);
            self::assertSame(1, $decoded['pool_objs'] ?? null);
            self::assertTrue($decoded['deleted'] ?? false);
            self::assertTrue($node->isStopped());
        } finally {
            $node->stop();
            if (is_dir($baseDir)) {
                $it = new \RecursiveIteratorIterator(
                    new \RecursiveDirectoryIterator($baseDir, \RecursiveDirectoryIterator::SKIP_DOTS),
                    \RecursiveIteratorIterator::CHILD_FIRST
                );
                foreach ($it as $item) {
                    if ($item->isDir() && !$item->isLink()) {
                        @rmdir($item->getPathname());
                    } else {
                        @unlink($item->getPathname());
                    }
                }
                @rmdir($baseDir);
            }
        }
    }

    public function testNodeIntegratesRemoteRamPoolBridgesAndPythonIpc(): void
    {
        $python = self::findPython();
        if ($python === null) {
            self::markTestSkipped('No working Python 3 interpreter found for cross-language RAM IPC test.');
        }

        $loop = new StreamSelectLoop();
        $doctor = new EnvDoctor([
            new PhpToolchainProvider(
                policy: new PhpVersionPolicy('8.6.1'),
                versionOverride: '8.6.1',
                loadedExtensionsOverride: ['curl', 'mbstring', 'openssl', 'sockets', 'sodium', 'zip', 'zlib'],
            ),
        ], OsEnvironment::LinuxNative, Provenance::Simulated);

        $serverId = DeviceIdentity::generate();
        $clientId = DeviceIdentity::generate();

        $serverTrust = new TrustStore();
        $serverTrust->trust($clientId->publicKey, 'coord', [CapabilityScope::RamPoolRead, CapabilityScope::RamPoolWrite]);
        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'ram-peer', [CapabilityScope::RamPoolRead]);

        $donorPolicy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::RamPoolRead, CapabilityScope::RamPoolWrite],
            maxSharedRamBytes: 1_048_576,
            minHostFreeRamPercent: 10.0,
        );
        $donorSlab = new LocalRamSlab($serverId->peerId, 'slab-donor', 'Donor RAM', 262_144, 4_096, true, null, Provenance::Simulated);
        $donorNode = new Node(
            doctor: $doctor,
            hardware: new HardwareRegistry([new PhpCpuBackend(OsEnvironment::LinuxNative, Provenance::Simulated)]),
            loop: $loop,
            osEnv: OsEnvironment::LinuxNative,
            provenance: Provenance::Simulated,
            identity: $serverId,
            trustStore: $serverTrust,
            policy: $donorPolicy,
            ramSlab: $donorSlab,
        );

        $ramUri = $donorNode->startRamNetworkListener('127.0.0.1:0');
        $remoteSlab = new RemoteRamSlab($serverId->peerId, new TcpTransportClient($ramUri, $clientId, $clientTrust, 5.0, $loop), 262_144, 4_096, 'slab-donor', 'Donor RAM', 0, Provenance::Simulated);
        $pool = new VirtualRamPool('pool-node-ram', 'Node RAM Pool', [$remoteSlab], 4_096, 1, null, 4, true, Provenance::Simulated);
        $pool->createRegion('swap0', 8_192);

        $coordNode = new Node(
            doctor: $doctor,
            hardware: new HardwareRegistry([new PhpCpuBackend(OsEnvironment::LinuxNative, Provenance::Simulated)]),
            loop: $loop,
            osEnv: OsEnvironment::LinuxNative,
            provenance: Provenance::Simulated,
            identity: $clientId,
            trustStore: $clientTrust,
            ramPool: $pool,
        );

        $nbdAddr = $coordNode->startRamNbdBridge('swap0', '127.0.0.1:0');
        $iscsiAddr = $coordNode->startRamIscsiBridge('swap0', '127.0.0.1:0');
        self::assertStringContainsString('127.0.0.1:', $nbdAddr);
        self::assertStringContainsString('127.0.0.1:', $iscsiAddr);

        $token = bin2hex(random_bytes(16));
        $ipcAddr = $coordNode->startLocalIpcServer($token, '127.0.0.1:0');
        $port = (int) parse_url($ipcAddr, PHP_URL_PORT);
        $clientPy = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'python' . DIRECTORY_SEPARATOR . 'src';

        $pyCode = <<<'PY'
import sys, json
sys.path.insert(0, sys.argv[1])
from rigmesh_client import RigmeshClient
c = RigmeshClient("127.0.0.1", int(sys.argv[2]), sys.argv[3], timeout=4.0)
st = c.status()
cr = c.ram_region_create("py0", 8192)
wr = c.ram_write("py0", 128, b"remote-ram-from-python")
rd = c.ram_read("py0", 128, 22)
pl = c.ram_pool()
ds = c.ram_region_destroy("py0")
print(json.dumps({
    "ram_pool_attached": st["ram_pool_attached"],
    "created": cr["region"]["size_bytes"],
    "written": wr["bytes_written"],
    "read": rd.payload.decode("utf-8"),
    "regions": pl["pool"]["region_count"],
    "destroyed": ds["destroyed"],
}))
PY;

        try {
            $proc = proc_open(
                [$python, '-c', $pyCode, $clientPy, (string) $port, $token],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                $pipes,
                dirname(__DIR__),
                null,
                ['bypass_shell' => true],
            );
            self::assertIsResource($proc);
            fclose($pipes[0]);

            $loop->addTimer(1.5, static function () use ($coordNode, $donorNode, $loop): void {
                $coordNode->stop();
                $donorNode->stop();
                $loop->stop();
            });
            $loop->run();

            $pyOut = trim((string) stream_get_contents($pipes[1]));
            $pyErr = trim((string) stream_get_contents($pipes[2]));
            fclose($pipes[1]);
            fclose($pipes[2]);
            $exit = proc_close($proc);

            self::assertSame(0, $exit, "Python RAM IPC failed: {$pyErr}");
            $decoded = json_decode($pyOut, true);
            self::assertTrue($decoded['ram_pool_attached'] ?? false);
            self::assertSame(8_192, $decoded['created'] ?? null);
            self::assertSame(22, $decoded['written'] ?? null);
            self::assertSame('remote-ram-from-python', $decoded['read'] ?? null);
            self::assertSame(2, $decoded['regions'] ?? null);
            self::assertTrue($decoded['destroyed'] ?? false);
            self::assertSame(0, $donorSlab->usedBytes());
        } finally {
            $coordNode->stop();
            $donorNode->stop();
        }
    }

    public function testNodeWanGuestInviteUdpRelayFallbackAndInstantKick(): void
    {
        $loop = new StreamSelectLoop();
        $doctor = new EnvDoctor([
            new PhpToolchainProvider(
                policy: new PhpVersionPolicy('8.6.1'),
                versionOverride: '8.6.1',
                loadedExtensionsOverride: ['curl', 'mbstring', 'openssl', 'sockets', 'sodium', 'zip'],
            ),
        ], OsEnvironment::LinuxNative, Provenance::Simulated);

        // Default-closed node refuses WAN listeners and guest invites
        $closedNode = new Node($doctor, new HardwareRegistry([new PhpCpuBackend(OsEnvironment::LinuxNative, Provenance::Simulated)]), loop: $loop);
        try {
            $closedNode->startUdpNetworkListener(static fn (Frame $f): Frame => $f);
            self::fail('Expected default-closed policy to block UDP WAN listener.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('WAN', $e->getMessage());
        }
        try {
            $closedNode->issueGuestInvite();
            self::fail('Expected default-closed policy to block guest invite.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('Guest', $e->getMessage());
        }

        // WAN + guest-enabled host node + separate blind relay node
        $hostId = DeviceIdentity::generate();
        $guestId = DeviceIdentity::generate();
        $relayId = DeviceIdentity::generate();

        $hostPolicy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::StreamView, CapabilityScope::InputGamepad, CapabilityScope::Control],
            wanEnabled: true,
            allowGuestSharing: true,
            maxConcurrentGuests: 1,
            maxWanBitrateKbps: 15_000,
            allowedGuestApplications: ['demo-game'],
        );
        $hostNode = new Node(
            doctor: $doctor,
            hardware: new HardwareRegistry([new PhpCpuBackend(OsEnvironment::LinuxNative, Provenance::Simulated)]),
            loop: $loop,
            osEnv: OsEnvironment::LinuxNative,
            provenance: Provenance::Simulated,
            identity: $hostId,
            policy: $hostPolicy,
        );
        $relayNode = new Node(
            doctor: $doctor,
            hardware: new HardwareRegistry([new PhpCpuBackend(OsEnvironment::LinuxNative, Provenance::Simulated)]),
            loop: $loop,
            osEnv: OsEnvironment::LinuxNative,
            provenance: Provenance::Simulated,
            identity: $relayId,
            policy: new SharePolicy(networkEnabled: true, wanEnabled: true),
        );

        // Issue invite (forbidden Control scope stripped + bitrate clamped to policy max 15_000)
        $grant = $hostNode->issueGuestInvite(
            trustTier: PeerTrustTier::TimeBoxedGuest,
            requestedScopes: [CapabilityScope::StreamView, CapabilityScope::InputGamepad, CapabilityScope::Control],
            allowedApplications: ['demo-game'],
            ttlSeconds: 300,
            idleTimeoutSeconds: 120,
            maxBitrateKbps: 50_000,
            wanAllowed: true,
        );
        self::assertSame([CapabilityScope::StreamView, CapabilityScope::InputGamepad], $grant->grantedScopes);
        self::assertSame(15_000, $grant->maxBitrateKbps);

        $session = $hostNode->redeemGuestInvite($grant->inviteCode, $guestId->publicKey, 'friend-pc');
        self::assertTrue($hostNode->trustStore->isTrusted($guestId->peerId));

        $guestTrust = new TrustStore();
        $guestTrust->trust($hostId->publicKey, 'host-pc', [CapabilityScope::StreamView, CapabilityScope::InputGamepad]);

        $relayUri = $relayNode->startBlindRelayServer('127.0.0.1:0');
        $udpAddr = $hostNode->startUdpNetworkListener(
            static fn (Frame $f): Frame => new Frame(['via' => 'udp'], 'ok:' . $f->payload),
            '127.0.0.1:0',
            null,
            enableStunResponder: true,
            requiredScope: CapabilityScope::StreamView,
        );
        [$udpHost, $udpPort] = StunCodec::splitHostPort($udpAddr);

        $directReply = null;
        $relayReply = null;
        $postKickErr = null;
        $connector = new WanConnector($guestId, $guestTrust, $loop);

        $hostNode->connectToBlindRelay(
            $relayUri,
            static fn (Frame $f): Frame => new Frame(['via' => 'relay'], 'rel:' . $f->payload),
            [new IceCandidate('h1', 'host', 'udp', $udpHost, $udpPort, priority: 200)],
            requiredScope: CapabilityScope::StreamView,
        )->then(static function () use ($connector, $hostNode, $session, $hostId, $relayUri, $udpHost, $udpPort, &$directReply, &$relayReply, &$postKickErr): void {
            $goodCand = new IceCandidate('h1', 'host', 'udp', $udpHost, $udpPort, priority: 200);
            $connector->connect([$goodCand], $hostId->peerId, $relayUri, 0.3, 2.0)->then(
                static function (TransportInterface $t) use (&$directReply): void {
                    $t->sendFrame(new Frame(['op' => 'view', 'application_id' => 'demo-game'], 'frame1'))->then(
                        static function (Frame $r) use ($t, &$directReply): void {
                            $directReply = $r;
                            $t->close();
                        },
                    );
                },
            );

            // Empty candidate list forces blind relay fallback, then kick revokes guest immediately
            $connector->connect([], $hostId->peerId, $relayUri, 0.2, 2.0)->then(
                static function (TransportInterface $t) use ($hostNode, $session, &$relayReply, &$postKickErr): void {
                    $t->sendFrame(new Frame(['op' => 'view', 'application_id' => 'demo-game'], 'frame2'))->then(
                        static function (Frame $r) use ($t, $hostNode, $session, &$relayReply, &$postKickErr): void {
                            $relayReply = $r;
                            self::assertTrue($hostNode->kickGuestSession($session->sessionId));
                            $t->sendFrame(new Frame(['op' => 'view', 'application_id' => 'demo-game'], 'after-kick'))->then(
                                null,
                                static function (\Throwable $e) use ($t, &$postKickErr): void {
                                    $postKickErr = $e->getMessage();
                                    $t->close();
                                },
                            );
                        },
                    );
                },
            );
        });

        $statusArr = null;
        $hostNode->status()->then(static function (array $s) use (&$statusArr): void {
            $statusArr = $s;
        });

        $loop->addTimer(0.8, static function () use ($hostNode, $relayNode, $loop): void {
            $hostNode->stop();
            $relayNode->stop();
            $loop->stop();
        });
        $loop->run();

        self::assertTrue($statusArr['wan_enabled'] ?? false);
        self::assertTrue($statusArr['guest_sharing_enabled'] ?? false);
        self::assertSame(1, $statusArr['active_guest_sessions'] ?? 0);
        self::assertInstanceOf(Frame::class, $directReply);
        self::assertSame('ok:frame1', $directReply->payload);
        self::assertInstanceOf(Frame::class, $relayReply);
        self::assertSame('rel:frame2', $relayReply->payload);
        self::assertIsString($postKickErr);
        self::assertStringContainsString('revoked', $postKickErr);
        self::assertFalse($hostNode->trustStore->isTrusted($guestId->peerId));
    }

    public function testNodeIntegratesPeripheralsLanWanDatagramPanicReleaseAndPythonIpc(): void
    {
        $python = self::findPython();
        if ($python === null) {
            self::markTestSkipped('No working Python 3 interpreter found for cross-language peripherals IPC test.');
        }

        $loop = new StreamSelectLoop();
        $doctor = new EnvDoctor([
            new PhpToolchainProvider(
                policy: new PhpVersionPolicy('8.6.1'),
                versionOverride: '8.6.1',
                loadedExtensionsOverride: ['curl', 'mbstring', 'openssl', 'sockets', 'sodium', 'zip', 'zlib'],
            ),
        ], OsEnvironment::LinuxNative, Provenance::Simulated);

        $hostId = DeviceIdentity::generate();
        $clientId = DeviceIdentity::generate();
        $trust = new TrustStore();
        $trust->trust($clientId->publicKey, 'remote-ctrl', [
            CapabilityScope::InputPointer,
            CapabilityScope::InputKeyboard,
            CapabilityScope::InputGamepad,
        ]);
        $trust->trust($hostId->publicKey, 'local-ipc', [
            CapabilityScope::InputPointer,
            CapabilityScope::InputKeyboard,
            CapabilityScope::InputGamepad,
        ]);

        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [
                CapabilityScope::InputPointer,
                CapabilityScope::InputKeyboard,
                CapabilityScope::InputGamepad,
            ],
            wanEnabled: true,
            allowGuestSharing: true,
            maxConcurrentGuests: 2,
        );

        $injector = new VirtualInputInjector();
        $pServer = new PeripheralServer($injector, $policy, $trust, localPeerId: $hostId->peerId);
        $router = new FocusRouter(
            [
                new ScreenNode('desktop', 'Desktop', 2560, 1440, ['right' => 'laptop']),
                new ScreenNode('laptop', 'Laptop', 1920, 1080, ['left' => 'desktop']),
            ],
            'desktop',
            static function () use ($pServer): void {
                $pServer->releaseAllPeers();
            },
        );

        $node = new Node(
            doctor: $doctor,
            hardware: new HardwareRegistry([new PhpCpuBackend(OsEnvironment::LinuxNative, Provenance::Simulated)]),
            loop: $loop,
            osEnv: OsEnvironment::LinuxNative,
            provenance: Provenance::Simulated,
            identity: $hostId,
            trustStore: $trust,
            policy: $policy,
            peripheralInjector: $injector,
            focusRouter: $router,
            peripheralServer: $pServer,
        );

        // 1. Encrypted UDP WAN datagram fast-path
        $clientTrust = new TrustStore();
        $clientTrust->trust($hostId->publicKey, 'host', [CapabilityScope::InputPointer, CapabilityScope::InputKeyboard]);
        $udpAddr = $node->startPeripheralUdpListener('127.0.0.1:0');
        $udpTransport = new UdpTransportClient($udpAddr, $clientId, $clientTrust, 3.0, $loop);
        $pClient = new PeripheralClient($udpTransport);
        $pClient->sendEvent(new HidEvent(1, 100, InputEventKind::PointerMoveRel, dx: 7, dy: -3), preferDatagram: true);

        // 2. Python RigmeshClient -> Node::startLocalIpcServer() peripherals ops
        $token = bin2hex(random_bytes(16));
        $ipcAddr = $node->startLocalIpcServer($token, '127.0.0.1:0');
        $port = (int) parse_url($ipcAddr, PHP_URL_PORT);
        $clientPy = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'python' . DIRECTORY_SEPARATOR . 'src';

        $pyCode = <<<'PY'
import sys, json
sys.path.insert(0, sys.argv[1])
from rigmesh_client import RigmeshClient
c = RigmeshClient("127.0.0.1", int(sys.argv[2]), sys.argv[3], timeout=3.0)
st = c.status()
ps = c.peripherals_status()
fc = c.peripherals_focus(edge="right")
ev = c.peripherals_send({"seq": 2, "timestamp_us": 200, "kind": "key_down", "code": 4, "pressed": True}, peer_id=sys.argv[4])
ra = c.peripherals_release_all()
print(json.dumps({
    "peripherals_attached": st["peripherals_attached"],
    "peripherals_listening": st["peripherals_listening"],
    "driver": ps["server"]["driver"],
    "active_peer_id": fc["active_peer_id"],
    "accepted": ev["accepted"],
    "released_events": ra["released_events"],
}))
PY;

        try {
            $proc = proc_open(
                [$python, '-c', $pyCode, $clientPy, (string) $port, $token, $hostId->peerId],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                $pipes,
                dirname(__DIR__),
                null,
                ['bypass_shell' => true],
            );
            self::assertIsResource($proc);
            fclose($pipes[0]);

            $loop->addTimer(0.8, static function () use ($udpTransport, $node, $loop): void {
                $udpTransport->close();
                $node->stop();
                $loop->stop();
            });
            $loop->run();

            $pyOut = trim((string) stream_get_contents($pipes[1]));
            $pyErr = trim((string) stream_get_contents($pipes[2]));
            fclose($pipes[1]);
            fclose($pipes[2]);
            $exit = proc_close($proc);

            self::assertSame(0, $exit, "Python peripherals IPC failed: {$pyErr}");
            $decoded = json_decode($pyOut, true);
            self::assertTrue($decoded['peripherals_attached'] ?? false);
            self::assertTrue($decoded['peripherals_listening'] ?? false);
            self::assertSame('virtual-memory', $decoded['driver'] ?? null);
            self::assertSame('laptop', $decoded['active_peer_id'] ?? null);
            self::assertTrue($decoded['accepted'] ?? false);
            self::assertGreaterThanOrEqual(1, $decoded['released_events'] ?? 0);

            $sawDatagramMove = false;
            foreach ($injector->injectedEvents() as $ev) {
                if ($ev->kind === InputEventKind::PointerMoveRel && $ev->dx === 7 && $ev->dy === -3) {
                    $sawDatagramMove = true;
                }
            }
            self::assertTrue($sawDatagramMove);
            self::assertTrue($node->isStopped());
        } finally {
            $udpTransport->close();
            $node->stop();
        }
    }

    public function testNodeIntegratesStreamWanUdpFragmentsAbrIdrRelayAndPythonIpc(): void
    {
        $python = self::findPython();
        if ($python === null) {
            self::markTestSkipped('No working Python 3 interpreter found for cross-language stream IPC test.');
        }

        $loop = new StreamSelectLoop();
        $doctor = new EnvDoctor([
            new PhpToolchainProvider(
                policy: new PhpVersionPolicy('8.6.1'),
                versionOverride: '8.6.1',
                loadedExtensionsOverride: ['curl', 'mbstring', 'openssl', 'sockets', 'sodium', 'zip', 'zlib'],
            ),
        ], OsEnvironment::LinuxNative, Provenance::Simulated);

        $hostId = DeviceIdentity::generate();
        $guestId = DeviceIdentity::generate();
        $relayId = DeviceIdentity::generate();

        $trust = new TrustStore();
        $trust->trust($guestId->publicKey, 'guest-viewer', [CapabilityScope::StreamView], PeerTrustTier::TimeBoxedGuest, allowedApplications: ['demo-game']);

        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::StreamView],
            wanEnabled: true,
            allowGuestSharing: true,
            maxConcurrentGuests: 1,
            maxWanBitrateKbps: 12_000,
            allowedGuestApplications: ['demo-game'],
        );

        $encoder = new SyntheticCaptureEncoder();
        $streamServer = new StreamServer($encoder, $policy, $trust, OsEnvironment::LinuxNative);

        $hostNode = new Node(
            doctor: $doctor,
            hardware: new HardwareRegistry([new PhpCpuBackend(OsEnvironment::LinuxNative, Provenance::Simulated)]),
            loop: $loop,
            osEnv: OsEnvironment::LinuxNative,
            provenance: Provenance::Simulated,
            identity: $hostId,
            trustStore: $trust,
            policy: $policy,
            streamEncoder: $encoder,
            streamServer: $streamServer,
        );
        $relayNode = new Node(
            doctor: $doctor,
            hardware: new HardwareRegistry([new PhpCpuBackend(OsEnvironment::LinuxNative, Provenance::Simulated)]),
            loop: $loop,
            osEnv: OsEnvironment::LinuxNative,
            provenance: Provenance::Simulated,
            identity: $relayId,
            policy: new SharePolicy(networkEnabled: true, wanEnabled: true),
        );

        $relayUri = $relayNode->startBlindRelayServer('127.0.0.1:0');
        $udpAddr = $hostNode->startStreamUdpListener('127.0.0.1:0');
        $guestTrust = new TrustStore();
        $guestTrust->trust($hostId->publicKey, 'host', [CapabilityScope::StreamView]);

        $udpTransport = new UdpTransportClient($udpAddr, $guestId, $guestTrust, 3.0, $loop);
        $udpClient = new StreamClient($udpTransport);
        $udpFrames = [];
        $pushedFrags = 0;
        $udpClient->onFrame(static function (EncodedFrame $f) use (&$udpFrames): void {
            $udpFrames[] = $f;
        });

        $hostNode->connectStreamToBlindRelay($relayUri)->then(static function () use ($udpClient, $streamServer, &$pushedFrags): void {
            $udpClient->openSession('demo-game', StreamProfile::presets()['1080p60_high'])->then(static function (StreamSessionDescriptor $s) use ($streamServer, &$pushedFrags): void {
                $pushedFrags = $streamServer->pushNextVideoFrameToUdp($s->sessionId);
            });
        });

        $token = bin2hex(random_bytes(16));
        $ipcAddr = $hostNode->startLocalIpcServer($token, '127.0.0.1:0');
        $port = (int) parse_url($ipcAddr, PHP_URL_PORT);
        $clientPy = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'python' . DIRECTORY_SEPARATOR . 'src';

        $pyCode = <<<'PY'
import sys, json
sys.path.insert(0, sys.argv[1])
from rigmesh_client import RigmeshClient
c = RigmeshClient("127.0.0.1", int(sys.argv[2]), sys.argv[3], timeout=3.0)
st = c.status()
ss = c.stream_status()
op = c.stream_open("demo-game", profile={"width": 1920, "height": 1080, "fps": 60, "bitrate_kbps": 25000})
sid = op["session"]["session_id"]
fb = c.stream_feedback({"session_id": sid, "packet_loss_percent": 6.0, "rtt_ms": 140.0, "jitter_ms": 20.0})
idr = c.stream_request_idr(sid)
cl = c.stream_close(sid)
print(json.dumps({
    "stream_attached": st["stream_attached"],
    "stream_listening": st["stream_listening"],
    "encoder": ss["server"]["encoder"],
    "opened_kbps": op["session"]["profile"]["bitrate_kbps"],
    "abr_kbps": fb["session"]["profile"]["bitrate_kbps"],
    "idr_pending": idr["session"]["idr_pending"],
    "closed": cl["closed"],
}))
PY;

        try {
            $proc = proc_open(
                [$python, '-c', $pyCode, $clientPy, (string) $port, $token],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                $pipes,
                dirname(__DIR__),
                null,
                ['bypass_shell' => true],
            );
            self::assertIsResource($proc);
            fclose($pipes[0]);

            $loop->addTimer(0.8, static function () use ($udpTransport, $hostNode, $relayNode, $loop): void {
                $udpTransport->close();
                $hostNode->stop();
                $relayNode->stop();
                $loop->stop();
            });
            $loop->run();

            $pyOut = trim((string) stream_get_contents($pipes[1]));
            $pyErr = trim((string) stream_get_contents($pipes[2]));
            fclose($pipes[1]);
            fclose($pipes[2]);
            $exit = proc_close($proc);

            self::assertSame(0, $exit, "Python stream IPC failed: {$pyErr}");
            $decoded = json_decode($pyOut, true);
            self::assertTrue($decoded['stream_attached'] ?? false);
            self::assertTrue($decoded['stream_listening'] ?? false);
            self::assertSame('synthetic-offline', $decoded['encoder'] ?? null);
            self::assertSame(12_000, $decoded['opened_kbps'] ?? null);
            self::assertSame(7_800, $decoded['abr_kbps'] ?? null);
            self::assertTrue($decoded['idr_pending'] ?? false);
            self::assertTrue($decoded['closed'] ?? false);
            self::assertGreaterThanOrEqual(3, $pushedFrags);
            self::assertCount(1, $udpFrames);
            self::assertSame(3200, strlen($udpFrames[0]->payload));
            self::assertTrue($hostNode->isStopped());
        } finally {
            $udpTransport->close();
            $hostNode->stop();
            $relayNode->stop();
        }
    }

    public function testHardwareValidationHarnessCliAndPrivacyRedaction(): void
    {
        $harness = new \Valgorithms\Rigmesh\Bench\HardwareValidationHarness(OsEnvironment::LinuxNative);
        $report = $harness->run([
            'bench_encoders' => false,
            'samples' => 2,
        ]);

        self::assertSame('rigmesh.validation.report.v1', $report['schema']);
        self::assertFalse($report['wan']['public_wan_tested']);
        self::assertTrue($report['wan']['stun']['reachable']);
        self::assertTrue($report['wan']['direct_udp']['reachable']);
        self::assertTrue($report['wan']['blind_relay']['reachable']);
        self::assertTrue($report['wan']['media_fragment_burst']['passed']);
        self::assertCount(9, $report['checklist']);
        self::assertArrayHasKey('tun_bridge', $report);
        self::assertStringNotContainsString('127.0.0.1', (string) json_encode($report));
    }

    public function testDiscordWanStreamHidAndPanicKillControlPlane(): void
    {
        $loop = new StreamSelectLoop();
        $doctor = new EnvDoctor([
            new PhpToolchainProvider(
                policy: new PhpVersionPolicy('8.6.1'),
                versionOverride: '8.6.1',
                loadedExtensionsOverride: ['curl', 'mbstring', 'openssl', 'sockets', 'sodium', 'zip'],
            ),
        ], OsEnvironment::LinuxNative, Provenance::Simulated);

        $guestIdentity = \Valgorithms\Rigmesh\Security\DeviceIdentity::generate();
        $hostIdentity = \Valgorithms\Rigmesh\Security\DeviceIdentity::generate();
        $trust = new \Valgorithms\Rigmesh\Security\TrustStore();
        $trust->trust($hostIdentity->publicKey, 'host-self', [CapabilityScope::Observe, CapabilityScope::StreamView, CapabilityScope::InputPointer]);

        $policy = new \Valgorithms\Rigmesh\Security\SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::StreamView, CapabilityScope::InputPointer, CapabilityScope::InputGamepad],
            wanEnabled: true,
            allowGuestSharing: true,
            maxConcurrentGuests: 2,
            maxWanBitrateKbps: 12_000,
        );
        $injector = new \Valgorithms\Rigmesh\Peripherals\Driver\VirtualInputInjector();
        $focus = new \Valgorithms\Rigmesh\Peripherals\FocusRouter([
            new \Valgorithms\Rigmesh\Peripherals\Model\ScreenNode($hostIdentity->peerId, 'host', 1920, 1080),
            new \Valgorithms\Rigmesh\Peripherals\Model\ScreenNode($guestIdentity->peerId, 'guest', 1920, 1080),
        ]);
        $encoder = new \Valgorithms\Rigmesh\Stream\Capture\SyntheticCaptureEncoder();

        // Observe-only owner is denied Control/Lifecycle subcommands
        $observeOnlyNode = new Node(
            doctor: $doctor,
            hardware: new HardwareRegistry([new PhpCpuBackend(OsEnvironment::LinuxNative, Provenance::Simulated)]),
            gate: new AuthorizationGate(['owner-1'], [CapabilityScope::Observe]),
            loop: $loop,
            osEnv: OsEnvironment::LinuxNative,
            provenance: Provenance::Simulated,
        );
        foreach (['invite-create', 'stream-control', 'input-lease', 'guest-kick', 'panic-kill'] as $deniedCmd) {
            $denied = null;
            $observeOnlyNode->commands->dispatch('owner-1', $deniedCmd)->then(static function (array $r) use (&$denied): void {
                $denied = $r;
            });
            self::assertFalse($denied['ok'], "Observe-only owner should be denied {$deniedCmd}");
        }

        $ownerScopes = [CapabilityScope::Observe, CapabilityScope::Control, CapabilityScope::Lifecycle];
        $node = new Node(
            doctor: $doctor,
            hardware: new HardwareRegistry([new PhpCpuBackend(OsEnvironment::LinuxNative, Provenance::Simulated)]),
            gate: new AuthorizationGate(['owner-1'], $ownerScopes),
            loop: $loop,
            osEnv: OsEnvironment::LinuxNative,
            provenance: Provenance::Simulated,
            identity: $hostIdentity,
            trustStore: $trust,
            policy: $policy,
            peripheralInjector: $injector,
            focusRouter: $focus,
            streamEncoder: $encoder,
        );

        // Unauthorized stranger rejected
        $unauth = null;
        $node->commands->dispatch('stranger', 'policy')->then(static function (array $r) use (&$unauth): void {
            $unauth = $r;
        });
        self::assertFalse($unauth['ok']);

        // Policy summary works
        $pol = null;
        $node->commands->dispatch('owner-1', 'policy')->then(static function (array $r) use (&$pol): void {
            $pol = $r;
        });
        self::assertTrue($pol['ok']);
        self::assertTrue($pol['data']['wan_enabled']);

        // Invite create strips forbidden scopes (lifecycle) and marks ephemeral_only
        $inv = null;
        $node->commands->dispatch('owner-1', 'invite-create', [
            'scopes' => 'stream_view,input_gamepad,lifecycle',
            'apps' => 'brawlhalla',
            'ttl_seconds' => 1800,
            'wan' => true,
            'max_bitrate_kbps' => 25_000,
        ])->then(static function (array $r) use (&$inv): void {
            $inv = $r;
        });
        self::assertTrue($inv['ok']);
        self::assertTrue($inv['data']['ephemeral_only']);
        self::assertSame(['stream_view', 'input_gamepad'], $inv['data']['granted_scopes']);
        self::assertSame(12_000, $inv['data']['max_bitrate_kbps']);

        // Guest redeems invite and appears in invite-list
        $node->redeemGuestInvite($inv['data']['invite_code'], $guestIdentity->publicKey, 'friend-phone');
        $list = null;
        $node->commands->dispatch('owner-1', 'invite-list')->then(static function (array $r) use (&$list): void {
            $list = $r;
        });
        self::assertTrue($list['ok']);
        self::assertSame(1, $list['data']['count']);

        // Open stream, request IDR, inspect stream-status
        $opened = null;
        $node->commands->dispatch('owner-1', 'stream-control', [
            'action' => 'open',
            'application_id' => 'brawlhalla',
        ])->then(static function (array $r) use (&$opened): void {
            $opened = $r;
        });
        self::assertTrue($opened['ok']);
        $sid = $opened['data']['session']['session_id'];

        $idr = null;
        $node->commands->dispatch('owner-1', 'stream-control', [
            'action' => 'request_idr',
            'session_id' => $sid,
        ])->then(static function (array $r) use (&$idr): void {
            $idr = $r;
        });
        self::assertTrue($idr['ok']);
        self::assertTrue($idr['data']['session']['idr_pending']);

        // Input lease focus + status
        $foc = null;
        $node->commands->dispatch('owner-1', 'input-lease', [
            'action' => 'focus',
            'target_peer_id' => $guestIdentity->peerId,
        ])->then(static function (array $r) use (&$foc): void {
            $foc = $r;
        });
        self::assertTrue($foc['ok']);
        self::assertSame($guestIdentity->peerId, $foc['data']['active_peer_id']);

        // Panic kill stops policy, closes active stream, releases inputs, kicks guest
        $pk = null;
        $node->commands->dispatch('owner-1', 'panic-kill')->then(static function (array $r) use (&$pk): void {
            $pk = $r;
        });
        self::assertTrue($pk['ok']);
        self::assertTrue($pk['data']['emergency_stopped']);
        self::assertSame(1, $pk['data']['closed_streams']);
        self::assertSame(1, $pk['data']['kicked_guests']);
        self::assertTrue($node->policy->isEmergencyStopped());
        self::assertFalse($node->trustStore->isTrusted($guestIdentity->peerId));

        $afterStream = null;
        $node->commands->dispatch('owner-1', 'stream-status')->then(static function (array $r) use (&$afterStream): void {
            $afterStream = $r;
        });
        self::assertSame(0, $afterStream['data']['server']['active_sessions']);
    }

    public function testCapabilityAwareDelegationAndMultiPeerFailover(): void
    {
        $loop = new StreamSelectLoop();
        $doctor = new EnvDoctor([
            new PhpToolchainProvider(
                policy: new PhpVersionPolicy('8.6.1'),
                versionOverride: '8.6.1',
                loadedExtensionsOverride: ['curl', 'mbstring', 'openssl', 'sockets', 'sodium', 'zip'],
            ),
        ], OsEnvironment::LinuxNative, Provenance::Simulated);

        $makeRegistry = static fn (DeviceInfo $device): HardwareRegistry => new HardwareRegistry([
            new class ($device) implements BackendInterface {
                public function __construct(private readonly DeviceInfo $device)
                {
                }

                public function name(): string
                {
                    return 'stub:' . $this->device->id;
                }

                public function discover(): PromiseInterface
                {
                    return resolve([$this->device]);
                }
            },
        ]);

        $callerId = DeviceIdentity::generate();
        $amdId = DeviceIdentity::generate();
        $rtxPrimaryId = DeviceIdentity::generate();
        $rtxBackupId = DeviceIdentity::generate();

        $callerTrust = new TrustStore();
        $callerTrust->trust($amdId->publicKey, 'amd-peer', [CapabilityScope::Observe, CapabilityScope::Compute]);
        $callerTrust->trust($rtxPrimaryId->publicKey, 'rtx-primary', [CapabilityScope::Observe, CapabilityScope::Compute]);
        $callerTrust->trust($rtxBackupId->publicKey, 'rtx-backup', [CapabilityScope::Observe, CapabilityScope::Compute]);

        $workerTrust = new TrustStore();
        $workerTrust->trust($callerId->publicKey, 'intel-caller', [CapabilityScope::Observe, CapabilityScope::Compute]);

        $workerPolicy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::Observe, CapabilityScope::Compute],
        );

        $caller = new Node(
            doctor: $doctor,
            hardware: $makeRegistry(new DeviceInfo('igpu.0', DeviceKind::Igpu, 'Intel Iris Xe', 'vulkan', 'Intel', null, 4_294_967_296, Provenance::Simulated, OsEnvironment::Windows)),
            loop: $loop,
            osEnv: OsEnvironment::Windows,
            provenance: Provenance::Simulated,
            identity: $callerId,
            trustStore: $callerTrust,
            localFeatures: ['hevc_qsv'],
        );

        $amdNode = new Node(
            doctor: $doctor,
            hardware: $makeRegistry(new DeviceInfo('dgpu.amd', DeviceKind::Dgpu, 'Radeon RX 7900 XTX', 'vulkan', 'AMD', null, 25_769_803_776, Provenance::Simulated, OsEnvironment::LinuxNative)),
            loop: $loop,
            osEnv: OsEnvironment::LinuxNative,
            provenance: Provenance::Simulated,
            identity: $amdId,
            trustStore: $workerTrust,
            policy: $workerPolicy,
            localFeatures: ['av1_amf', 'hevc_amf'],
        );

        $rtxPrimaryNode = new Node(
            doctor: $doctor,
            hardware: $makeRegistry(new DeviceInfo('dgpu.4090', DeviceKind::Dgpu, 'GeForce RTX 4090', 'cuda', 'NVIDIA', null, 25_769_803_776, Provenance::Simulated, OsEnvironment::Windows)),
            loop: $loop,
            osEnv: OsEnvironment::Windows,
            provenance: Provenance::Simulated,
            identity: $rtxPrimaryId,
            trustStore: $workerTrust,
            policy: $workerPolicy,
            localFeatures: ['av1_nvenc', 'hevc_nvenc'],
        );

        $rtxBackupNode = new Node(
            doctor: $doctor,
            hardware: $makeRegistry(new DeviceInfo('dgpu.4070', DeviceKind::Dgpu, 'GeForce RTX 4070', 'cuda', 'NVIDIA', null, 12_884_901_888, Provenance::Simulated, OsEnvironment::Windows)),
            loop: $loop,
            osEnv: OsEnvironment::Windows,
            provenance: Provenance::Simulated,
            identity: $rtxBackupId,
            trustStore: $workerTrust,
            policy: $workerPolicy,
            localFeatures: ['av1_nvenc', 'hevc_nvenc'],
        );

        $rtxPrimaryShouldFail = false;
        $amdUri = $amdNode->startNetworkListener(
            static fn (Frame $req, string $peerId): Frame => new Frame(['ok' => true], 'amd:' . $req->payload),
            '127.0.0.1:0',
        );
        $rtxPrimaryUri = $rtxPrimaryNode->startNetworkListener(
            static function (Frame $req, string $peerId) use (&$rtxPrimaryShouldFail): Frame {
                if ($rtxPrimaryShouldFail) {
                    return new Frame(['error' => 'gpu_device_lost']);
                }

                return new Frame(['ok' => true], 'rtx4090:' . $req->payload);
            },
            '127.0.0.1:0',
        );
        $rtxBackupUri = $rtxBackupNode->startNetworkListener(
            static fn (Frame $req, string $peerId): Frame => new Frame(['ok' => true], 'rtx4070:' . $req->payload),
            '127.0.0.1:0',
        );

        $amdTransport = new TcpTransportClient($amdUri, $callerId, $callerTrust, 3.0, $loop);
        $rtxPrimaryTransport = new TcpTransportClient($rtxPrimaryUri, $callerId, $callerTrust, 3.0, $loop);
        $rtxBackupTransport = new TcpTransportClient($rtxBackupUri, $callerId, $callerTrust, 3.0, $loop);

        $caller->peerDirectory->registerPeer(
            new NodeCapabilityProfile(
                peerId: $amdId->peerId,
                label: 'amd-peer',
                osEnv: OsEnvironment::LinuxNative,
                devices: [new DeviceInfo('dgpu.amd', DeviceKind::Dgpu, 'Radeon RX 7900 XTX', 'vulkan', 'AMD', null, 25_769_803_776, Provenance::Simulated, OsEnvironment::LinuxNative)],
                features: ['av1_amf', 'hevc_amf'],
                offeredScopes: [CapabilityScope::Observe, CapabilityScope::Compute],
                estimatedRttMs: 1.0,
                provenance: Provenance::Simulated,
            ),
            $amdTransport,
        );
        // Seed stale profile for primary RTX 4090; Scenario 5a refreshes it live over encrypted TCP.
        $caller->peerDirectory->registerPeer(
            new NodeCapabilityProfile(
                peerId: $rtxPrimaryId->peerId,
                label: 'rtx-primary-stale',
                osEnv: OsEnvironment::Unknown,
                devices: [],
                features: [],
                offeredScopes: [CapabilityScope::Observe, CapabilityScope::Compute],
                estimatedRttMs: 2.0,
                provenance: Provenance::Untested,
            ),
            $rtxPrimaryTransport,
        );
        $caller->peerDirectory->registerPeer(
            new NodeCapabilityProfile(
                peerId: $rtxBackupId->peerId,
                label: 'rtx-backup',
                osEnv: OsEnvironment::Windows,
                devices: [new DeviceInfo('dgpu.4070', DeviceKind::Dgpu, 'GeForce RTX 4070', 'cuda', 'NVIDIA', null, 12_884_901_888, Provenance::Simulated, OsEnvironment::Windows)],
                features: ['av1_nvenc', 'hevc_nvenc'],
                offeredScopes: [CapabilityScope::Observe, CapabilityScope::Compute],
                estimatedRttMs: 8.0,
                provenance: Provenance::Simulated,
            ),
            $rtxBackupTransport,
        );

        $av1Spec = new WorkloadSpec(
            id: 'encode.av1',
            capabilityRequirement: new CapabilityRequirement(
                requiredVendors: ['nvidia'],
                requiredFeatures: ['av1_nvenc'],
            ),
        );
        $hevcSpec = new WorkloadSpec(
            id: 'encode.hevc',
            capabilityRequirement: new CapabilityRequirement(
                requiredFeatures: ['hevc_nvenc'],
            ),
        );
        $metalSpec = new WorkloadSpec(
            id: 'render.metal',
            capabilityRequirement: new CapabilityRequirement(
                requiredVendors: ['apple'],
                requiredFeatures: ['metal'],
            ),
        );
        $metalDegradedSpec = new WorkloadSpec(
            id: 'render.metal_degraded',
            capabilityRequirement: new CapabilityRequirement(
                requiredVendors: ['apple'],
                requiredFeatures: ['metal'],
                allowDegradedLocalFallback: true,
            ),
        );

        $refreshedProfile = null;
        $serverRejectError = null;
        $res1 = null;
        $res2 = null;
        $excludedAfterFail = [];
        $res3 = null;
        $res4Hard = null;
        $res4Degraded = null;
        $asyncError = null;

        try {
            $caller->peerDirectory->refreshPeerCapabilities($rtxPrimaryId->peerId)
                ->then(static function (NodeCapabilityProfile $profile) use (&$refreshedProfile, &$serverRejectError, $caller, $rtxPrimaryId, $amdTransport, $metalSpec): PromiseInterface {
                    $refreshedProfile = $profile;
                    // Re-apply deterministic RTT ordering after verifying live refresh contents
                    $caller->peerDirectory->updatePeerProfile(new NodeCapabilityProfile(
                        peerId: $profile->peerId,
                        label: $profile->label,
                        osEnv: $profile->osEnv,
                        devices: $profile->devices,
                        features: $profile->features,
                        offeredScopes: $profile->offeredScopes,
                        healthy: $profile->healthy,
                        isLocal: false,
                        estimatedRttMs: 2.0,
                        availableRamBytes: $profile->availableRamBytes,
                        provenance: $profile->provenance,
                    ));

                    return $amdTransport->sendFrame(new Frame([
                        'op' => 'run',
                        'workload_id' => $metalSpec->id,
                        'capability_requirement' => $metalSpec->capabilityRequirement->toArray(),
                    ], 'probe'))->then(
                        static fn (Frame $unexpected): PromiseInterface => \React\Promise\reject(new RuntimeException('Expected capability_unsupported rejection from AMD node.')),
                        static function (\Throwable $e) use (&$serverRejectError): PromiseInterface {
                            $serverRejectError = $e;

                            return resolve(null);
                        },
                    );
                })
                ->then(static function () use ($caller, $av1Spec): PromiseInterface {
                    // Scenario 1: local Intel lacks av1_nvenc -> skips AMD, delegates to RTX 4090
                    return $caller->delegateWorkload($av1Spec, 'f1', static fn (string $p): string => 'local:' . $p);
                })
                ->then(static function (array $r) use (&$res1, &$rtxPrimaryShouldFail, $caller, $av1Spec): PromiseInterface {
                    $res1 = $r;
                    // Scenario 2: primary RTX 4090 fails at runtime -> auto failover to backup RTX 4070 + cooldown
                    $rtxPrimaryShouldFail = true;

                    return $caller->delegateWorkload($av1Spec, 'f2', static fn (string $p): string => 'local:' . $p);
                })
                ->then(static function (array $r) use (&$res2, &$excludedAfterFail, &$rtxPrimaryShouldFail, $caller, $rtxPrimaryId, $hevcSpec): PromiseInterface {
                    $res2 = $r;
                    $excludedAfterFail = $caller->peerDirectory->excludedPeerIds();
                    $caller->peerDirectory->clearPeerCooldown($rtxPrimaryId->peerId);
                    $rtxPrimaryShouldFail = false;

                    // Scenario 3: local becomes capable (hevc_nvenc) but throws at runtime -> failover to remote
                    $caller->addLocalFeature('hevc_nvenc');

                    return $caller->delegateWorkload(
                        $hevcSpec,
                        'f3',
                        static function (string $p): string {
                            throw new RuntimeException('local encoder crashed');
                        },
                    );
                })
                ->then(static function (array $r) use (&$res3, $caller, $metalSpec): PromiseInterface {
                    $res3 = $r;

                    // Scenario 4a: unavailable hard requirement (apple + metal) -> honest failure
                    return $caller->delegateWorkload($metalSpec, 'f4', static fn (string $p): string => 'local:' . $p);
                })
                ->then(static function (array $r) use (&$res4Hard, $caller, $metalDegradedSpec): PromiseInterface {
                    $res4Hard = $r;

                    // Scenario 4b: allowDegradedLocalFallback=true -> explicit degraded local fallback
                    return $caller->delegateWorkload($metalDegradedSpec, 'f5', static fn (string $p): string => 'degraded:' . $p);
                })
                ->then(
                    static function (array $r) use (&$res4Degraded, $loop): void {
                        $res4Degraded = $r;
                        $loop->stop();
                    },
                    static function (\Throwable $e) use (&$asyncError, $loop): void {
                        $asyncError = $e;
                        $loop->stop();
                    }
                );

            $loop->addTimer(5.0, static function () use ($loop): void {
                $loop->stop();
            });
            $loop->run();

            self::assertNull($asyncError, $asyncError?->getMessage() ?? '');

            self::assertInstanceOf(NodeCapabilityProfile::class, $refreshedProfile);
            self::assertSame($rtxPrimaryId->peerId, $refreshedProfile->peerId);
            self::assertContains('av1_nvenc', $refreshedProfile->allFeatures());
            self::assertSame('NVIDIA', $refreshedProfile->devices[0]->vendor ?? null);

            self::assertInstanceOf(RuntimeException::class, $serverRejectError);
            self::assertSame('capability_unsupported', $serverRejectError->getMessage());

            self::assertTrue($res1['ok']);
            self::assertSame('remote', $res1['executed_on']);
            self::assertSame($rtxPrimaryId->peerId, $res1['executed_peer_id']);
            self::assertTrue($res1['delegated_due_to_local_incapability']);
            self::assertSame('rtx4090:f1', $res1['result']);

            self::assertTrue($res2['ok']);
            self::assertSame('remote', $res2['executed_on']);
            self::assertSame($rtxBackupId->peerId, $res2['executed_peer_id']);
            self::assertSame('rtx4070:f2', $res2['result']);
            self::assertCount(2, $res2['attempts']);
            self::assertFalse($res2['attempts'][0]['ok']);
            self::assertSame($rtxPrimaryId->peerId, $res2['attempts'][0]['peer_id']);
            self::assertTrue($res2['attempts'][1]['ok']);
            self::assertContains($rtxPrimaryId->peerId, $excludedAfterFail);

            self::assertTrue($res3['ok']);
            self::assertSame('remote', $res3['executed_on']);
            self::assertTrue($res3['local_failed_at_runtime']);
            self::assertFalse($res3['delegated_due_to_local_incapability']);
            self::assertSame($rtxPrimaryId->peerId, $res3['executed_peer_id']);
            self::assertSame('rtx4090:f3', $res3['result']);

            self::assertFalse($res4Hard['ok']);
            self::assertSame('none', $res4Hard['executed_on']);
            self::assertNotEmpty($res4Hard['plan']['local_evaluation']['missing_requirements'] ?? []);

            self::assertTrue($res4Degraded['ok']);
            self::assertSame('degraded-local-fallback', $res4Degraded['executed_on']);
            self::assertTrue($res4Degraded['degraded_local_fallback']);
            self::assertSame('degraded:f5', $res4Degraded['result']);

            // Scenario 5b: Python RigmeshClient capabilities() + delegate() round-trip via local IPC
            $python = self::findPython();
            if ($python !== null) {
                $token = bin2hex(random_bytes(16));
                $ipcAddr = $caller->startLocalIpcServer($token, '127.0.0.1:0', static fn (string $wid, string $p): string => 'local:' . $p);
                $port = (int) parse_url($ipcAddr, PHP_URL_PORT);
                $clientPy = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'python' . DIRECTORY_SEPARATOR . 'src';

                $pyCode = <<<'PY'
import sys, json
sys.path.insert(0, sys.argv[1])
from rigmesh_client import RigmeshClient
c = RigmeshClient("127.0.0.1", int(sys.argv[2]), sys.argv[3], timeout=3.0)
caps = c.capabilities()
res, meta = c.delegate("encode.av1", b"py-frame", {"required_vendors": ["nvidia"], "required_features": ["av1_nvenc"]})
hard_failed = False
try:
    c.delegate("render.metal", b"x", {"required_vendors": ["apple"], "required_features": ["metal"]})
except RuntimeError:
    hard_failed = True
deg_res, deg_meta = c.delegate("render.metal_degraded", b"py-deg", {"required_vendors": ["apple"], "required_features": ["metal"], "allow_degraded_local_fallback": True})
print(json.dumps({
    "peer_count": caps["peers"]["peer_count"],
    "local_features": caps["local"]["features"],
    "res": res.decode("utf-8"),
    "executed_on": meta["executed_on"],
    "executed_peer_id": meta["executed_peer_id"],
    "hard_failed": hard_failed,
    "deg_res": deg_res.decode("utf-8"),
    "deg_on": deg_meta["executed_on"],
}))
PY;

                $proc = proc_open(
                    [$python, '-c', $pyCode, $clientPy, (string) $port, $token],
                    [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                    $pipes,
                    dirname(__DIR__),
                    null,
                    ['bypass_shell' => true],
                );
                self::assertIsResource($proc);
                fclose($pipes[0]);

                $loop->addTimer(1.0, static function () use ($loop): void {
                    $loop->stop();
                });
                $loop->run();

                $pyOut = trim((string) stream_get_contents($pipes[1]));
                $pyErr = trim((string) stream_get_contents($pipes[2]));
                fclose($pipes[1]);
                fclose($pipes[2]);
                $exit = proc_close($proc);

                self::assertSame(0, $exit, "Python delegation IPC failed: {$pyErr}");
                $decoded = json_decode($pyOut, true);
                self::assertSame(3, $decoded['peer_count'] ?? null);
                self::assertContains('hevc_nvenc', $decoded['local_features'] ?? []);
                self::assertSame('rtx4090:py-frame', $decoded['res'] ?? null);
                self::assertSame('remote', $decoded['executed_on'] ?? null);
                self::assertSame($rtxPrimaryId->peerId, $decoded['executed_peer_id'] ?? null);
                self::assertTrue($decoded['hard_failed'] ?? false);
                self::assertSame('local:py-deg', $decoded['deg_res'] ?? null);
                self::assertSame('degraded-local-fallback', $decoded['deg_on'] ?? null);
            }
        } finally {
            $caller->stop();
            $amdNode->stop();
            $rtxPrimaryNode->stop();
            $rtxBackupNode->stop();
        }
    }

    public function testNativeBinaryUpdaterDownloadsVerifiesSwapsAndRollsBack(): void
    {
        $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-bin-upd-' . bin2hex(random_bytes(4));
        mkdir($tmpDir, 0750, true);
        $target = $tmpDir . DIRECTORY_SEPARATOR . 'rigmesh_vgpu_icd.dll';

        $fetcher = new class implements ReleaseFetcherInterface {
            public string $tag = 'v0.1.0';
            public string $version = '0.1.0';
            public string $payload = 'good-v0.1.0-bytes';
            public ?string $shaOverride = null;

            public function fetchLatest(string $repository, bool $allowPrerelease = false, ?string $assetPattern = null): ?ReleaseInfo
            {
                return new ReleaseInfo(
                    repository: $repository,
                    tagName: $this->tag,
                    version: $this->version,
                    assetName: "rigmesh_vgpu_icd-{$this->tag}-windows-x86_64.dll",
                    assetUrl: 'https://example.invalid/rigmesh_vgpu_icd.dll',
                    sha256: $this->shaOverride ?? hash('sha256', $this->payload),
                );
            }

            public function downloadToFile(string $url, string $destinationPath): void
            {
                file_put_contents($destinationPath, $this->payload);
            }
        };

        $updater = new \Valgorithms\Rigmesh\NativeBinaryUpdater(
            new AutoUpdater($fetcher),
            $tmpDir,
            OsEnvironment::Windows,
        );

        $targets = [[
            'id' => 'vgpu_icd',
            'repository' => 'Valgorithms/rigmesh-vgpu',
            'pattern' => '/rigmesh_vgpu_icd-.*-windows-x86_64\.dll$/',
            'target_path' => $target,
            'type' => 'vgpu_icd',
            'health_check' => static fn (string $path): bool => str_starts_with((string) file_get_contents($path), 'good-'),
        ]];

        try {
            // 1. Fresh install writes binary, .version sidecar, and Vulkan ICD manifest
            $r1 = $updater->sync(targetsOverride: $targets);
            self::assertSame(1, $r1['updated_count']);
            self::assertSame('updated', $r1['results']['vgpu_icd']['status']);
            self::assertSame('good-v0.1.0-bytes', file_get_contents($target));
            self::assertSame('0.1.0', trim((string) file_get_contents($target . '.version')));
            self::assertFileExists($tmpDir . DIRECTORY_SEPARATOR . 'rigmesh_vgpu_icd.json');

            // 2. Idempotent skip when already up to date
            $r2 = $updater->sync(targetsOverride: $targets);
            self::assertSame(0, $r2['updated_count']);
            self::assertSame('up_to_date', $r2['results']['vgpu_icd']['status']);

            // 3. Upgrade on newer release tag
            $fetcher->tag = 'v0.2.0';
            $fetcher->version = '0.2.0';
            $fetcher->payload = 'good-v0.2.0-bytes';
            $r3 = $updater->sync(targetsOverride: $targets);
            self::assertSame(1, $r3['updated_count']);
            self::assertSame('updated', $r3['results']['vgpu_icd']['status']);
            self::assertSame('good-v0.2.0-bytes', file_get_contents($target));
            self::assertSame('0.2.0', trim((string) file_get_contents($target . '.version')));

            // 4. Reject tampered SHA-256 without overwriting working binary
            $fetcher->tag = 'v0.3.0';
            $fetcher->version = '0.3.0';
            $fetcher->payload = 'good-tampered-bytes';
            $fetcher->shaOverride = str_repeat('0', 64);
            $r4 = $updater->sync(targetsOverride: $targets);
            self::assertSame(0, $r4['updated_count']);
            self::assertSame('error', $r4['results']['vgpu_icd']['status']);
            self::assertSame('good-v0.2.0-bytes', file_get_contents($target));
            self::assertSame('0.2.0', trim((string) file_get_contents($target . '.version')));

            // 5. Roll back automatically when post-swap health check fails
            $fetcher->shaOverride = null;
            $fetcher->payload = 'broken-v0.3.0-bytes';
            $r5 = $updater->sync(targetsOverride: $targets);
            self::assertSame(0, $r5['updated_count']);
            self::assertSame('rolled_back', $r5['results']['vgpu_icd']['status']);
            self::assertTrue($r5['results']['vgpu_icd']['rolled_back']);
            self::assertSame('good-v0.2.0-bytes', file_get_contents($target));
            self::assertSame('0.2.0', trim((string) file_get_contents($target . '.version')));
        } finally {
            foreach (glob($tmpDir . DIRECTORY_SEPARATOR . '*') ?: [] as $f) {
                @unlink($f);
            }
            @rmdir($tmpDir);
        }
    }

    public function testPersistentNodeStatePairingOfferAndLiveMeshCli(): void
    {
        $baseDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-cli-mesh-' . bin2hex(random_bytes(4));
        $dirA = $baseDir . DIRECTORY_SEPARATOR . 'node-a';
        $dirB = $baseDir . DIRECTORY_SEPARATOR . 'node-b';
        $root = dirname(__DIR__);
        $bin = $root . DIRECTORY_SEPARATOR . 'bin' . DIRECTORY_SEPARATOR . 'rigmesh';

        $runCli = static function (array $cliArgs) use ($root, $bin): array {
            $pipes = [];
            $proc = proc_open(
                [PHP_BINARY, $bin, ...$cliArgs],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                $pipes,
                $root,
                null,
                ['bypass_shell' => true],
            );
            self::assertIsResource($proc);
            fclose($pipes[0]);
            $out = (string) stream_get_contents($pipes[1]);
            $err = (string) stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            $exit = proc_close($proc);

            return ['exit' => $exit, 'stdout' => trim($out), 'stderr' => trim($err)];
        };

        $serverProc = null;
        $serverPipes = [];

        try {
            // 1. Unit-level PersistentNodeState checks
            $stateA = new \Valgorithms\Rigmesh\PersistentNodeState($dirA);
            $stateB = new \Valgorithms\Rigmesh\PersistentNodeState($dirB);

            $idA1 = $stateA->loadOrCreateIdentity();
            $idA2 = $stateA->loadOrCreateIdentity();
            self::assertSame($idA1->peerId, $idA2->peerId);

            $idB = $stateB->loadOrCreateIdentity();
            $stateB->saveVerifiedFeatures(['av1_nvenc']);
            self::assertSame(['av1_nvenc'], $stateB->loadVerifiedFeatures());

            $invite = $stateA->createAndroidInviteBundle($idA1, 'aurora', '127.0.0.1:45120');
            self::assertMatchesRegularExpression('/^[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$/', $invite['invite_code']);
            self::assertSame($idA1->peerId, $invite['host_peer_id']);

            $spoofed = $stateA->createPairingOffer($idA1, 'spoof');
            $spoofed['peer_id'] = 'peer_000000000000000000000000';
            try {
                $stateB->acceptPairingOffer((string) json_encode($spoofed));
                self::fail('Expected spoofed peer_id to be rejected.');
            } catch (RuntimeException $e) {
                self::assertStringContainsString('does not match', $e->getMessage());
            }

            // 2. CLI pair-offer & pair-accept round-trip
            $offerARes = $runCli(['--state-dir', $dirA, 'pair-offer', '--label', 'node-a', '--scopes', 'observe,compute']);
            self::assertSame(0, $offerARes['exit'], $offerARes['stderr']);
            $offerBRes = $runCli(['--state-dir', $dirB, 'pair-offer', '--label', 'node-b', '--scopes', 'observe,compute']);
            self::assertSame(0, $offerBRes['exit'], $offerBRes['stderr']);

            $acceptARes = $runCli(['--state-dir', $dirB, 'pair-accept', $offerARes['stdout']]);
            self::assertSame(0, $acceptARes['exit'], $acceptARes['stderr']);
            $acceptBRes = $runCli(['--state-dir', $dirA, 'pair-accept', $offerBRes['stdout']]);
            self::assertSame(0, $acceptBRes['exit'], $acceptBRes['stderr']);

            // 3. Spawn live serve daemon for Node B on loopback ephemeral port
            $serverProc = proc_open(
                [PHP_BINARY, $bin, '--state-dir', $dirB, 'serve', '--listen', '127.0.0.1:0', '--no-udp', '--label', 'peer-b'],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                $serverPipes,
                $root,
                null,
                ['bypass_shell' => true],
            );
            self::assertIsResource($serverProc);
            fclose($serverPipes[0]);

            $readyLine = trim((string) fgets($serverPipes[1]));
            $ready = json_decode($readyLine, true);
            if (!is_array($ready) || ($ready['schema'] ?? '') !== 'rigmesh.serve.ready.v1') {
                $srvErr = (string) stream_get_contents($serverPipes[2]);
                self::fail("serve did not emit ready JSON (got '{$readyLine}'). Stderr: {$srvErr}");
            }
            self::assertSame($idB->peerId, $ready['peer_id']);
            self::assertSame(['av1_nvenc'], $ready['verified_features']);

            $tcpAddress = (string) $ready['tcp_address'];
            $stateA->savePeerEndpoint($idB->peerId, $tcpAddress);

            // 4. mesh-probe discovers Node B over encrypted TCP with live RTT and av1_nvenc
            $probeRes = $runCli(['--state-dir', $dirA, 'mesh-probe', '--timeout', '3.0']);
            self::assertSame(0, $probeRes['exit'], $probeRes['stderr']);
            $probe = json_decode($probeRes['stdout'], true);
            self::assertIsArray($probe);
            self::assertSame(1, $probe['reachable_count'] ?? null);
            self::assertTrue($probe['peers'][0]['reachable'] ?? false);
            self::assertIsNumeric($probe['peers'][0]['rtt_ms'] ?? null);
            self::assertContains('av1_nvenc', $probe['peers'][0]['profile']['features'] ?? []);

            // 5. delegate-test delegates av1_nvenc workload from Node A (lacking it) to Node B
            $delRes = $runCli([
                '--state-dir', $dirA,
                'delegate-test',
                '--require-feature', 'av1_nvenc',
                '--payload', 'hello-mesh',
                '--timeout', '3.0',
            ]);
            self::assertSame(0, $delRes['exit'], $delRes['stderr']);
            $delegated = json_decode($delRes['stdout'], true);
            self::assertIsArray($delegated);
            self::assertTrue($delegated['ok'] ?? false);
            self::assertSame('remote', $delegated['executed_on'] ?? null);
            self::assertTrue($delegated['delegated_due_to_local_incapability'] ?? false);
            self::assertSame($idB->peerId, $delegated['executed_peer_id'] ?? null);
            self::assertStringContainsString('executed(peer-b|', (string) ($delegated['result'] ?? ''));
            self::assertStringContainsString('hello-mesh', (string) ($delegated['result'] ?? ''));
        } finally {
            if (is_resource($serverProc)) {
                proc_terminate($serverProc);
                foreach ($serverPipes as $pipe) {
                    if (is_resource($pipe)) {
                        fclose($pipe);
                    }
                }
                proc_close($serverProc);
            }
            $cleanup = static function (string $dir) use (&$cleanup): void {
                if (!is_dir($dir)) {
                    return;
                }
                foreach (scandir($dir) ?: [] as $item) {
                    if ($item === '.' || $item === '..') {
                        continue;
                    }
                    $p = $dir . DIRECTORY_SEPARATOR . $item;
                    if (is_dir($p)) {
                        $cleanup($p);
                    } else {
                        @unlink($p);
                    }
                }
                @rmdir($dir);
            };
            $cleanup($baseDir);
        }
    }

    public function testLanDiscoveryAndSixDigitPinPairingEndToEnd(): void
    {
        $root = dirname(__DIR__);
        $bin = $root . '/bin/rigmesh';
        $baseDir = sys_get_temp_dir() . '/rigmesh-lan-' . bin2hex(random_bytes(6));
        $dirHost = $baseDir . '/host';
        $dirClient = $baseDir . '/client';
        mkdir($dirHost, 0700, true);
        mkdir($dirClient, 0700, true);

        $runCli = static function (array $args) use ($bin, $root): array {
            $pipes = [];
            $proc = proc_open(
                [PHP_BINARY, $bin, ...$args],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                $pipes,
                $root,
                null,
                ['bypass_shell' => true],
            );
            self::assertIsResource($proc);
            fclose($pipes[0]);
            $out = (string) stream_get_contents($pipes[1]);
            $err = (string) stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            $exit = proc_close($proc);

            return ['exit' => $exit, 'stdout' => trim($out), 'stderr' => trim($err)];
        };

        $serverProc = null;
        $serverPipes = [];

        try {
            // 1. Deterministic cross-language PHP <-> Kotlin crypto vector
            $ckp = sodium_crypto_sign_seed_keypair(str_repeat("\x11", 32));
            $hkp = sodium_crypto_sign_seed_keypair(str_repeat("\x22", 32));
            $vecClient = new \Valgorithms\Rigmesh\Security\DeviceIdentity(sodium_crypto_sign_publickey($ckp), sodium_crypto_sign_secretkey($ckp));
            $vecHost = new \Valgorithms\Rigmesh\Security\DeviceIdentity(sodium_crypto_sign_publickey($hkp), sodium_crypto_sign_secretkey($hkp));
            $cNonce = str_repeat("\x33", 16);
            $hNonce = str_repeat("\x44", 16);

            self::assertSame('peer_10ba682c8ad13513971e8b56', $vecClient->peerId);
            self::assertSame('peer_1325b850c2871916eae203f0', $vecHost->peerId);

            $announce = \Valgorithms\Rigmesh\LanPairingService::buildDiscoverAnnounce(
                $vecHost,
                'desktop-rig',
                \Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment::Windows,
                45120,
                true,
                300,
                base64_encode($cNonce),
            );
            self::assertTrue(\Valgorithms\Rigmesh\LanPairingService::verifyDiscoverAnnounce($announce, base64_encode($cNonce)));
            self::assertSame(
                'YVjaeMTqgCTFOLTFR6F/6fgNm6EKbE4hXxZSe1C8Z2aYb2Jq0JJ+J+TGJdfnFdCBDQ/TXw4NnKeN+QKyBn8wCQ==',
                $announce['sig_b64'],
            );

            $pairKey = \Valgorithms\Rigmesh\LanPairingService::derivePairKey('482 917', $vecClient->peerId, $vecHost->peerId, $cNonce, $hNonce);
            self::assertSame('EjE8jbK1pR7e0lFYfoJOS7Ah6yx71Az/OGsxC4XGOGU=', base64_encode($pairKey));
            self::assertSame(
                '4XA3RQuvNwAUMsgRpJJm5SqHn838RAi6Ra5hEVHJ1kI=',
                base64_encode(\Valgorithms\Rigmesh\LanPairingService::computeClientProof($pairKey, '0123456789abcdef', $vecClient->peerId, $vecHost->peerId)),
            );
            $hostProofB64 = base64_encode(\Valgorithms\Rigmesh\LanPairingService::computeHostProof($pairKey, '0123456789abcdef', $vecHost->peerId, $vecClient->peerId));
            self::assertSame('EMhsy9sv1plfIKKN/wEoZgyOEAfNSNb1f+DsUMPq3sk=', $hostProofB64);

            // 2. acceptPairingOffer strips BOM and wrapped text cleanly
            $hostState = new \Valgorithms\Rigmesh\PersistentNodeState($dirHost);
            $clientState = new \Valgorithms\Rigmesh\PersistentNodeState($dirClient);
            $hostId = $hostState->loadOrCreateIdentity();
            $clientId = $clientState->loadOrCreateIdentity();

            $wrappedOffer = "\xEF\xBB\xBF```json\n" . json_encode($hostState->createPairingOffer($vecClient, 'bom-peer')) . "\n```";
            $bomDir = $baseDir . '/bom';
            $bomAccepted = (new \Valgorithms\Rigmesh\PersistentNodeState($bomDir))->acceptPairingOffer($wrappedOffer);
            self::assertSame($vecClient->peerId, $bomAccepted['peer']->peerId);

            // 3. Dedicated 5-attempt lockout verification on in-memory responder
            $lockDir = $baseDir . '/lockout';
            $lockState = new \Valgorithms\Rigmesh\PersistentNodeState($lockDir);
            $lockTrust = new \Valgorithms\Rigmesh\Security\TrustStore();
            $lockSvc = new \Valgorithms\Rigmesh\LanPairingService(
                $vecHost,
                $lockState,
                $lockTrust,
                'lock-host',
                \Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment::LinuxNative,
                45120,
            );
            $lockSvc->openPairingWindow('123456', 120, 5, persistWindowFile: true);
            $wrongPinRes = null;
            for ($attempt = 1; $attempt <= 5; $attempt++) {
                $initNonce = random_bytes(16);
                $initNonceB64 = base64_encode($initNonce);
                $cPubB64 = base64_encode($vecClient->publicKey);
                $cScopes = ['compute', 'observe'];
                $initSig = base64_encode($vecClient->sign(\Valgorithms\Rigmesh\LanPairingService::pairInitTranscript(
                    $vecClient->peerId,
                    $cPubB64,
                    'bad-client',
                    'linux-native',
                    45120,
                    $cScopes,
                    $initNonceB64,
                )));
                $chalRes = $lockSvc->handleDatagram(\Valgorithms\Rigmesh\LanPairingService::encodePacket([
                    'type' => 'pair_challenge_req',
                    'client_peer_id' => $vecClient->peerId,
                    'client_public_key_b64' => $cPubB64,
                    'client_label' => 'bad-client',
                    'client_os_env' => 'linux-native',
                    'client_service_port' => 45120,
                    'client_scopes' => $cScopes,
                    'client_nonce_b64' => $initNonceB64,
                    'sig_b64' => $initSig,
                ]), '127.0.0.1', 50000);
                self::assertNotNull($chalRes);
                $chalMsg = \Valgorithms\Rigmesh\LanPairingService::decodePacket($chalRes['packet']);
                self::assertSame('pair_challenge_resp', $chalMsg['type'] ?? null);

                $badProofB64 = base64_encode(str_repeat("\x00", 32));
                $confirmSig = base64_encode($vecClient->sign(\Valgorithms\Rigmesh\LanPairingService::pairConfirmTranscript(
                    (string) $chalMsg['challenge_id'],
                    $vecClient->peerId,
                    $badProofB64,
                )));
                $wrongPinRes = $lockSvc->handleDatagram(\Valgorithms\Rigmesh\LanPairingService::encodePacket([
                    'type' => 'pair_confirm_req',
                    'challenge_id' => (string) $chalMsg['challenge_id'],
                    'client_peer_id' => $vecClient->peerId,
                    'client_proof_b64' => $badProofB64,
                    'sig_b64' => $confirmSig,
                ]), '127.0.0.1', 50000);
            }
            $lockMsg = \Valgorithms\Rigmesh\LanPairingService::decodePacket((string) ($wrongPinRes['packet'] ?? ''));
            self::assertSame('pair_error', $lockMsg['type'] ?? null);
            self::assertSame('pairing_closed', $lockMsg['error'] ?? null);
            self::assertSame(0, $lockMsg['attempts_left'] ?? null);
            self::assertFalse($lockSvc->isPairingOpen());
            self::assertNull($lockState->loadPairingWindow());

            // 4. Spawn live serve daemon with pairing initially CLOSED
            $serverProc = proc_open(
                [PHP_BINARY, $bin, '--state-dir', $dirHost, 'serve', '--listen', '127.0.0.1:0', '--discovery-port', '0', '--no-udp', '--label', 'peer-host'],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                $serverPipes,
                $root,
                null,
                ['bypass_shell' => true],
            );
            self::assertIsResource($serverProc);
            fclose($serverPipes[0]);

            $readyLine = trim((string) fgets($serverPipes[1]));
            $ready = json_decode($readyLine, true);
            if (!is_array($ready) || ($ready['schema'] ?? '') !== 'rigmesh.serve.ready.v1') {
                $srvErr = (string) stream_get_contents($serverPipes[2]);
                self::fail("serve did not emit ready JSON (got '{$readyLine}'). Stderr: {$srvErr}");
            }
            self::assertFalse($ready['pairing_open'] ?? true);
            $discRaw = (string) ($ready['lan_discovery_address'] ?? '');
            self::assertNotSame('', $discRaw);
            [, $discPort] = \Valgorithms\Rigmesh\Transport\Wan\StunCodec::splitHostPort((string) preg_replace('#^udp://#i', '', $discRaw));

            // 5. Open pairing window via pairing_window.json and confirm live serve picks it up
            $hostState->savePairingWindow('482917', time() + 120, 5, 'peer-host');
            $discovered = [];
            $deadline = microtime(true) + 3.5;
            while (microtime(true) < $deadline) {
                $discovered = \Valgorithms\Rigmesh\LanPairingService::discoverPeers(
                    $clientId,
                    'peer-client',
                    \Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment::LinuxNative,
                    $discPort,
                    0.4,
                    ['127.0.0.1'],
                );
                if ($discovered !== [] && ($discovered[0]['pairing_open'] ?? false) === true) {
                    break;
                }
                usleep(200_000);
            }
            self::assertCount(1, $discovered);
            self::assertSame($hostId->peerId, $discovered[0]['peer_id']);
            self::assertTrue($discovered[0]['pairing_open']);

            // 6. Wrong PIN rejected and decrements attempts without trusting
            try {
                \Valgorithms\Rigmesh\LanPairingService::pairWithHost(
                    $clientId,
                    $clientState,
                    'peer-client',
                    \Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment::LinuxNative,
                    '127.0.0.1',
                    $discPort,
                    '000000',
                    $hostId->peerId,
                );
                self::fail('Expected wrong PIN to be rejected.');
            } catch (RuntimeException $e) {
                self::assertStringContainsString('Wrong 6-digit PIN', $e->getMessage());
                self::assertStringContainsString('4 attempt', $e->getMessage());
            }
            self::assertNull($clientState->loadTrustStore()->get($hostId->peerId));

            // 7. Correct PIN (with formatting space) mutually pairs both nodes & saves endpoints
            $paired = \Valgorithms\Rigmesh\LanPairingService::pairWithHost(
                $clientId,
                $clientState,
                'peer-client',
                \Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment::LinuxNative,
                '127.0.0.1',
                $discPort,
                '482 917',
                $hostId->peerId,
            );
            self::assertTrue($paired['ok']);
            self::assertSame($hostId->peerId, $paired['peer']->peerId);
            self::assertNotNull($clientState->loadTrustStore()->get($hostId->peerId));
            self::assertNotNull($hostState->loadTrustStore()->get($clientId->peerId));
            self::assertArrayHasKey($hostId->peerId, $clientState->loadPeerEndpoints());
            self::assertArrayHasKey($clientId->peerId, $hostState->loadPeerEndpoints());

            // 8. Immediate mesh-probe over encrypted TCP succeeds using the auto-saved endpoint
            $probeRes = $runCli(['--state-dir', $dirClient, 'mesh-probe', '--timeout', '3.0']);
            self::assertSame(0, $probeRes['exit'], $probeRes['stderr']);
            $probe = json_decode($probeRes['stdout'], true);
            self::assertSame(1, $probe['reachable_count'] ?? null);
            self::assertTrue($probe['peers'][0]['reachable'] ?? false);
        } finally {
            if (is_resource($serverProc)) {
                proc_terminate($serverProc);
                foreach ($serverPipes as $pipe) {
                    if (is_resource($pipe)) {
                        fclose($pipe);
                    }
                }
                proc_close($serverProc);
            }
            $cleanup = static function (string $dir) use (&$cleanup): void {
                if (!is_dir($dir)) {
                    return;
                }
                foreach (scandir($dir) ?: [] as $item) {
                    if ($item === '.' || $item === '..') {
                        continue;
                    }
                    $p = $dir . DIRECTORY_SEPARATOR . $item;
                    if (is_dir($p)) {
                        $cleanup($p);
                    } else {
                        @unlink($p);
                    }
                }
                @rmdir($dir);
            };
            $cleanup($baseDir);
        }
    }

    public function testLiveFfmpegAnnexBStreamingOverEncryptedUdpEndToEnd(): void
    {
        // 1. Unit-test Annex-B NAL parser across split TCP chunks (SPS + PPS + IDR + P-frame + partial tail)
        $spsNal = "\x67\x42\xC0\x14\x95\xA0";
        $ppsNal = "\x68\xCE\x3C\x80";
        $idrNal = "\x65\x88\x84\x00\x33";
        $pNal = "\x41\x9A\x24\x6C";
        $streamBytes = "\x00\x00\x00\x01{$spsNal}\x00\x00\x01{$ppsNal}\x00\x00\x00\x01{$idrNal}\x00\x00\x00\x01{$pNal}\x00\x00\x00\x01\x41\xAA";

        $buf = '';
        $cachedSps = '';
        $cachedPps = '';
        $units = [];
        for ($i = 0; $i < strlen($streamBytes); $i += 4) {
            $buf .= substr($streamBytes, $i, 4);
            $units = [...$units, ...\Valgorithms\Rigmesh\LiveVideoStreamer::extractH264AccessUnits($buf, $cachedSps, $cachedPps)];
        }
        self::assertCount(2, $units);
        self::assertTrue($units[0]['is_keyframe']);
        self::assertStringContainsString($spsNal, $units[0]['payload']);
        self::assertStringContainsString($ppsNal, $units[0]['payload']);
        self::assertStringContainsString($idrNal, $units[0]['payload']);
        self::assertFalse($units[1]['is_keyframe']);
        self::assertSame("\x00\x00\x00\x01{$pNal}", $units[1]['payload']);
        self::assertSame("\x00\x00\x00\x01\x41\xAA", $buf);

        // 2. Skip only the live subprocess portion when ffmpeg is not installed
        $probe = \Valgorithms\Rigmesh\Stream\Capture\NativeCaptureProbe::probeHost(\Valgorithms\Rigmesh\Env\HostOsDetector::detect());
        if (!$probe['ffmpeg_available']) {
            self::assertTrue(true);

            return;
        }

        $root = dirname(__DIR__);
        $bin = $root . '/bin/rigmesh';
        $baseDir = sys_get_temp_dir() . '/rigmesh-stream-e2e-' . bin2hex(random_bytes(6));
        $dirHost = $baseDir . '/host';
        $dirClient = $baseDir . '/client';
        mkdir($dirHost, 0700, true);
        mkdir($dirClient, 0700, true);

        $serverProc = null;
        $serverPipes = [];

        try {
            $hostState = new \Valgorithms\Rigmesh\PersistentNodeState($dirHost);
            $clientState = new \Valgorithms\Rigmesh\PersistentNodeState($dirClient);
            $hostId = $hostState->loadOrCreateIdentity();
            $clientId = $clientState->loadOrCreateIdentity();
            $hostState->acceptPairingOffer((string) json_encode($clientState->createPairingOffer($clientId, 'stream-client')));
            $clientState->acceptPairingOffer((string) json_encode($hostState->createPairingOffer($hostId, 'stream-host')));

            $serverProc = proc_open(
                [
                    PHP_BINARY,
                    $bin,
                    '--state-dir', $dirHost,
                    'serve',
                    '--listen', '127.0.0.1:0',
                    '--no-discovery',
                    '--capture-source', 'lavfi',
                    '--stream-encoder', 'libx264',
                    '--stream-width', '320',
                    '--stream-height', '180',
                    '--stream-fps', '15',
                    '--stream-bitrate', '800',
                    '--label', 'stream-host',
                ],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                $serverPipes,
                $root,
                null,
                ['bypass_shell' => true],
            );
            self::assertIsResource($serverProc);
            fclose($serverPipes[0]);

            $readyLine = trim((string) fgets($serverPipes[1]));
            $ready = json_decode($readyLine, true);
            if (!is_array($ready) || ($ready['schema'] ?? '') !== 'rigmesh.serve.ready.v1') {
                $srvErr = (string) stream_get_contents($serverPipes[2]);
                self::fail("serve did not emit ready JSON (got '{$readyLine}'). Stderr: {$srvErr}");
            }
            self::assertSame('live-ffmpeg:libx264:lavfi', $ready['stream_video_mode'] ?? null);
            $udpAddr = (string) ($ready['udp_address'] ?? '');
            self::assertNotSame('', $udpAddr);

            $loop = \React\EventLoop\Factory::create();
            $client = new \Valgorithms\Rigmesh\Transport\Wan\UdpTransportClient(
                $udpAddr,
                $clientId,
                $clientState->loadTrustStore(),
                3.0,
                $loop,
            );
            $reassembler = new \Valgorithms\Rigmesh\Stream\Packet\FrameReassembler();
            $assembled = [];
            $sessionId = '';

            $client->onDatagram(static function (string $datagram) use ($reassembler, &$assembled, $client, &$sessionId, $loop): void {
                try {
                    $frame = $reassembler->ingest($datagram);
                } catch (Throwable) {
                    return;
                }
                if ($frame !== null) {
                    $assembled[] = $frame;
                    if (count($assembled) >= 2 && $sessionId !== '') {
                        $sid = $sessionId;
                        $sessionId = '';
                        $client->sendFrame(new \Valgorithms\Rigmesh\Protocol\Framing\Frame([
                            'op' => 'stream_close',
                            'session_id' => $sid,
                        ]))->finally(static function () use ($client, $loop): void {
                            $client->close();
                            $loop->stop();
                        });
                    }
                }
            });

            $loop->addTimer(6.0, static function () use ($client, $loop): void {
                $client->close();
                $loop->stop();
            });

            $client->sendFrame(new \Valgorithms\Rigmesh\Protocol\Framing\Frame([
                'op' => 'stream_open',
                'application_id' => 'desktop',
                'profile' => [
                    'width' => 320,
                    'height' => 180,
                    'fps' => 15,
                    'bitrate_kbps' => 800,
                    'video_codec' => 'h264',
                ],
            ]))->then(static function (\Valgorithms\Rigmesh\Protocol\Framing\Frame $reply) use (&$sessionId): void {
                self::assertTrue($reply->header['ok'] ?? false);
                $sessionId = (string) ($reply->header['session']['session_id'] ?? '');
            });

            $loop->run();

            self::assertGreaterThanOrEqual(2, count($assembled), 'Expected at least 2 reassembled H.264 video frames over encrypted UDP.');
            $keyframe = null;
            foreach ($assembled as $f) {
                if ($f->isKeyframe) {
                    $keyframe = $f;
                    break;
                }
            }
            self::assertNotNull($keyframe, 'Expected at least 1 IDR keyframe.');
            $kfBuf = $keyframe->payload;
            $kfSps = '';
            $kfPps = '';
            $nalTypes = [];
            $parts = preg_split('/\x00\x00\x00\x01|\x00\x00\x01/', $kfBuf) ?: [];
            foreach ($parts as $part) {
                if ($part !== '') {
                    $nalTypes[] = ord($part[0]) & 0x1F;
                }
            }
            self::assertContains(7, $nalTypes, 'Keyframe must contain SPS (NAL type 7).');
            self::assertContains(8, $nalTypes, 'Keyframe must contain PPS (NAL type 8).');
            self::assertContains(5, $nalTypes, 'Keyframe must contain IDR (NAL type 5).');
        } finally {
            if (is_resource($serverProc)) {
                proc_terminate($serverProc);
                foreach ($serverPipes as $pipe) {
                    if (is_resource($pipe)) {
                        fclose($pipe);
                    }
                }
                proc_close($serverProc);
            }
            $cleanup = static function (string $dir) use (&$cleanup): void {
                if (!is_dir($dir)) {
                    return;
                }
                foreach (scandir($dir) ?: [] as $item) {
                    if ($item === '.' || $item === '..') {
                        continue;
                    }
                    $p = $dir . DIRECTORY_SEPARATOR . $item;
                    if (is_dir($p)) {
                        $cleanup($p);
                    } else {
                        @unlink($p);
                    }
                }
                @rmdir($dir);
            };
            $cleanup($baseDir);
        }
    }

    public function testLocalRm01WorkerForwardingAndEncryptedTwoNodeRelay(): void
    {
        // 1. Validate parseWorkerSpec (IPv4, IPv6, rejects non-loopback & empty token)
        $v4 = \Valgorithms\Rigmesh\LocalRm01WorkerClient::parseWorkerSpec('streamavatar.hand_landmarks.v1=127.0.0.1:50123:secret-tok');
        self::assertSame('streamavatar.hand_landmarks.v1', $v4['workload_id']);
        self::assertSame('127.0.0.1', $v4['host']);
        self::assertSame(50123, $v4['port']);
        self::assertSame('secret-tok', $v4['token']);

        $v6 = \Valgorithms\Rigmesh\LocalRm01WorkerClient::parseWorkerSpec('wid=[::1]:50124:tok:with:colons');
        self::assertSame('::1', $v6['host']);
        self::assertSame(50124, $v6['port']);
        self::assertSame('tok:with:colons', $v6['token']);

        foreach (['wid=192.168.1.5:50123:tok', 'wid=127.0.0.1:50123:', 'no-equals-sign'] as $badSpec) {
            try {
                \Valgorithms\Rigmesh\LocalRm01WorkerClient::parseWorkerSpec($badSpec);
                self::fail("Expected invalid worker spec to throw: {$badSpec}");
            } catch (\InvalidArgumentException) {
                self::assertTrue(true);
            }
        }

        // 2. Build mock loopback RM01 worker + Node B (network listener) + Node A (local IPC relay)
        $loop = new \React\EventLoop\StreamSelectLoop();
        $codec = new \Valgorithms\Rigmesh\Protocol\Framing\FrameCodec();
        $workerToken = 'worker-secret-' . bin2hex(random_bytes(4));
        $ipcToken = 'ipc-secret-' . bin2hex(random_bytes(4));
        $wid = 'streamavatar.hand_landmarks.v1';

        $workerServer = new \React\Socket\SocketServer('127.0.0.1:0', [], $loop);
        $workerServer->on('connection', static function (\React\Socket\ConnectionInterface $conn) use ($codec, $workerToken, $wid): void {
            $buf = '';
            $conn->on('data', static function (string $chunk) use ($conn, &$buf, $codec, $workerToken, $wid): void {
                $buf .= $chunk;
                $frames = $codec->drain($buf);
                if ($frames === []) {
                    return;
                }
                $req = $frames[0];
                if (!hash_equals($workerToken, (string) ($req->header['token'] ?? ''))) {
                    $conn->end($codec->encode(new \Valgorithms\Rigmesh\Protocol\Framing\Frame(['error' => 'unauthorized'])));

                    return;
                }
                if (($req->header['workload_id'] ?? '') !== $wid) {
                    $conn->end($codec->encode(new \Valgorithms\Rigmesh\Protocol\Framing\Frame(['error' => 'unsupported workload'])));

                    return;
                }
                $conn->end($codec->encode(new \Valgorithms\Rigmesh\Protocol\Framing\Frame(
                    ['ok' => true, 'executed_on' => 'rigmesh:CPU', 'workload_id' => $wid],
                    'SAO1:' . strrev($req->payload),
                )));
            });
        });
        $workerAddr = (string) preg_replace('#^tcp://#i', '', (string) $workerServer->getAddress());
        [, $workerPort] = \Valgorithms\Rigmesh\Transport\Wan\StunCodec::splitHostPort($workerAddr);

        $osEnv = \Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment::Windows;
        $doctor = new \Valgorithms\Rigmesh\Env\EnvDoctor([]);
        $hw = new \Valgorithms\Rigmesh\Hardware\HardwareRegistry([]);
        $idA = \Valgorithms\Rigmesh\Security\DeviceIdentity::generate();
        $idB = \Valgorithms\Rigmesh\Security\DeviceIdentity::generate();
        $trustA = new \Valgorithms\Rigmesh\Security\TrustStore();
        $trustB = new \Valgorithms\Rigmesh\Security\TrustStore();
        $trustA->trust($idB->publicKey, 'node-b', [\Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope::Compute]);
        $trustB->trust($idA->publicKey, 'node-a', [\Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope::Compute]);
        $policyOpen = new \Valgorithms\Rigmesh\Security\SharePolicy(networkEnabled: true, enabledScopes: [\Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope::Compute]);

        $nodeB = new \Valgorithms\Rigmesh\Node(
            doctor: $doctor,
            hardware: $hw,
            osEnv: $osEnv,
            identity: $idB,
            trustStore: $trustB,
            policy: $policyOpen,
            loop: $loop,
        );
        $workerClient = new \Valgorithms\Rigmesh\LocalRm01WorkerClient('127.0.0.1', $workerPort, $workerToken, 2.0, $loop);
        $nodeBAddr = $nodeB->startNetworkListener(static function (\Valgorithms\Rigmesh\Protocol\Framing\Frame $frame) use ($workerClient, $wid): \React\Promise\PromiseInterface {
            return $workerClient->run($wid, $frame->payload)->then(
                static fn (\Valgorithms\Rigmesh\Protocol\Framing\Frame $reply): \Valgorithms\Rigmesh\Protocol\Framing\Frame => new \Valgorithms\Rigmesh\Protocol\Framing\Frame(
                    ['ok' => true, 'executed_on' => (string) ($reply->header['executed_on'] ?? 'worker')],
                    $reply->payload,
                ),
            );
        }, '127.0.0.1:0');

        $nodeA = new \Valgorithms\Rigmesh\Node(
            doctor: $doctor,
            hardware: $hw,
            osEnv: $osEnv,
            identity: $idA,
            trustStore: $trustA,
            policy: $policyOpen,
            loop: $loop,
        );
        $ipcAddr = $nodeA->startLocalIpcServer($ipcToken, '127.0.0.1:0', static function (string $w, string $p) use ($nodeBAddr, $idA, $trustA, $loop): \React\Promise\PromiseInterface {
            $tcp = new \Valgorithms\Rigmesh\Transport\TcpTransportClient($nodeBAddr, $idA, $trustA, 2.0, $loop);

            return $tcp->sendFrame(new \Valgorithms\Rigmesh\Protocol\Framing\Frame(['op' => 'run', 'workload_id' => $w], $p));
        });
        $ipcHostPort = (string) preg_replace('#^tcp://#i', '', $ipcAddr);
        [, $ipcPort] = \Valgorithms\Rigmesh\Transport\Wan\StunCodec::splitHostPort($ipcHostPort);

        $py = self::findPython();
        $pySrc = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'python' . DIRECTORY_SEPARATOR . 'src';
        $pyOk = null;
        $pyErr = '';
        $badErr = '';

        try {
            // 3. Test worker auth failure returns sanitized error without leaking token
            $badClient = new \Valgorithms\Rigmesh\LocalRm01WorkerClient('127.0.0.1', $workerPort, 'wrong-token-xyz', 2.0, $loop);
            $badClient->run($wid, 'abc')->then(
                static function (): void {},
                static function (\Throwable $e) use (&$badErr): void {
                    $badErr = $e->getMessage();
                },
            );

            // 4. Run Python RigmeshClient against Node A IPC -> encrypted Node B -> LocalRm01WorkerClient -> worker
            if ($py !== null) {
                $script = <<<'PY'
import json, sys
sys.path.insert(0, sys.argv[1])
from rigmesh_client import RigmeshClient
c = RigmeshClient('127.0.0.1', int(sys.argv[2]), sys.argv[3], timeout=3.0)
out, where = c.run_with_fallback(sys.argv[4], b'SAH1:crop', lambda b: b'FALLBACK:' + b)
print(json.dumps({'out': out.decode('utf-8'), 'where': where}))
PY;
                $tmpPy = sys_get_temp_dir() . '/rigmesh-4hop-' . bin2hex(random_bytes(4)) . '.py';
                file_put_contents($tmpPy, $script);
                $procPipes = [];
                $proc = proc_open(
                    [$py, $tmpPy, $pySrc, (string) $ipcPort, $ipcToken, $wid],
                    [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                    $procPipes,
                    null,
                    null,
                    ['bypass_shell' => true],
                );
                fclose($procPipes[0]);
                // Run event loop until Python exits or timeout
                $deadline = microtime(true) + 4.0;
                $poll = $loop->addPeriodicTimer(0.02, static function () use ($proc, &$procPipes, &$pyOk, &$pyErr, $deadline, $loop): void {
                    $status = proc_get_status($proc);
                    if (!$status['running'] || microtime(true) > $deadline) {
                        $pyOk = trim((string) stream_get_contents($procPipes[1]));
                        $pyErr = trim((string) stream_get_contents($procPipes[2]));
                        fclose($procPipes[1]);
                        fclose($procPipes[2]);
                        proc_close($proc);
                        $loop->stop();
                    }
                });
                $loop->run();
                $loop->cancelTimer($poll);
                @unlink($tmpPy);
            } else {
                $loop->addTimer(0.3, static fn () => $loop->stop());
                $loop->run();
            }

            self::assertStringContainsString('unauthorized', $badErr);
            self::assertStringNotContainsString('wrong-token-xyz', $badErr);
            self::assertStringNotContainsString($workerToken, $badErr);

            if ($py !== null) {
                $decoded = json_decode((string) $pyOk, true);
                self::assertIsArray($decoded, "Python 4-hop failed: stdout='{$pyOk}' stderr='{$pyErr}'");
                self::assertSame('SAO1:porc:1HAS', $decoded['out'] ?? null);
                self::assertSame('rigmesh:CPU', $decoded['where'] ?? null);
            }
        } finally {
            $workerServer->close();
            $nodeA->stop();
            $nodeB->stop();
        }
    }

    private static function findPython(): ?string
    {
        $candidates = PHP_OS_FAMILY === 'Windows'
            ? array_filter([
                getenv('RIGMESH_PYTHON') ?: '',
                (getenv('pythonLocation') ?: '') !== '' ? (getenv('pythonLocation') . '\\python.exe') : '',
                (getenv('LOCALAPPDATA') ?: '') . '\\Programs\\Python\\Python313\\python.exe',
                (getenv('LOCALAPPDATA') ?: '') . '\\Programs\\Python\\Python312\\python.exe',
                (getenv('LOCALAPPDATA') ?: '') . '\\Programs\\Python\\Python311\\python.exe',
            ])
            : array_filter([
                getenv('RIGMESH_PYTHON') ?: '',
                '/usr/bin/python3',
                'python3',
            ]);

        foreach ($candidates as $bin) {
            if ($bin === '') {
                continue;
            }
            if (str_contains($bin, DIRECTORY_SEPARATOR) && !is_file($bin)) {
                continue;
            }
            $p = @proc_open([$bin, '-c', 'import sys; print(sys.version_info.major)'], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, null, ['bypass_shell' => true]);
            if (!is_resource($p)) {
                continue;
            }
            fclose($pipes[0]);
            $out = trim((string) stream_get_contents($pipes[1]));
            fclose($pipes[1]);
            fclose($pipes[2]);
            if (proc_close($p) === 0 && $out === '3') {
                return $bin;
            }
        }

        return null;
    }
}
