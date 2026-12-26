<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use React\Promise\PromiseInterface;
use React\Socket\ConnectionInterface;
use React\Socket\Connector;
use React\Socket\SocketServer;
use Throwable;
use Valgorithms\Rigmesh\Bench\AsyncQueueBenchmark;
use Valgorithms\Rigmesh\Discord\AuthorizationGate;
use Valgorithms\Rigmesh\Discord\CommandCatalog;
use Valgorithms\Rigmesh\Discord\CommandRouter;
use Valgorithms\Rigmesh\Discord\DiscordLogSink;
use Valgorithms\Rigmesh\Discord\FahAlertPublisher;
use Valgorithms\Rigmesh\Discord\MessagePublisherInterface;
use Valgorithms\Rigmesh\Env\EnvDoctor;
use Valgorithms\Rigmesh\Fah\FahCoordinatorService;
use Valgorithms\Rigmesh\Hardware\Backend\PhpCpuBackend;
use Valgorithms\Rigmesh\Hardware\Fah\FahBastetClient;
use Valgorithms\Rigmesh\Hardware\HardwareRegistry;
use Valgorithms\Rigmesh\Hardware\Telemetry\HostTelemetryCollector;
use Valgorithms\Rigmesh\Network\Failover\PathCandidate;
use Valgorithms\Rigmesh\Network\NetworkClient;
use Valgorithms\Rigmesh\Network\NetworkServer;
use Valgorithms\Rigmesh\Network\Tunnel\MultiplexedTunnelClient;
use Valgorithms\Rigmesh\Node;
use Valgorithms\Rigmesh\Placement\CandidateMetrics;
use Valgorithms\Rigmesh\Placement\ComputePlacementAdvisor;
use Valgorithms\Rigmesh\Placement\FahContentionScheduler;
use Valgorithms\Rigmesh\Placement\FahContentionState;
use Valgorithms\Rigmesh\Placement\FahSchedulerPolicy;
use Valgorithms\Rigmesh\Protocol\Dto\DeviceInfo;
use Valgorithms\Rigmesh\Protocol\Dto\WorkloadSpec;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\CipherSuite;
use Valgorithms\Rigmesh\Protocol\Enum\DeviceKind;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkPathKind;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkRouteKind;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Enum\TrafficProfile;
use Valgorithms\Rigmesh\Protocol\Enum\VerdictKind;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Framing\FrameCodec;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Transport\SimProfile;
use Valgorithms\Rigmesh\Transport\TcpTransportClient;
use Valgorithms\Rigmesh\Vgpu\AsyncCommandQueueBatcher;
use Valgorithms\Rigmesh\Vgpu\IcdBridgeServer;
use Valgorithms\Rigmesh\Vgpu\PoolMember;
use Valgorithms\Rigmesh\Vgpu\VirtualGpuPool;

use function React\Promise\resolve;

final class FahEndToEndIntegrationTest extends TestCase
{
    private const string WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

    /**
     * Flow 1 & Flow 2:
     * - Mocked fah-client-bastet WebSocket server bound strictly to 127.0.0.1:<port>
     * - Negative control rejecting non-loopback FAH URIs
     * - Scoped XChaCha20-Poly1305 AEAD tunnel forwarding to the mock FAH port (authorized succeeds;
     *   unauthorized peer, missing NetTunnelLoopback scope, disabled network, disallowed port, WAN denied)
     * - PrivacySanitizer redaction of Bastet info fields across tunnelled status/pause/resume
     */
    public function testMockBastetLoopbackEnforcementAndAeadTunnelControl(): void
    {
        foreach ([
            'ws://192.168.1.50:7396/api/websocket',
            'ws://10.0.0.8:7396/api/websocket',
            'ws://example.com:7396/api/websocket',
            'wss://127.0.0.1:7396/api/websocket',
            'ws://user:pass@127.0.0.1:7396/api/websocket',
        ] as $nonLoopbackUri) {
            try {
                new FahBastetClient($nonLoopbackUri);
                self::fail("Expected non-loopback or insecure FAH URI rejection for '{$nonLoopbackUri}'.");
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }

        $loop = new StreamSelectLoop();
        $fakeIp = implode('.', ['203', '0', '113', '77']);
        $mockFah = $this->startMockBastetWsServer($loop, $fakeIp);
        $fahPort = $mockFah['port'];
        $fahState = $mockFah['state'];

        $serverId = DeviceIdentity::generate();
        $authorizedId = DeviceIdentity::generate();
        $observerId = DeviceIdentity::generate();
        $untrustedId = DeviceIdentity::generate();

        $serverTrust = new TrustStore();
        $serverTrust->trust($authorizedId->publicKey, 'operator-laptop', [
            CapabilityScope::NetObserve,
            CapabilityScope::NetTunnelLoopback,
        ]);
        $serverTrust->trust($observerId->publicKey, 'observer-only', [
            CapabilityScope::NetObserve,
        ]);

        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'gpu-rig', [CapabilityScope::NetObserve]);

        $lanPolicy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::NetObserve, CapabilityScope::NetTunnelLoopback],
            allowedTunnelPorts: [$fahPort],
            wanEnabled: false,
        );

        $server = new NetworkServer(
            identity: $serverId,
            trustStore: $serverTrust,
            policy: $lanPolicy,
            loop: $loop,
            defaultProfile: TrafficProfile::PublicWifi,
            incomingScope: NetworkScope::Lan,
        );
        $serverAddr = $server->listen('127.0.0.1:0');
        $route = $server->registerFahControlRoute('fah-bastet', $fahPort);
        self::assertSame(NetworkRouteKind::Loopback, $route->kind);
        self::assertSame($fahPort, $route->port);

        $disabledServer = new NetworkServer(
            identity: $serverId,
            trustStore: $serverTrust,
            policy: SharePolicy::localOnly(),
            loop: $loop,
            defaultProfile: TrafficProfile::PublicWifi,
        );
        $disabledAddr = $disabledServer->listen('127.0.0.1:0');
        $disabledServer->registerFahControlRoute('fah-bastet', $fahPort);

        $wanServer = new NetworkServer(
            identity: $serverId,
            trustStore: $serverTrust,
            policy: $lanPolicy,
            loop: $loop,
            defaultProfile: TrafficProfile::PublicWifi,
            incomingScope: NetworkScope::WanDirect,
        );
        $wanAddr = $wanServer->listen('127.0.0.1:0');
        $wanServer->registerFahControlRoute('fah-bastet', $fahPort);

        $netClient = new NetworkClient($authorizedId, $clientTrust, $loop);

        try {
            // Negative tunnel controls: untrusted peer, missing NetTunnelLoopback, disabled SharePolicy, disallowed port, WAN denied
            self::assertNotNull($this->attemptTunnelOpen($loop, $untrustedId, $clientTrust, $serverAddr, $fahPort, 'fah-bastet'));
            $missingScopeErr = $this->attemptTunnelOpen($loop, $observerId, $clientTrust, $serverAddr, $fahPort, 'fah-bastet');
            self::assertNotNull($missingScopeErr);
            self::assertStringContainsString('policy_denied', $missingScopeErr);

            self::assertNotNull($this->attemptTunnelOpen($loop, $authorizedId, $clientTrust, $disabledAddr, $fahPort, 'fah-bastet'));

            $server->registerFahControlRoute('fah-other', 7397);
            $disallowedPortErr = $this->attemptTunnelOpen($loop, $authorizedId, $clientTrust, $serverAddr, 7397, 'fah-other');
            self::assertNotNull($disallowedPortErr);
            self::assertStringContainsString('policy_denied', $disallowedPortErr);

            $wanDeniedErr = $this->attemptTunnelOpen($loop, $authorizedId, $clientTrust, $wanAddr, $fahPort, 'fah-bastet');
            self::assertNotNull($wanDeniedErr);
            self::assertStringContainsString('policy_denied', $wanDeniedErr);
            self::assertSame(0, $fahState->connections, 'Denied tunnel attempts must never connect to local FAH port.');

            // Authorized peer opens XChaCha20-Poly1305 AEAD tunnel and drives FahBastetClient over it
            $netClient->registerPeer($serverId->peerId, [
                new PathCandidate(NetworkPathKind::DirectLanTcp, $serverAddr),
            ]);
            $fwd = $netClient->openPortForward(
                peerId: $serverId->peerId,
                localPort: 0,
                kind: NetworkRouteKind::Loopback,
                remoteHost: '127.0.0.1',
                remotePort: $fahPort,
                routeId: 'fah-bastet',
                profile: TrafficProfile::PublicWifi,
            );

            $fahClient = new FahBastetClient(
                uri: "ws://localhost:{$fwd->localPort}/api/websocket",
                timeoutSeconds: 3.0,
                loop: $loop,
                provenance: Provenance::Simulated,
                osEnv: OsEnvironment::Windows,
            );
            self::assertSame("ws://127.0.0.1:{$fwd->localPort}/api/websocket", $fahClient->normalizedUri());

            $status = $this->awaitPromise($loop, $fahClient->status());
            self::assertTrue($status['connected']);
            self::assertFalse($status['paused']);
            self::assertTrue($status['folding']);
            self::assertSame(1450000.5, $status['total_ppd']);
            self::assertSame(1, $status['active_units']);
            $statusJson = json_encode($status, JSON_THROW_ON_ERROR);
            self::assertStringNotContainsString($fakeIp, $statusJson);
            self::assertStringNotContainsString('secret_user_name', $statusJson);
            self::assertStringNotContainsString('deadbeefcafebabe', $statusJson);
            self::assertStringNotContainsString('alice', $statusJson);

            $paused = $this->awaitPromise($loop, $fahClient->pause('gpu0'));
            self::assertTrue($paused['ok']);
            self::assertTrue($paused['paused']);
            self::assertFalse($paused['folding']);

            $resumed = $this->awaitPromise($loop, $fahClient->resume('gpu0'));
            self::assertTrue($resumed['ok']);
            self::assertFalse($resumed['paused']);
            self::assertTrue($resumed['folding']);

            self::assertSame([
                ['cmd' => 'state', 'state' => 'pause', 'group' => 'gpu0'],
                ['cmd' => 'state', 'state' => 'fold', 'group' => 'gpu0'],
            ], $fahState->commands);

            $session = $netClient->sessionFor($serverId->peerId, TrafficProfile::PublicWifi);
            self::assertNotNull($session);
            self::assertSame(CipherSuite::XChaCha20Poly1305, $session->activeCipherSuite());
            self::assertSame(256, $session->activePaddingBucketBytes());
            self::assertGreaterThan(0, $session->bytesTx());
            self::assertGreaterThan(0, $session->bytesRx());
        } finally {
            $netClient->closeAll();
            $server->close();
            $disabledServer->close();
            $wanServer->close();
            $mockFah['server']->close();
        }
    }

    /**
     * Flow 4:
     * - AsyncQueueBenchmark wired with real IcdBridgeServer + ComputePlacementAdvisor
     * - Verifies measured async pipelined remote win vs sync-heavy loop loss
     * - Verifies negative slow-link (bluetooth_pan / wifi_24ghz_weak) and small-kernel / untested local preference
     */
    public function testAsyncQueueBenchmarkWithLiveIcdBridgeAndComputePlacementAdvisor(): void
    {
        $loop = new StreamSelectLoop();
        $pool = $this->makeComputePool();
        $token = 'bench-bridge-token';
        $bridge = new IcdBridgeServer($pool, $token, $loop);
        $bridgeAddr = $bridge->listen('127.0.0.1:0');
        $codec = new FrameCodec();
        $connector = new Connector(['dns' => false, 'timeout' => 3.0], $loop);

        $liveRunner = function (string $presetId, SimProfile $profile, int $steps, int $batchDepth) use ($loop, $connector, $bridgeAddr, $codec, $token): array {
            $iterations = 5;
            $asyncBatches = (int) ceil($steps / $batchDepth);
            $syncRtts = [];
            $asyncRtts = [];
            $syncResponses = 0;
            $asyncExecutedTotal = 0;
            $inputWord = pack('V', 7);

            $sendSeq = static function (ConnectionInterface $conn, array $frames, float &$elapsedMs, callable $onDone) use ($codec, &$syncResponses, &$asyncExecutedTotal): void {
                $buf = '';
                $idx = 0;
                $total = count($frames);
                $t0 = hrtime(true);
                $onData = null;
                $onData = static function (string $chunk) use ($conn, &$buf, $codec, &$idx, $total, $frames, $t0, &$elapsedMs, $onDone, &$onData, &$syncResponses, &$asyncExecutedTotal): void {
                    $buf .= $chunk;
                    foreach ($codec->drain($buf) as $reply) {
                        $op = (string) ($frames[$idx]->header['op'] ?? '');
                        if ($op === 'submit_batch' && ($reply->header['ok'] ?? false) === true) {
                            $execCount = (int) ($reply->header['executed_count'] ?? 0);
                            if (($frames[$idx]->header['queue_id'] ?? '') === 'sync-q') {
                                $syncResponses++;
                            } else {
                                $asyncExecutedTotal += $execCount;
                            }
                        }
                        $idx++;
                        if ($idx >= $total) {
                            $elapsedMs = (hrtime(true) - $t0) / 1_000_000.0;
                            $conn->removeListener('data', $onData);
                            $onDone();

                            return;
                        }
                        $conn->write($codec->encode($frames[$idx]));
                    }
                };
                $conn->on('data', $onData);
                $conn->write($codec->encode($frames[0]));
            };

            $connector->connect($bridgeAddr)->then(static function (ConnectionInterface $conn) use (
                $loop,
                $token,
                $iterations,
                $steps,
                $batchDepth,
                $asyncBatches,
                $inputWord,
                $sendSeq,
                &$syncRtts,
                &$asyncRtts
            ): void {
                $setup = [
                    new Frame(['op' => 'open_session', 'token' => $token, 'session_id' => 'bench-sess', 'application_id' => 'fah-openmm']),
                    new Frame(['op' => 'allocate_resource', 'token' => $token, 'session_id' => 'bench-sess', 'handle_id' => 'b', 'kind' => 'buffer', 'bytes' => 4], $inputWord),
                ];
                $dummyElapsed = 0.0;
                $sendSeq($conn, $setup, $dummyElapsed, static function () use (
                    $conn,
                    $loop,
                    $token,
                    $iterations,
                    $steps,
                    $batchDepth,
                    $asyncBatches,
                    $sendSeq,
                    &$syncRtts,
                    &$asyncRtts
                ): void {
                    $runSync = null;
                    $runAsync = null;

                    $runSync = static function (int $iter) use (&$runSync, &$runAsync, $iterations, $steps, $conn, $token, $sendSeq, &$syncRtts): void {
                        if ($iter >= $iterations) {
                            $runAsync(0);

                            return;
                        }
                        $frames = [];
                        for ($i = 0; $i < $steps; $i++) {
                            $frames[] = new Frame([
                                'op' => 'submit_batch',
                                'token' => $token,
                                'session_id' => 'bench-sess',
                                'queue_id' => 'sync-q',
                                'proxy_api' => 'opencl',
                                'commands' => [
                                    ['op' => 'ndrange_kernel', 'kernel_id' => 'add100', 'handle_id' => 'b', 'global_work_size' => [1, 1, 1]],
                                ],
                            ]);
                        }
                        $elapsed = 0.0;
                        $sendSeq($conn, $frames, $elapsed, static function () use (&$runSync, $iter, &$syncRtts, &$elapsed): void {
                            $syncRtts[] = $elapsed;
                            $runSync($iter + 1);
                        });
                    };

                    $runAsync = static function (int $iter) use (&$runAsync, $iterations, $steps, $batchDepth, $asyncBatches, $conn, $token, $sendSeq, &$asyncRtts, $loop): void {
                        if ($iter >= $iterations) {
                            $closeElapsed = 0.0;
                            $sendSeq($conn, [new Frame(['op' => 'close_session', 'token' => $token, 'session_id' => 'bench-sess'])], $closeElapsed, static function () use ($conn, $loop): void {
                                $conn->close();
                                $loop->stop();
                            });

                            return;
                        }
                        $frames = [];
                        $remaining = $steps;
                        for ($b = 0; $b < $asyncBatches; $b++) {
                            $count = min($batchDepth, $remaining);
                            $remaining -= $count;
                            $cmds = [];
                            for ($k = 0; $k < $count; $k++) {
                                $cmds[] = ['op' => 'ndrange_kernel', 'kernel_id' => 'add100', 'handle_id' => 'b', 'global_work_size' => [1, 1, 1]];
                            }
                            $frames[] = new Frame([
                                'op' => 'submit_batch',
                                'token' => $token,
                                'session_id' => 'bench-sess',
                                'queue_id' => 'async-q',
                                'proxy_api' => 'opencl',
                                'commands' => $cmds,
                            ]);
                        }
                        $elapsed = 0.0;
                        $sendSeq($conn, $frames, $elapsed, static function () use (&$runAsync, $iter, &$asyncRtts, &$elapsed): void {
                            $asyncRtts[] = $elapsed;
                            $runAsync($iter + 1);
                        });
                    };

                    $runSync(0);
                });
            });

            $timeout = $loop->addTimer(5.0, static fn () => $loop->stop());
            $loop->run();
            $loop->cancelTimer($timeout);

            return [
                'sync_rtts_ms' => $syncRtts,
                'async_rtts_ms' => $asyncRtts,
                'sync_roundtrips' => $steps,
                'async_roundtrips' => $asyncBatches,
                'samples' => $iterations,
                'target_peer_id' => 'icd-bridge-rig',
                'provenance' => ($syncResponses === $iterations * $steps && $asyncExecutedTotal === $iterations * $steps)
                    ? Provenance::Measured->value
                    : Provenance::Untested->value,
            ];
        };

        try {
            $bench = new AsyncQueueBenchmark();
            $measuredReport = $bench->runComparison(
                osEnv: OsEnvironment::Windows,
                steps: 16,
                batchDepth: 8,
                presetNames: ['cable'],
                liveBridgeRunner: $liveRunner,
            );
        } finally {
            $bridge->close();
        }

        self::assertSame(AsyncQueueBenchmark::SCHEMA, $measuredReport['schema']);
        self::assertSame(Provenance::Measured->value, $measuredReport['provenance']);
        self::assertSame(87.5, $measuredReport['roundtrips_saved_pct']);
        $row = $measuredReport['results'][0];
        self::assertSame(16, $row['sync_roundtrips']);
        self::assertSame(2, $row['async_roundtrips']);
        self::assertGreaterThan(1.0, $row['speedup_factor']);
        self::assertLessThan($row['sync_metrics']['wire_rtt_p95_ms'], $row['async_metrics']['wire_rtt_p95_ms']);
        self::assertSame(VerdictKind::Benefits->value, $row['verdict']['verdict']);
        self::assertFalse($row['verdict']['stay_local']);

        // Simulated cable preset proves async pipelined remote win vs sync-heavy loss; slow-link negative cases stay local
        $simReport = $bench->runComparison(
            osEnv: OsEnvironment::Windows,
            steps: 32,
            batchDepth: 16,
            presetNames: ['cable', 'bluetooth_pan', 'wifi_24ghz_weak'],
        );
        self::assertSame(Provenance::Simulated->value, $simReport['provenance']);
        self::assertSame(VerdictKind::Benefits->value, $simReport['results'][0]['verdict']['verdict']);
        self::assertFalse($simReport['results'][0]['verdict']['stay_local']);
        self::assertSame(VerdictKind::DoesNotBenefit->value, $simReport['results'][0]['sync_verdict']['verdict']);
        self::assertTrue($simReport['results'][0]['sync_verdict']['stay_local']);
        self::assertSame(VerdictKind::DoesNotBenefit->value, $simReport['results'][1]['verdict']['verdict']);
        self::assertTrue($simReport['results'][1]['verdict']['stay_local']);
        self::assertSame(VerdictKind::DoesNotBenefit->value, $simReport['results'][2]['verdict']['verdict']);
        self::assertTrue($simReport['results'][2]['verdict']['stay_local']);

        // ComputePlacementAdvisor negative (tiny local kernel & untested) + FAH-contended offload
        $advisor = new ComputePlacementAdvisor();
        $spec = new WorkloadSpec(id: 'openmm_step', maxP95Ms: 40.0, maxMissRate: 0.05, stateful: true, requiresLocalFallback: true);
        $tinyLocal = new CandidateMetrics('local:igpu', null, false, 30, computeP50Ms: 1.5, computeP95Ms: 2.0, provenance: Provenance::Measured);
        $fastRemote = new CandidateMetrics('peer:dgpu', 'rig-2', true, 30, serializeMs: 1.0, wireRttP50Ms: 1.2, wireRttP95Ms: 1.8, computeP50Ms: 0.4, computeP95Ms: 0.6, deserializeMs: 0.5, provenance: Provenance::Measured);
        $tinyVerdict = $advisor->evaluateComputeOffload($spec, $tinyLocal, $fastRemote, 8, true);
        self::assertSame(VerdictKind::DoesNotBenefit, $tinyVerdict->verdict);
        self::assertTrue($tinyVerdict->stayLocal);

        $untestedVerdict = $advisor->evaluateComputeOffload(
            $spec,
            new CandidateMetrics('local:igpu', null, false, 30, computeP50Ms: 20.0, computeP95Ms: 25.0, provenance: Provenance::Measured),
            new CandidateMetrics('peer:dgpu', 'rig-2', true, 30, wireRttP95Ms: 2.0, computeP50Ms: 5.0, computeP95Ms: 6.0, provenance: Provenance::Untested),
        );
        self::assertSame(VerdictKind::Unknown, $untestedVerdict->verdict);
        self::assertTrue($untestedVerdict->stayLocal);

        $contendedVerdict = $advisor->evaluateComputeOffload(
            $spec,
            new CandidateMetrics('local:igpu', null, false, 30, computeP50Ms: 18.0, computeP95Ms: 24.0, provenance: Provenance::Measured),
            $fastRemote,
            queuedOpsPerStep: 16,
            asyncPipelined: true,
            fahState: new FahContentionState(isContending: true, foldingActive: true, gpuUtilizationPct: 92.0, vramUsedMb: 6000, vramTotalMb: 8192, thermalCelsius: 79.0, activeUnitCount: 1, totalPpd: 1_500_000.0),
        );
        self::assertSame(VerdictKind::Benefits, $contendedVerdict->verdict);
        self::assertFalse($contendedVerdict->stayLocal);
        self::assertTrue($contendedVerdict->measurements['fah_contending']);
    }

    /**
     * Flow 3 (vGPU/ICD batching) & Flow 5 (scheduler/Discord/alerts components):
     * - IcdBridgeServer + AsyncCommandQueueBatcher across opencl/cuda/hip proxy_api
     * - FahContentionScheduler: overlapping workloads, manual operator pause preservation,
     *   null-telemetry fail-closed hold, thermal/VRAM hold -> resume, alert deduplication
     * - CommandRouter (rigmesh-fah) + FahAlertPublisher + PrivacySanitizer redaction
     */
    public function testVgpuComputeBatchingSchedulerDiscordAndAlertsIntegration(): void
    {
        $loop = new StreamSelectLoop();
        $pool = $this->makeComputePool();
        $lifecycle = [];
        $pool->onWorkloadLifecycle(static function (string $ev, string $sid, string $app) use (&$lifecycle): void {
            $lifecycle[] = "{$ev}:{$sid}:{$app}";
        });

        $token = 'vgpu-e2e-token';
        $bridge = new IcdBridgeServer($pool, $token, $loop);
        $bridgeAddr = $bridge->listen('127.0.0.1:0');
        $codec = new FrameCodec();
        $connector = new Connector(['dns' => false, 'timeout' => 3.0], $loop);

        try {
            // 1. AsyncCommandQueueBatcher coalesces opencl write/fill/copy/kernel/read into 1 executeComputeBatch
            $localSess = $pool->openSession('openmm-local', false, 'sess-batcher');
            $pool->allocateResource($localSess->sessionId, 'in', 'buffer', str_repeat("\0", 16));
            $pool->allocateResource($localSess->sessionId, 'out', 'buffer', str_repeat("\0", 16));
            $batcher = new AsyncCommandQueueBatcher($pool, $localSess->sessionId, 'cl-q0', 'opencl');
            self::assertNull($batcher->enqueueWriteBuffer('in', 0, pack('V4', 1, 2, 3, 4), false));
            self::assertNull($batcher->enqueueFillBuffer('out', 0, 16, "\0"));
            self::assertNull($batcher->enqueueCopyBuffer('in', 'out', 0, 0, 16));
            self::assertNull($batcher->enqueueKernel('add100', [4, 1, 1], null, ['handle_id' => 'out']));
            $readOut = $batcher->enqueueReadBuffer('out', 0, 16, true);
            self::assertNotNull($readOut);
            self::assertTrue($readOut['ok']);
            self::assertSame([1 => 101, 2 => 102, 3 => 103, 4 => 104], unpack('V4', $readOut['payload']));
            self::assertSame(1, $batcher->metrics()['flushed_batches']);
            $pool->closeSession($localSess->sessionId);

            // 2. IcdBridgeServer submit_batch over RM01 for opencl, cuda, and hip
            $replies = [];
            $timer = $loop->addTimer(3.0, static fn () => $loop->stop());
            $connector->connect($bridgeAddr)->then(static function (ConnectionInterface $conn) use ($codec, $token, $loop, $timer, &$replies): void {
                $buf = '';
                $conn->on('data', static function (string $chunk) use ($conn, $codec, $loop, $timer, &$buf, &$replies): void {
                    $buf .= $chunk;
                    foreach ($codec->drain($buf) as $f) {
                        $replies[] = $f;
                    }
                    if (count($replies) === 5) {
                        $loop->cancelTimer($timer);
                        $conn->close();
                        $loop->stop();
                    }
                });

                $conn->write($codec->encode(new Frame(['op' => 'open_session', 'token' => $token, 'session_id' => 'rm01-e2e', 'application_id' => 'fah-openmm'])));
                foreach (['opencl', 'cuda', 'hip'] as $idx => $api) {
                    $words = pack('V2', 10 + $idx, 20 + $idx);
                    $conn->write($codec->encode(new Frame([
                        'op' => 'submit_batch',
                        'token' => $token,
                        'session_id' => 'rm01-e2e',
                        'queue_id' => "q-{$api}",
                        'proxy_api' => $api,
                        'commands' => [
                            ['op' => 'allocate_buffer', 'handle_id' => "b-{$api}", 'kind' => 'buffer', 'size' => 8],
                            ['op' => 'write_buffer', 'handle_id' => "b-{$api}", 'offset' => 0, 'size' => 8, 'payload_offset' => 0, 'payload_len' => 8],
                            ['op' => 'ndrange_kernel', 'kernel_id' => 'add100', 'handle_id' => "b-{$api}", 'global_work_size' => [2, 1, 1]],
                            ['op' => 'read_buffer', 'handle_id' => "b-{$api}", 'offset' => 0, 'size' => 8],
                        ],
                    ], $words)));
                }
                $conn->write($codec->encode(new Frame(['op' => 'close_session', 'token' => $token, 'session_id' => 'rm01-e2e'])));
            });
            $loop->run();

            self::assertCount(5, $replies);
            self::assertSame('opencl', $replies[1]->header['proxy_api']);
            self::assertSame([1 => 110, 2 => 120], unpack('V2', $replies[1]->payload));
            self::assertSame('cuda', $replies[2]->header['proxy_api']);
            self::assertSame([1 => 111, 2 => 121], unpack('V2', $replies[2]->payload));
            self::assertSame('hip', $replies[3]->header['proxy_api']);
            self::assertSame([1 => 112, 2 => 122], unpack('V2', $replies[3]->payload));
            self::assertContains('start:rm01-e2e:fah-openmm', $lifecycle);
            self::assertContains('finish:rm01-e2e:fah-openmm', $lifecycle);
        } finally {
            $bridge->close();
        }

        // 3. FahContentionScheduler state machine invariants
        $now = 1000.0;
        $scheduler = new FahContentionScheduler(
            new FahSchedulerPolicy(
                resumeCooldownSeconds: 30.0,
                maxResumeThermalCelsius: 78.0,
                maxResumeGpuUtilPct: 20.0,
                minResumeFreeVramRatio: 0.75,
                allowResumeWhenTelemetryMissing: false,
                alertThermalCelsius: 88.0,
                stallTimeoutSeconds: 600.0,
                alertCooldownSeconds: 300.0,
            ),
            clock: static function () use (&$now): float {
                return $now;
            },
        );

        // Manual operator pause preservation
        $manualStart = $scheduler->onWorkloadStarting('manual-check', fahCurrentlyFolding: false, nowSeconds: $now);
        self::assertSame('noop', $manualStart['action']);
        $scheduler->onWorkloadFinished('manual-check', $now + 5.0);
        $manualHold = $scheduler->evaluateResume(
            ['thermal_celsius' => 55.0, 'gpu_utilization_pct' => 5.0, 'gpu_vram_free_mb' => 7500, 'gpu_vram_total_mb' => 8192],
            fahPaused: true,
            nowSeconds: $now + 40.0,
        );
        self::assertSame('hold', $manualHold['action']);
        self::assertSame('manual_pause_preserved', $manualHold['reason']);

        // Overlapping workloads (w1 + w2) -> pause once -> cooldown -> null telemetry -> thermal/VRAM holds -> resume
        $now = 2000.0;
        self::assertSame('pause_fah', $scheduler->onWorkloadStarting('w1', fahCurrentlyFolding: true, nowSeconds: $now)['action']);
        self::assertSame('noop', $scheduler->onWorkloadStarting('w2', fahCurrentlyFolding: false, nowSeconds: $now + 2.0)['action']);
        $scheduler->onWorkloadFinished('w1', $now + 10.0);
        self::assertSame('workload_active', $scheduler->evaluateResume(
            ['thermal_celsius' => 55.0, 'gpu_utilization_pct' => 5.0, 'gpu_vram_free_mb' => 7500, 'gpu_vram_total_mb' => 8192],
            true,
            $now + 15.0,
        )['reason']);
        $scheduler->onWorkloadFinished('w2', $now + 20.0);
        self::assertSame('cooldown_active', $scheduler->evaluateResume(
            ['thermal_celsius' => 55.0, 'gpu_utilization_pct' => 5.0, 'gpu_vram_free_mb' => 7500, 'gpu_vram_total_mb' => 8192],
            true,
            $now + 35.0,
        )['reason']);

        $now = 2055.0; // cooldown elapsed
        self::assertSame('telemetry_unavailable', $scheduler->evaluateResume([], true, $now)['reason']);
        self::assertSame('thermal_hold', $scheduler->evaluateResume(
            ['thermal_celsius' => 82.0, 'gpu_utilization_pct' => 5.0, 'gpu_vram_free_mb' => 7500, 'gpu_vram_total_mb' => 8192],
            true,
            $now,
        )['reason']);
        self::assertSame('vram_occupied', $scheduler->evaluateResume(
            ['thermal_celsius' => 62.0, 'gpu_utilization_pct' => 5.0, 'gpu_vram_free_mb' => 2000, 'gpu_vram_total_mb' => 8192],
            true,
            $now,
        )['reason']);
        self::assertSame('resume_fah', $scheduler->evaluateResume(
            ['thermal_celsius' => 62.0, 'gpu_utilization_pct' => 5.0, 'gpu_vram_free_mb' => 7500, 'gpu_vram_total_mb' => 8192],
            true,
            $now,
        )['action']);

        // Thermal & stall alert deduplication + FahAlertPublisher + PrivacySanitizer
        $published = [];
        $publisher = new class ($published) implements MessagePublisherInterface {
            /** @param list<array{channel: string, content: string}> $published */
            public function __construct(private array &$published)
            {
            }

            public function publish(string $channelId, string $content): PromiseInterface
            {
                $this->published[] = ['channel' => $channelId, 'content' => $content];

                return resolve(null);
            }
        };

        $fakeIp = implode('.', ['198', '51', '100', '33']);
        $alertPub = new FahAlertPublisher($publisher, 'chan-fah-alerts', 300.0, static function () use (&$now): float {
            return $now;
        });

        $alerts1 = $scheduler->evaluateAlerts(
            ['thermal_celsius' => 91.0],
            ['paused' => false, 'folding' => true, 'units' => [['unit_id' => 'wu-1', 'state' => 'RUN', 'progress_pct' => 10.0, 'stalled' => true]]],
            $now,
        );
        self::assertCount(2, $alerts1);
        $alertsDup = $scheduler->evaluateAlerts(
            ['thermal_celsius' => 92.0],
            ['paused' => false, 'folding' => true, 'units' => [['unit_id' => 'wu-1', 'state' => 'RUN', 'progress_pct' => 10.0, 'stalled' => true]]],
            $now + 60.0,
        );
        self::assertCount(0, $alertsDup);

        $alerts1[0]['ip'] = $fakeIp;
        $alerts1[0]['note'] = "Overheat at C:\\Users\\alice\\fah from {$fakeIp}";
        $emittedCount = null;
        $alertPub->publishAlerts($alerts1, $now)->then(static function (int $c) use (&$emittedCount): void {
            $emittedCount = $c;
        });
        self::assertSame(2, $emittedCount);
        self::assertCount(2, $published);
        $allPub = $published[0]['content'] . "\n" . $published[1]['content'];
        self::assertStringNotContainsString($fakeIp, $allPub);
        self::assertStringNotContainsString('alice', $allPub);
        self::assertLessThanOrEqual(DiscordLogSink::MAX_CONTENT_LENGTH, strlen($published[0]['content']));

        // CommandCatalog rigmesh-fah cap check
        $fullSchema = CommandCatalog::desiredSchema(true, true, true);
        self::assertCount(3, $fullSchema);
        self::assertCount(25, $fullSchema[0]['options']);
        self::assertSame(CommandCatalog::FAH_ROOT_COMMAND, $fullSchema[2]['name']);
        self::assertCount(4, $fullSchema[2]['options']);
    }

    /**
     * Flow 3 + Flow 5 + M6 Umbrella Integration:
     * - FahCoordinatorService + Node::configureFahCoordinator()
     * - VirtualGpuPool + IcdBridgeServer submit_batch automatically pausing FAH before compute
     *   workload starts and resuming FAH after thermals & VRAM clear
     * - IPC ops (fah.status, fah.pause, fah.resume, fah.alerts) + scoped Network ops (Observe vs Control)
     * - Discord CommandRouter rigmesh-fah handlers + FahAlertPublisher + PrivacySanitizer
     * - bin/rigmesh verify-fah diagnostic JSON report with explicit provenance
     */
    public function testNodeFahCoordinatorVgpuLifecycleIpcNetworkDiscordAndCliVerify(): void
    {
        $loop = new StreamSelectLoop();
        $fakeIp = implode('.', ['203', '0', '113', '88']);
        $mockFah = $this->startMockBastetWsServer($loop, $fakeIp);
        $fahPort = $mockFah['port'];
        $fahState = $mockFah['state'];

        $pool = $this->makeComputePool();
        $vgpuToken = 'vgpu-node-token';
        $bridge = new IcdBridgeServer($pool, $vgpuToken, $loop);
        $bridgeAddr = $bridge->listen('127.0.0.1:0');

        $serverId = DeviceIdentity::generate();
        $observerId = DeviceIdentity::generate();
        $controllerId = DeviceIdentity::generate();

        $trust = new TrustStore();
        $trust->trust($observerId->publicKey, 'observer', [CapabilityScope::Observe]);
        $trust->trust($controllerId->publicKey, 'controller', [CapabilityScope::Observe, CapabilityScope::Control]);

        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::Observe, CapabilityScope::Control, CapabilityScope::NetObserve],
        );
        $gate = new AuthorizationGate(['owner-1'], [CapabilityScope::Observe, CapabilityScope::Control]);

        $node = new Node(
            doctor: new EnvDoctor([], OsEnvironment::Windows, Provenance::Simulated),
            hardware: new HardwareRegistry([new PhpCpuBackend(OsEnvironment::Windows, Provenance::Simulated)]),
            gate: $gate,
            loop: $loop,
            osEnv: OsEnvironment::Windows,
            provenance: Provenance::Simulated,
            identity: $serverId,
            trustStore: $trust,
            policy: $policy,
            vgpuPool: $pool,
        );

        $now = 5000.0;
        $telemetryState = [
            'thermal_celsius' => 62.0,
            'gpu_utilization_pct' => 10.0,
            'gpu_vram_free_mb' => 7500,
            'gpu_vram_total_mb' => 8192,
        ];
        $telemetry = new HostTelemetryCollector(
            osEnv: OsEnvironment::Windows,
            provenance: Provenance::Simulated,
            thermalReader: static function () use (&$telemetryState): array {
                return $telemetryState['thermal_celsius'] !== null
                    ? [(string) ((int) round($telemetryState['thermal_celsius'] * 1000.0))]
                    : [];
            },
            gpuProbe: static function () use (&$telemetryState): array {
                return [
                    'gpu_utilization_pct' => $telemetryState['gpu_utilization_pct'],
                    'gpu_vram_free_mb' => $telemetryState['gpu_vram_free_mb'],
                    'gpu_vram_total_mb' => $telemetryState['gpu_vram_total_mb'],
                ];
            },
        );

        $scheduler = new FahContentionScheduler(
            new FahSchedulerPolicy(
                resumeCooldownSeconds: 30.0,
                maxResumeThermalCelsius: 78.0,
                maxResumeGpuUtilPct: 20.0,
                minResumeFreeVramRatio: 0.75,
                allowResumeWhenTelemetryMissing: false,
                alertThermalCelsius: 88.0,
                stallTimeoutSeconds: 600.0,
                alertCooldownSeconds: 300.0,
            ),
            clock: static function () use (&$now): float {
                return $now;
            },
        );

        $published = [];
        $publisher = new class ($published) implements MessagePublisherInterface {
            /** @param list<array{channel: string, content: string}> $published */
            public function __construct(private array &$published)
            {
            }

            public function publish(string $channelId, string $content): PromiseInterface
            {
                $this->published[] = ['channel' => $channelId, 'content' => $content];

                return resolve(null);
            }
        };

        $fahClient = new FahBastetClient(
            uri: "ws://127.0.0.1:{$fahPort}/api/websocket",
            timeoutSeconds: 2.0,
            loop: $loop,
            provenance: Provenance::Simulated,
            osEnv: OsEnvironment::Windows,
        );

        $coordinator = new FahCoordinatorService(
            client: $fahClient,
            scheduler: $scheduler,
            telemetryCollector: $telemetry,
            alertPublisher: new FahAlertPublisher($publisher, 'chan-fah-e2e', 300.0, static function () use (&$now): float {
                return $now;
            }),
            osEnv: OsEnvironment::Windows,
            provenance: Provenance::Simulated,
            clock: static function () use (&$now): float {
                return $now;
            },
        );

        $node->configureFahCoordinator($coordinator);
        $statusSummary = $this->awaitPromise($loop, $node->status());
        self::assertTrue($statusSummary['fah_coordinator_attached'] ?? false);

        $ipcToken = 'node-fah-ipc-token';
        $ipcAddr = $node->startLocalIpcServer($ipcToken, '127.0.0.1:0');
        $netAddr = $node->startNetworkListener(static fn (Frame $f): Frame => new Frame(['error' => 'fallback']), '127.0.0.1:0');
        $codec = new FrameCodec();
        $connector = new Connector(['dns' => false, 'timeout' => 3.0], $loop);

        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'rig-server', [CapabilityScope::Observe, CapabilityScope::Control]);
        $obsClient = new TcpTransportClient($netAddr, $observerId, $clientTrust, 3.0, $loop);
        $ctlClient = new TcpTransportClient($netAddr, $controllerId, $clientTrust, 3.0, $loop);

        try {
            // 1. Trigger VirtualGpuPool workload via IcdBridgeServer submit_batch -> auto-pauses FAH before close_session
            $timer = $loop->addTimer(5.0, static fn () => $loop->stop());
            $batchReply = null;
            $closeReply = null;
            $connector->connect($bridgeAddr)->then(static function (ConnectionInterface $conn) use ($codec, $vgpuToken, $loop, $timer, &$batchReply, &$closeReply, $fahState): void {
                $buf = '';
                $replies = [];
                $conn->on('data', static function (string $chunk) use ($conn, $codec, $vgpuToken, $loop, $timer, &$buf, &$replies, &$batchReply, &$closeReply, $fahState): void {
                    $buf .= $chunk;
                    foreach ($codec->drain($buf) as $f) {
                        $replies[] = $f;
                    }
                    if (count($replies) === 2 && $batchReply === null) {
                        $batchReply = $replies[1];
                        if ($fahState->paused) {
                            $conn->write($codec->encode(new Frame(['op' => 'close_session', 'token' => $vgpuToken, 'session_id' => 'vgpu-fah-1'])));
                        } else {
                            $fahState->onStateChange[] = static function (bool $paused) use ($conn, $codec, $vgpuToken): void {
                                if ($paused) {
                                    $conn->write($codec->encode(new Frame(['op' => 'close_session', 'token' => $vgpuToken, 'session_id' => 'vgpu-fah-1'])));
                                }
                            };
                        }
                    } elseif (count($replies) >= 3) {
                        $closeReply = $replies[2];
                        $loop->cancelTimer($timer);
                        $conn->close();
                        $loop->stop();
                    }
                });
                $conn->write($codec->encode(new Frame(['op' => 'open_session', 'token' => $vgpuToken, 'session_id' => 'vgpu-fah-1', 'application_id' => 'openmm-job'])));
                $conn->write($codec->encode(new Frame([
                    'op' => 'submit_batch',
                    'token' => $vgpuToken,
                    'session_id' => 'vgpu-fah-1',
                    'queue_id' => 'q0',
                    'proxy_api' => 'opencl',
                    'commands' => [
                        ['op' => 'allocate_buffer', 'handle_id' => 'buf', 'kind' => 'buffer', 'size' => 8],
                        ['op' => 'write_buffer', 'handle_id' => 'buf', 'offset' => 0, 'size' => 8, 'payload_offset' => 0, 'payload_len' => 8],
                        ['op' => 'ndrange_kernel', 'kernel_id' => 'add100', 'handle_id' => 'buf', 'global_work_size' => [2, 1, 1]],
                        ['op' => 'read_buffer', 'handle_id' => 'buf', 'offset' => 0, 'size' => 8],
                    ],
                ], pack('V2', 30, 40))));
            });
            $loop->run();
            $loop->cancelTimer($timer);

            self::assertNotNull($batchReply);
            self::assertTrue($batchReply->header['ok']);
            self::assertSame([1 => 130, 2 => 140], unpack('V2', $batchReply->payload));
            self::assertNotNull($closeReply);
            self::assertTrue($closeReply->header['ok']);
            self::assertTrue($fahState->paused, 'VirtualGpuPool workload lifecycle must automatically pause FAH.');

            // 2. While thermal is elevated (> 78C) and cooldown elapsed, tick() keeps FAH paused (thermal_hold) & emits thermal alert (>= 88C)
            $now = 5040.0;
            $telemetryState['thermal_celsius'] = 90.5;
            $tickHot = $this->awaitPromise($loop, $coordinator->tick());
            self::assertTrue($fahState->paused);
            self::assertSame('hold', $tickHot['action']);
            self::assertSame('thermal_hold', $tickHot['reason']);
            self::assertNotEmpty($published);
            self::assertStringContainsString('fah.alert.thermal', $published[0]['content']);

            // 3. Cool down & free VRAM -> tick() resumes FAH automatically
            $telemetryState['thermal_celsius'] = 60.0;
            $telemetryState['gpu_utilization_pct'] = 5.0;
            $telemetryState['gpu_vram_free_mb'] = 7800;
            $tickCool = $this->awaitPromise($loop, $coordinator->tick());
            self::assertSame('resume_fah', $tickCool['action']);
            self::assertFalse($fahState->paused, 'FAH must resume automatically once cooldown, thermals, and VRAM clear.');

            // 4. IPC ops: fah.status, fah.pause, fah.resume, fah.alerts
            $ipcStatus = $this->sendRm01($loop, $ipcAddr, new Frame(['op' => 'fah.status', 'token' => $ipcToken]));
            self::assertTrue($ipcStatus->header['ok']);
            self::assertStringNotContainsString($fakeIp, (string) json_encode($ipcStatus->header));

            $ipcPause = $this->sendRm01($loop, $ipcAddr, new Frame(['op' => 'fah.pause', 'token' => $ipcToken, 'group' => 'gpu0']));
            self::assertTrue($ipcPause->header['ok']);
            self::assertTrue($fahState->paused);

            $ipcResume = $this->sendRm01($loop, $ipcAddr, new Frame(['op' => 'fah.resume', 'token' => $ipcToken, 'group' => 'gpu0']));
            self::assertTrue($ipcResume->header['ok']);
            self::assertFalse($fahState->paused);

            $ipcAlerts = $this->sendRm01($loop, $ipcAddr, new Frame(['op' => 'fah.alerts', 'token' => $ipcToken]));
            self::assertTrue($ipcAlerts->header['ok']);
            self::assertGreaterThanOrEqual(1, $ipcAlerts->header['count'] ?? 0);

            // 5. Scoped Network ops: Observe succeeds on fah.status/fah.alerts, denied on fah.pause/fah.resume; Control succeeds
            $netStatus = $this->awaitPromise($loop, $obsClient->sendFrame(new Frame(['op' => 'fah.status'])));
            self::assertTrue($netStatus->header['ok']);
            $netAlerts = $this->awaitPromise($loop, $obsClient->sendFrame(new Frame(['op' => 'fah.alerts'])));
            self::assertTrue($netAlerts->header['ok']);

            $deniedNetPause = null;
            try {
                $this->awaitPromise($loop, $obsClient->sendFrame(new Frame(['op' => 'fah.pause'])));
            } catch (Throwable $e) {
                $deniedNetPause = $e->getMessage();
            }
            self::assertNotNull($deniedNetPause);
            self::assertStringContainsString("not granted scope 'control'", $deniedNetPause);

            $netPause = $this->awaitPromise($loop, $ctlClient->sendFrame(new Frame(['op' => 'fah.pause', 'group' => 'gpu0'])));
            self::assertTrue($netPause->header['ok']);
            self::assertTrue($fahState->paused);
            $netResume = $this->awaitPromise($loop, $ctlClient->sendFrame(new Frame(['op' => 'fah.resume', 'group' => 'gpu0'])));
            self::assertTrue($netResume->header['ok']);
            self::assertFalse($fahState->paused);

            // 6. Discord CommandRouter handlers (rigmesh-fah)
            $dStatus = $this->awaitPromise($loop, $node->commands->dispatch('owner-1', 'fah-status'));
            self::assertTrue($dStatus['ok']);
            self::assertStringNotContainsString($fakeIp, (string) json_encode($dStatus));

            $dPause = $this->awaitPromise($loop, $node->commands->dispatch('owner-1', 'fah-pause', ['group' => 'gpu0']));
            self::assertTrue($dPause['ok']);
            self::assertTrue($fahState->paused);

            $dResume = $this->awaitPromise($loop, $node->commands->dispatch('owner-1', 'fah-resume', ['group' => 'gpu0']));
            self::assertTrue($dResume['ok']);
            self::assertFalse($fahState->paused);

            $dAlerts = $this->awaitPromise($loop, $node->commands->dispatch('owner-1', 'fah-alerts'));
            self::assertTrue($dAlerts['ok']);
        } finally {
            $obsClient->close();
            $ctlClient->close();
            $bridge->close();
            $node->stop();
            $mockFah['server']->close();
        }

        // 7. bin/rigmesh verify-fah diagnostic command + non-loopback rejection
        $bin = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'bin' . DIRECTORY_SEPARATOR . 'rigmesh';
        $runVerify = static function (array $args) use ($bin): array {
            $pipes = [];
            $proc = proc_open(
                [PHP_BINARY, $bin, 'verify-fah', ...$args],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                $pipes,
                dirname(__DIR__),
                null,
                ['bypass_shell' => true],
            );
            self::assertIsResource($proc);
            fclose($pipes[0]);
            $stdout = (string) stream_get_contents($pipes[1]);
            $stderr = (string) stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);

            return ['code' => proc_close($proc), 'stdout' => $stdout, 'stderr' => $stderr];
        };

        $okVerify = $runVerify(['--steps=16', '--batch-depth=8']);
        self::assertSame(0, $okVerify['code'], "bin/rigmesh verify-fah failed: {$okVerify['stderr']}");
        $report = json_decode($okVerify['stdout'], true);
        self::assertIsArray($report);
        self::assertSame('rigmesh.fah.verify.v1', $report['schema'] ?? null);
        self::assertTrue($report['ok'] ?? false);
        self::assertContains($report['provenance'] ?? null, [Provenance::Measured->value, Provenance::Simulated->value, Provenance::Untested->value]);
        self::assertArrayHasKey('offline_e2e', $report);

        // --probe-only against an unreachable closed loopback port must report provenance: untested
        $ephemeralLoop = new StreamSelectLoop();
        $closedProbeSock = new SocketServer('127.0.0.1:0', [], $ephemeralLoop);
        $closedPort = (int) parse_url((string) $closedProbeSock->getAddress(), PHP_URL_PORT);
        $closedProbeSock->close();

        $probeOnly = $runVerify(['--probe-only', "--ws-uri=ws://127.0.0.1:{$closedPort}/api/websocket", '--timeout=0.3']);
        self::assertSame(0, $probeOnly['code'], "bin/rigmesh verify-fah --probe-only failed: {$probeOnly['stderr']}");
        $probeReport = json_decode($probeOnly['stdout'], true);
        self::assertIsArray($probeReport);
        self::assertSame('rigmesh.fah.verify.v1', $probeReport['schema'] ?? null);
        self::assertTrue($probeReport['ok'] ?? false);
        self::assertSame(Provenance::Untested->value, $probeReport['provenance'] ?? null);
        self::assertFalse($probeReport['live_fah_connected'] ?? true);
        self::assertSame(Provenance::Untested->value, $probeReport['live_fah_provenance'] ?? null);

        $badUriVerify = $runVerify(['--ws-uri=ws://192.168.1.50:7396/api/websocket']);
        self::assertNotSame(0, $badUriVerify['code']);
    }

    /**
     * Gate 2 Regressions:
     * - Pipelined fast-workload onComputeWorkloadStarting('w-fast') + onComputeWorkloadFinished('w-fast')
     *   before status() resolves must not wedge FAH paused.
     * - Concurrent tick() + onComputeWorkloadStarting('w1') race must hold rather than resume FAH.
     * - IcdBridgeServer abrupt TCP disconnect after open_session + failing submit_batch must emit
     *   'finish' on VirtualGpuPool and allow FahCoordinatorService::tick() to resume FAH cleanly.
     */
    public function testPipelinedFastWorkloadTickRaceAndAbruptBridgeDisconnect(): void
    {
        $loop = new StreamSelectLoop();
        $fakeIp = implode('.', ['203', '0', '113', '91']);
        $mockFah = $this->startMockBastetWsServer($loop, $fakeIp);
        $fahPort = $mockFah['port'];
        $fahState = $mockFah['state'];

        $now = 6000.0;
        $telemetryState = [
            'thermal_celsius' => 58.0,
            'gpu_utilization_pct' => 5.0,
            'gpu_vram_free_mb' => 7600,
            'gpu_vram_total_mb' => 8192,
        ];
        $telemetry = new HostTelemetryCollector(
            osEnv: OsEnvironment::Windows,
            provenance: Provenance::Simulated,
            thermalReader: static fn (): array => [(string) ((int) round($telemetryState['thermal_celsius'] * 1000.0))],
            gpuProbe: static fn (): array => $telemetryState,
        );
        $scheduler = new FahContentionScheduler(
            new FahSchedulerPolicy(resumeCooldownSeconds: 30.0),
            clock: static function () use (&$now): float {
                return $now;
            },
        );
        $fahClient = new FahBastetClient(
            uri: "ws://127.0.0.1:{$fahPort}/api/websocket",
            timeoutSeconds: 2.0,
            loop: $loop,
            provenance: Provenance::Simulated,
            osEnv: OsEnvironment::Windows,
        );
        $coordinator = new FahCoordinatorService(
            client: $fahClient,
            scheduler: $scheduler,
            telemetryCollector: $telemetry,
            osEnv: OsEnvironment::Windows,
            provenance: Provenance::Simulated,
            clock: static function () use (&$now): float {
                return $now;
            },
        );

        $pool = $this->makeComputePool();
        $lifecycle = [];
        $pool->onWorkloadLifecycle(static function (string $ev, string $sid, string $app) use (&$lifecycle): void {
            $lifecycle[] = "{$ev}:{$sid}:{$app}";
        });
        $vgpuToken = 'abrupt-bridge-token';
        $bridge = new IcdBridgeServer($pool, $vgpuToken, $loop);
        $bridgeAddr = $bridge->listen('127.0.0.1:0');

        $node = new Node(
            doctor: new EnvDoctor([], OsEnvironment::Windows, Provenance::Simulated),
            hardware: new HardwareRegistry([new PhpCpuBackend(OsEnvironment::Windows, Provenance::Simulated)]),
            loop: $loop,
            osEnv: OsEnvironment::Windows,
            provenance: Provenance::Simulated,
            policy: SharePolicy::localOnly(),
            vgpuPool: $pool,
        );
        $node->configureFahCoordinator($coordinator);

        try {
            // 1. Pipelined fast-workload: start + finish called back-to-back before status() resolves
            $pFastStart = $coordinator->onComputeWorkloadStarting('w-fast');
            $pFastFinish = $coordinator->onComputeWorkloadFinished('w-fast');

            $fastStartRes = null;
            $fastFinishRes = null;
            $pending = 2;
            $timer = $loop->addTimer(3.0, static fn () => $loop->stop());
            $onDone = static function () use (&$pending, $loop, $timer): void {
                $pending--;
                if ($pending === 0) {
                    $loop->cancelTimer($timer);
                    $loop->stop();
                }
            };
            $pFastStart->then(static function (array $r) use (&$fastStartRes, $onDone): void {
                $fastStartRes = $r;
                $onDone();
            });
            $pFastFinish->then(static function (array $r) use (&$fastFinishRes, $onDone): void {
                $fastFinishRes = $r;
                $onDone();
            });
            $loop->run();

            self::assertIsArray($fastStartRes);
            self::assertSame('noop', $fastStartRes['action']);
            self::assertSame('workload_already_finished', $fastStartRes['reason']);
            self::assertIsArray($fastFinishRes);
            self::assertSame('w-fast', $fastFinishRes['workload_id']);
            self::assertFalse($fahState->paused, 'Fast pipelined workload must never wedge FAH paused.');
            self::assertSame([], $scheduler->activeWorkloadIds());
            self::assertFalse($scheduler->isPausedByRigmesh());

            // 2. Concurrent tick() + onComputeWorkloadStarting('w1') race: tick() must hold, never resume FAH
            $this->awaitPromise($loop, $coordinator->onComputeWorkloadStarting('w0'));
            self::assertTrue($fahState->paused);
            $this->awaitPromise($loop, $coordinator->onComputeWorkloadFinished('w0'));
            $now = 6060.0; // cooldown elapsed, thermals/VRAM clear — tick() would resume if uncontested

            $pTick = $coordinator->tick();
            $pStartW1 = $coordinator->onComputeWorkloadStarting('w1');
            $tickRes = null;
            $startW1Res = null;
            $pendingRace = 2;
            $raceTimer = $loop->addTimer(3.0, static fn () => $loop->stop());
            $onRaceDone = static function () use (&$pendingRace, $loop, $raceTimer): void {
                $pendingRace--;
                if ($pendingRace === 0) {
                    $loop->cancelTimer($raceTimer);
                    $loop->stop();
                }
            };
            $pTick->then(static function (array $r) use (&$tickRes, $onRaceDone): void {
                $tickRes = $r;
                $onRaceDone();
            });
            $pStartW1->then(static function (array $r) use (&$startW1Res, $onRaceDone): void {
                $startW1Res = $r;
                $onRaceDone();
            });
            $loop->run();

            self::assertIsArray($tickRes);
            self::assertSame('hold', $tickRes['action']);
            self::assertSame('workload_active', $tickRes['reason']);
            self::assertIsArray($startW1Res);
            self::assertTrue($fahState->paused, 'Concurrent tick() must not resume FAH while w1 is starting/active.');

            $this->awaitPromise($loop, $coordinator->onComputeWorkloadFinished('w1'));
            $now = 6120.0;
            $resumeAfterW1 = $this->awaitPromise($loop, $coordinator->tick());
            self::assertSame('resume_fah', $resumeAfterW1['action']);
            self::assertFalse($fahState->paused);

            // 3. IcdBridgeServer abrupt TCP disconnect after open_session + failing submit_batch
            $codec = new FrameCodec();
            $connector = new Connector(['dns' => false, 'timeout' => 3.0], $loop);
            $abruptReply = null;
            $abruptTimer = $loop->addTimer(4.0, static fn () => $loop->stop());
            $fahState->onStateChange = [];

            $connector->connect($bridgeAddr)->then(static function (ConnectionInterface $conn) use ($codec, $vgpuToken, $loop, $abruptTimer, &$abruptReply, $fahState): void {
                $buf = '';
                $replies = [];
                $closedOnce = false;
                $maybeAbruptClose = static function () use ($conn, &$replies, $fahState, &$closedOnce, $loop, $abruptTimer): void {
                    if ($closedOnce || count($replies) < 2 || !$fahState->paused) {
                        return;
                    }
                    $closedOnce = true;
                    $conn->close(); // Abrupt disconnect WITHOUT close_session!
                    $loop->addTimer(0.05, static function () use ($loop, $abruptTimer): void {
                        $loop->cancelTimer($abruptTimer);
                        $loop->stop();
                    });
                };

                $fahState->onStateChange[] = static function (bool $paused) use ($maybeAbruptClose): void {
                    if ($paused) {
                        $maybeAbruptClose();
                    }
                };

                $conn->on('data', static function (string $chunk) use ($codec, &$buf, &$replies, &$abruptReply, $maybeAbruptClose): void {
                    $buf .= $chunk;
                    foreach ($codec->drain($buf) as $f) {
                        $replies[] = $f;
                    }
                    if (count($replies) >= 2 && $abruptReply === null) {
                        $abruptReply = $replies[1];
                        $maybeAbruptClose();
                    }
                });

                $conn->write($codec->encode(new Frame(['op' => 'open_session', 'token' => $vgpuToken, 'session_id' => 'abrupt-sess', 'application_id' => 'fah-crash'])));
                $conn->write($codec->encode(new Frame([
                    'op' => 'submit_batch',
                    'token' => $vgpuToken,
                    'session_id' => 'abrupt-sess',
                    'queue_id' => 'q-crash',
                    'proxy_api' => 'opencl',
                    'commands' => [
                        ['op' => 'ndrange_kernel', 'kernel_id' => 'fail'],
                    ],
                ])));
            });
            $loop->run();

            self::assertNotNull($abruptReply);
            self::assertFalse($abruptReply->header['ok']);
            self::assertSame(0, $abruptReply->header['failed_index'] ?? null);
            self::assertContains('finish:abrupt-sess:fah-crash', $lifecycle, 'Abrupt TCP disconnect must still emit finish lifecycle event.');

            $now = 6200.0; // cooldown elapsed, thermals/VRAM clear
            $resumedAfterAbrupt = $this->awaitPromise($loop, $coordinator->tick());
            self::assertSame('resume_fah', $resumedAfterAbrupt['action']);
            self::assertFalse($fahState->paused, 'FahCoordinatorService::tick() must resume FAH cleanly after abrupt IcdBridgeServer disconnect.');
        } finally {
            $bridge->close();
            $node->stop();
            $mockFah['server']->close();
        }
    }

    private function makeComputePool(): VirtualGpuPool
    {
        return new VirtualGpuPool(
            poolId: 'pool-e2e',
            displayName: 'Rigmesh Virtual Pooled GPU',
            members: [
                new PoolMember(
                    backendKey: 'local:dgpu.0',
                    device: new DeviceInfo('dgpu.0', DeviceKind::Dgpu, 'Local dGPU', 'opencl', 'Generic', null, 8_589_934_592, Provenance::Simulated, OsEnvironment::Windows),
                    peerId: null,
                    healthy: true,
                    weight: 2.0,
                    isLocal: true,
                ),
            ],
            osEnv: OsEnvironment::Windows,
            provenance: Provenance::Simulated,
        );
    }

    /**
     * @return array{server: SocketServer, port: int, state: object{paused: bool, commands: list<array<string, mixed>>, connections: int, onStateChange: list<callable(bool): void>}}
     */
    private function startMockBastetWsServer(StreamSelectLoop $loop, string $fakeIp): array
    {
        $state = new class {
            public bool $paused = false;
            /** @var list<array<string, mixed>> */
            public array $commands = [];
            public int $connections = 0;
            /** @var list<callable(bool): void> */
            public array $onStateChange = [];
        };

        $server = new SocketServer('127.0.0.1:0', [], $loop);
        $server->on('connection', static function (ConnectionInterface $conn) use ($state, $fakeIp): void {
            $state->connections++;
            $buf = '';
            $upgraded = false;

            $conn->on('data', static function (string $chunk) use ($conn, &$buf, &$upgraded, $state, $fakeIp): void {
                $buf .= $chunk;
                if (!$upgraded) {
                    $pos = strpos($buf, "\r\n\r\n");
                    if ($pos === false) {
                        return;
                    }
                    $headersRaw = substr($buf, 0, $pos);
                    $buf = substr($buf, $pos + 4);
                    $upgraded = true;

                    if (preg_match('/^Sec-WebSocket-Key:\s*([^\r\n]+)/mi', $headersRaw, $m) !== 1) {
                        $conn->end("HTTP/1.1 400 Bad Request\r\n\r\n");

                        return;
                    }
                    $accept = base64_encode(sha1(trim($m[1]) . self::WS_GUID, true));
                    $conn->write(
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        . "Upgrade: websocket\r\n"
                        . "Connection: Upgrade\r\n"
                        . "Sec-WebSocket-Accept: {$accept}\r\n\r\n"
                    );

                    $snapshotJson = json_encode([
                        'info' => [
                            'version' => '8.4.9',
                            'user' => 'secret_user_name',
                            'passkey' => 'deadbeefcafebabe1234567890abcdef',
                            'team_token' => 'team-secret-token',
                            'mach_name' => 'workstation-alpha',
                            'home_dir' => 'C:\\Users\\alice\\AppData\\Roaming\\FAHClient',
                            'ip' => $fakeIp,
                        ],
                        'groups' => [
                            '' => ['paused' => $state->paused],
                        ],
                        'units' => [
                            [
                                'id' => 'wu-101',
                                'assignment' => ['project' => 18456],
                                'state' => $state->paused ? 'PAUSE' : 'RUN',
                                'ppd' => $state->paused ? 0.0 : 1450000.5,
                                'progress' => 0.425,
                                'eta' => '1h 15m 30s',
                            ],
                        ],
                    ], JSON_THROW_ON_ERROR);
                    $conn->write(self::encodeServerWsFrame(0x1, $snapshotJson, true));
                }

                foreach (self::decodeClientWsFrames($buf) as $frame) {
                    if ($frame['opcode'] === 0x8) {
                        $conn->end(self::encodeServerWsFrame(0x8, pack('n', 1000), true));
                    } elseif ($frame['opcode'] === 0x9) {
                        $conn->write(self::encodeServerWsFrame(0xA, $frame['payload'], true));
                    } elseif ($frame['opcode'] === 0x1) {
                        $cmd = json_decode($frame['payload'], true);
                        if (is_array($cmd)) {
                            $state->commands[] = $cmd;
                            if (($cmd['cmd'] ?? '') === 'state') {
                                $state->paused = ($cmd['state'] ?? '') === 'pause';
                                $delta = json_encode([
                                    ['groups', '', 'paused', $state->paused],
                                    ['units', 0, 'state', $state->paused ? 'PAUSE' : 'RUN'],
                                    ['units', 0, 'ppd', $state->paused ? 0.0 : 1450000.5],
                                ], JSON_THROW_ON_ERROR);
                                $conn->write(self::encodeServerWsFrame(0x1, $delta, true));
                                foreach ($state->onStateChange as $cb) {
                                    $cb($state->paused);
                                }
                            }
                        }
                    }
                }
            });
        });

        $port = (int) parse_url((string) $server->getAddress(), PHP_URL_PORT);

        return ['server' => $server, 'port' => $port, 'state' => $state];
    }

    private function attemptTunnelOpen(
        StreamSelectLoop $loop,
        DeviceIdentity $clientId,
        TrustStore $clientTrust,
        string $serverAddr,
        int $port,
        string $routeId,
    ): ?string {
        $client = new MultiplexedTunnelClient(
            identity: $clientId,
            trustStore: $clientTrust,
            candidates: [new PathCandidate(NetworkPathKind::DirectLanTcp, $serverAddr)],
            profile: TrafficProfile::PublicWifi,
            loop: $loop,
            handshakeTimeoutSeconds: 2.0,
            openStreamTimeoutSeconds: 2.0,
        );

        $err = null;
        $timer = $loop->addTimer(3.0, static fn () => $loop->stop());
        $client->openRouteStream(NetworkRouteKind::Loopback, '127.0.0.1', $port, $routeId)->then(
            static function () use ($loop): void {
                $loop->stop();
            },
            static function (Throwable $e) use (&$err, $loop): void {
                $err = $e->getMessage();
                $loop->stop();
            },
        );
        $loop->run();
        $loop->cancelTimer($timer);
        $client->close();

        return $err;
    }

    private function sendRm01(StreamSelectLoop $loop, string $addr, Frame $frame): Frame
    {
        $codec = new FrameCodec();
        $connector = new Connector(['dns' => false, 'timeout' => 3.0], $loop);
        $reply = null;
        $err = null;
        $timer = $loop->addTimer(3.0, static fn () => $loop->stop());

        $connector->connect($addr)->then(
            static function (ConnectionInterface $conn) use ($codec, $frame, $loop, &$reply): void {
                $buf = '';
                $conn->on('data', static function (string $chunk) use ($conn, $codec, $loop, &$buf, &$reply): void {
                    $buf .= $chunk;
                    $frames = $codec->drain($buf);
                    if ($frames !== []) {
                        $reply = $frames[0];
                        $conn->close();
                        $loop->stop();
                    }
                });
                $conn->write($codec->encode($frame));
            },
            static function (Throwable $e) use (&$err, $loop): void {
                $err = $e;
                $loop->stop();
            },
        );

        $loop->run();
        $loop->cancelTimer($timer);
        if ($err !== null) {
            throw $err;
        }
        self::assertInstanceOf(Frame::class, $reply);

        return $reply;
    }

    private function awaitPromise(StreamSelectLoop $loop, PromiseInterface $promise, float $timeoutSeconds = 3.0): mixed
    {
        $resolved = null;
        $rejected = null;
        $done = false;
        $timer = $loop->addTimer($timeoutSeconds, static fn () => $loop->stop());

        $promise->then(
            static function (mixed $v) use (&$resolved, &$done, $loop): void {
                $resolved = $v;
                $done = true;
                $loop->stop();
            },
            static function (Throwable $e) use (&$rejected, &$done, $loop): void {
                $rejected = $e;
                $done = true;
                $loop->stop();
            },
        );

        if (!$done) {
            $loop->run();
        }
        $loop->cancelTimer($timer);

        if ($rejected !== null) {
            throw $rejected;
        }
        self::assertTrue($done, 'Promise timed out.');

        return $resolved;
    }

    private static function encodeServerWsFrame(int $opcode, string $payload = '', bool $fin = true): string
    {
        $len = strlen($payload);
        $b0 = ($fin ? 0x80 : 0x00) | ($opcode & 0x0F);
        $header = chr($b0);
        if ($len <= 125) {
            $header .= chr($len);
        } elseif ($len <= 65535) {
            $header .= chr(126) . pack('n', $len);
        } else {
            $header .= chr(127) . pack('J', $len);
        }

        return $header . $payload;
    }

    /**
     * @return list<array{fin: bool, opcode: int, masked: bool, payload: string}>
     */
    private static function decodeClientWsFrames(string &$buf): array
    {
        $frames = [];
        while (strlen($buf) >= 2) {
            $b0 = ord($buf[0]);
            $b1 = ord($buf[1]);
            $fin = ($b0 & 0x80) !== 0;
            $opcode = $b0 & 0x0F;
            $masked = ($b1 & 0x80) !== 0;
            $len7 = $b1 & 0x7F;
            $offset = 2;

            if ($len7 === 126) {
                if (strlen($buf) < $offset + 2) {
                    break;
                }
                /** @var array{1: int} $u */
                $u = unpack('n', substr($buf, $offset, 2));
                $len = $u[1];
                $offset += 2;
            } elseif ($len7 === 127) {
                if (strlen($buf) < $offset + 8) {
                    break;
                }
                /** @var array{1: int} $u */
                $u = unpack('J', substr($buf, $offset, 8));
                $len = $u[1];
                $offset += 8;
            } else {
                $len = $len7;
            }

            $maskKey = null;
            if ($masked) {
                if (strlen($buf) < $offset + 4) {
                    break;
                }
                $maskKey = substr($buf, $offset, 4);
                $offset += 4;
            }

            if (strlen($buf) < $offset + $len) {
                break;
            }

            $payload = $len === 0 ? '' : substr($buf, $offset, $len);
            $buf = substr($buf, $offset + $len);

            if ($maskKey !== null && $len > 0) {
                $payload ^= substr(str_repeat($maskKey, intdiv($len, 4) + 1), 0, $len);
            }

            $frames[] = [
                'fin' => $fin,
                'opcode' => $opcode,
                'masked' => $masked,
                'payload' => $payload,
            ];
        }

        return $frames;
    }
}
