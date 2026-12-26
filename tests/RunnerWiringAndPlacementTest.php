<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use React\Promise\PromiseInterface;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Build\Cache\BuildArtifactCache;
use Valgorithms\Rigmesh\Build\Job\BuildJobRunner;
use Valgorithms\Rigmesh\Build\Policy\BuildPolicy;
use Valgorithms\Rigmesh\Env\EnvDoctor;
use Valgorithms\Rigmesh\Env\PhpVersionPolicy;
use Valgorithms\Rigmesh\Env\Toolchain\PhpToolchainProvider;
use Valgorithms\Rigmesh\Hardware\Backend\PhpCpuBackend;
use Valgorithms\Rigmesh\Hardware\HardwareRegistry;
use Valgorithms\Rigmesh\Jobs\JobDispatcher;
use Valgorithms\Rigmesh\Jobs\JobExecutionContext;
use Valgorithms\Rigmesh\Jobs\JobManager;
use Valgorithms\Rigmesh\Jobs\RemoteJobForwarderInterface;
use Valgorithms\Rigmesh\Jobs\RunnerRegistry;
use Valgorithms\Rigmesh\Mcp\RigmeshMcpServer;
use Valgorithms\Rigmesh\Ml\Job\MlJobRunner;
use Valgorithms\Rigmesh\Ml\Model\ModelDescriptor;
use Valgorithms\Rigmesh\Ml\Model\ModelFormat;
use Valgorithms\Rigmesh\Ml\Model\ModelRegistry;
use Valgorithms\Rigmesh\Ml\Policy\MlPolicy;
use Valgorithms\Rigmesh\Node;
use Valgorithms\Rigmesh\Placement\CandidateMetrics;
use Valgorithms\Rigmesh\PlacementAwareJobRouter;
use Valgorithms\Rigmesh\Protocol\Dto\DeviceInfo;
use Valgorithms\Rigmesh\Protocol\Dto\NodeCapabilityProfile;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\DeviceKind;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Enum\VerdictKind;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Transport\LinkInfo;
use Valgorithms\Rigmesh\Transport\TransportInterface;
use Valgorithms\Rigmesh\Video\Job\VideoJobRunner;
use Valgorithms\Rigmesh\Video\Policy\VideoPolicy;

use function React\Promise\reject;
use function React\Promise\resolve;

final class RunnerWiringAndPlacementTest extends TestCase
{
    /** @var list<string> */
    private array $tempDirs = [];

    protected function tearDown(): void
    {
        foreach ($this->tempDirs as $dir) {
            $this->removeDir($dir);
        }
        $this->tempDirs = [];
    }

    public function testDefaultClosedNodeHasNoDomainRunnersAttached(): void
    {
        $loop = new StreamSelectLoop();
        $node = $this->makeNode($loop, DeviceIdentity::generate(), new TrustStore(), SharePolicy::localOnly());

        $status = $this->awaitPromise($node->status());
        self::assertFalse($status['video_runner_attached']);
        self::assertFalse($status['ml_runner_attached']);
        self::assertFalse($status['build_runner_attached']);
        self::assertSame([], $status['registered_job_workloads']);
    }

    public function testOptInRunnerConfigurationRegistersWorkloadsAndFeatures(): void
    {
        $loop = new StreamSelectLoop();
        $wsRoot = $this->makeTempDir('ws');
        $cacheDir = $this->makeTempDir('cache');
        $mediaDir = $this->makeTempDir('media');
        $modelDir = $this->makeTempDir('models');

        $node = $this->makeNode($loop, DeviceIdentity::generate(), new TrustStore(), SharePolicy::localOnly());
        $node->configureVideoRunner(VideoPolicy::jailed($mediaDir, allowForensicAnalysis: true));
        $node->configureMlRunner(new ModelRegistry(), MlPolicy::jailed($modelDir));
        $node->configureBuildRunner(
            new BuildArtifactCache($cacheDir),
            BuildPolicy::jailed($wsRoot, $cacheDir, ['generic', 'byond']),
        );

        $status = $this->awaitPromise($node->status());
        self::assertTrue($status['video_runner_attached']);
        self::assertTrue($status['ml_runner_attached']);
        self::assertTrue($status['build_runner_attached']);

        $workloads = $status['registered_job_workloads'];
        foreach (VideoJobRunner::WORKLOADS as $wid) {
            self::assertContains($wid, $workloads);
        }
        foreach (MlJobRunner::WORKLOADS as $wid) {
            self::assertContains($wid, $workloads);
        }
        foreach (BuildJobRunner::WORKLOADS as $wid) {
            self::assertContains($wid, $workloads);
        }

        $profile = $this->awaitPromise($node->localCapabilityProfile());
        $features = $profile->allFeatures();
        self::assertContains('runner:video', $features);
        self::assertContains('runner:video:forensic', $features);
        self::assertContains('runner:ml', $features);
        self::assertContains('runner:build', $features);
        self::assertContains('toolchain:generic', $features);
        self::assertContains('toolchain:byond', $features);
        self::assertNotContains('toolchain:cmake', $features);
    }

    public function testInboundRemoteJobSubmitEnforcesDomainRemotePolicies(): void
    {
        $loop = new StreamSelectLoop();
        $localId = DeviceIdentity::generate();
        $remoteId = DeviceIdentity::generate();
        $trust = new TrustStore();
        $scopes = [CapabilityScope::Observe, CapabilityScope::Compute, CapabilityScope::Control];
        $trust->trust($remoteId->publicKey, 'peer-remote', $scopes);
        $policy = new SharePolicy(networkEnabled: true, enabledScopes: $scopes);

        $mediaDir = $this->makeTempDir('media');
        $modelDir = $this->makeTempDir('models');
        $wsRoot = $this->makeTempDir('ws');
        $cacheDir = $this->makeTempDir('cache');

        // Default-closed: allowRemote* all false.
        $nodeClosed = $this->makeNode($loop, $localId, $trust, $policy);
        $nodeClosed->configureVideoRunner(new VideoPolicy(allowedRootDir: $mediaDir, allowRemoteProcessing: false));
        $nodeClosed->configureMlRunner(new ModelRegistry(), new MlPolicy(modelRootDir: $modelDir, allowRemoteInference: false));
        $nodeClosed->configureBuildRunner(new BuildArtifactCache($cacheDir), new BuildPolicy(workspaceRootDir: $wsRoot, cacheRootDir: $cacheDir, allowRemoteBuild: false));

        foreach (['video.probe', 'ml.models.list', 'build.cache.list'] as $wid) {
            $denied = false;
            try {
                $nodeClosed->submitJob($wid, [], submittedByPeer: $remoteId->peerId);
            } catch (RuntimeException) {
                $denied = true;
            }
            self::assertTrue($denied, "Expected remote {$wid} submission to be denied by default policy.");
        }

        // Explicitly enabled: allowRemote* all true.
        $nodeOpen = $this->makeNode($loop, $localId, $trust, $policy);
        $nodeOpen->configureVideoRunner(new VideoPolicy(allowedRootDir: $mediaDir, allowRemoteProcessing: true));
        $nodeOpen->configureMlRunner(new ModelRegistry(), new MlPolicy(modelRootDir: $modelDir, allowRemoteInference: true));
        $nodeOpen->configureBuildRunner(new BuildArtifactCache($cacheDir), new BuildPolicy(workspaceRootDir: $wsRoot, cacheRootDir: $cacheDir, allowRemoteBuild: true));

        foreach (['video.chunk_plan', 'ml.models.list', 'build.cache.list'] as $wid) {
            $job = $nodeOpen->submitJob($wid, [], submittedByPeer: $remoteId->peerId);
            self::assertSame(JobManager::STATE_QUEUED, $job['state']);
        }
    }

    public function testPlacementAwareRoutingStaysLocalOnUnknownOrDoesNotBenefitAndOffloadsOnBenefitsOrMissingCap(): void
    {
        $loop = new StreamSelectLoop();
        $localId = DeviceIdentity::generate();
        $gpuPeerId = DeviceIdentity::generate();
        $untrustedPeerId = DeviceIdentity::generate();
        $scopes = [CapabilityScope::Observe, CapabilityScope::Compute, CapabilityScope::Control];

        $trust = new TrustStore();
        $trust->trust($gpuPeerId->publicKey, 'gpu-peer', $scopes);
        $policy = new SharePolicy(networkEnabled: true, enabledScopes: $scopes);

        $mediaDir = $this->makeTempDir('media');
        $node = $this->makeNode($loop, $localId, $trust, $policy);

        // Register a trusted GPU video peer and an untrusted peer.
        $gpuProfile = new NodeCapabilityProfile(
            peerId: $gpuPeerId->peerId,
            label: 'gpu-peer',
            osEnv: OsEnvironment::LinuxNative,
            devices: [new DeviceInfo('gpu.0', DeviceKind::Dgpu, 'RTX', 'nvenc', 'nvidia', '1', 8_589_934_592, Provenance::Measured, OsEnvironment::LinuxNative, ['encoders' => ['h264_nvenc']])],
            features: ['runner:video', 'runner:ml', 'runner:build', 'toolchain:byond', 'h264_nvenc'],
            offeredScopes: $scopes,
            healthy: true,
            estimatedRttMs: 2.0,
            provenance: Provenance::Measured,
        );
        $untrustedProfile = new NodeCapabilityProfile(
            peerId: $untrustedPeerId->peerId,
            label: 'untrusted-peer',
            osEnv: OsEnvironment::LinuxNative,
            devices: [],
            features: ['runner:video', 'h264_nvenc'],
            offeredScopes: $scopes,
            healthy: true,
            estimatedRttMs: 0.5,
            provenance: Provenance::Measured,
        );
        $dummyTransport = new class implements TransportInterface {
            public function name(): string
            {
                return 'dummy';
            }

            public function linkInfo(): LinkInfo
            {
                return new LinkInfo(kind: 'lan', provenance: Provenance::Simulated, osEnv: OsEnvironment::LinuxNative);
            }

            public function sendFrame(Frame $frame): PromiseInterface
            {
                return resolve(new Frame(['ok' => true]));
            }

            public function close(): void
            {
            }
        };
        $node->peerDirectory->registerPeer($gpuProfile, $dummyTransport);
        $node->peerDirectory->registerPeer($untrustedProfile, $dummyTransport);

        // 1. Remote video disabled -> stays local even when GPU peer exists.
        $node->configureVideoRunner(new VideoPolicy(allowedRootDir: $mediaDir, allowRemoteProcessing: false));
        $localChunk = $node->submitJob('video.chunk_plan', ['total_duration_seconds' => 30.0, 'chunk_seconds' => 10.0], jobId: 'j_local_policy');
        self::assertNull($localChunk['target_peer']);
        self::assertSame(VerdictKind::Unknown, $node->explain('video.chunk_plan')?->verdict);
        self::assertArrayNotHasKey('peer_ids', $localChunk['params']);

        // 2. Remote video enabled, no measured metrics -> stays local (unknown).
        $nodeOpen = $this->makeNode($loop, $localId, $trust, $policy);
        $nodeOpen->peerDirectory->registerPeer($gpuProfile, $dummyTransport);
        $nodeOpen->peerDirectory->registerPeer($untrustedProfile, $dummyTransport);
        $nodeOpen->configureVideoRunner(new VideoPolicy(allowedRootDir: $mediaDir, allowRemoteProcessing: true));

        $chunkAuto = $nodeOpen->submitJob('video.chunk_plan', ['total_duration_seconds' => 30.0, 'chunk_seconds' => 10.0], jobId: 'j_auto_peers');
        self::assertSame([$localId->peerId, $gpuPeerId->peerId], $chunkAuto['params']['peer_ids'] ?? null);
        self::assertNull($chunkAuto['target_peer']);
        self::assertSame(VerdictKind::Unknown, $nodeOpen->explain('video.chunk_plan')?->verdict);

        // 3. Remote video enabled + local lacks h264_nvenc -> offloads to trusted gpu-peer (not untrusted).
        $nvencJob = $nodeOpen->submitJob(
            'video.transcode',
            ['input_path' => 'in.mp4', 'output_path' => 'out.mp4', 'spec' => ['video_codec' => 'h264_nvenc']],
            jobId: 'j_nvenc',
        );
        self::assertSame($gpuPeerId->peerId, $nvencJob['target_peer']);
        self::assertSame(VerdictKind::Benefits, $nodeOpen->explain('video.transcode')?->verdict);

        // 4. Local capable + DoesNotBenefit metrics -> stays local.
        $nodeOpen->recordWorkloadPlacementMetrics(
            'video.probe',
            new CandidateMetrics('cpu.0', $localId->peerId, false, 20, computeP50Ms: 5.0, computeP95Ms: 6.0, provenance: Provenance::Measured),
            [new CandidateMetrics('gpu.0', $gpuPeerId->peerId, true, 20, wireRttP95Ms: 10.0, computeP50Ms: 8.0, computeP95Ms: 9.0, provenance: Provenance::Measured)],
        );
        $probeLocal = $nodeOpen->submitJob('video.probe', ['input_path' => 'in.mp4'], jobId: 'j_probe_local');
        self::assertNull($probeLocal['target_peer']);
        self::assertSame(VerdictKind::DoesNotBenefit, $nodeOpen->explain('video.probe')?->verdict);

        // 5. Local capable + Benefits metrics -> offloads to winning peer via PlacementAwareJobForwarder.
        $dispatchedPeers = [];
        $failNext = true;
        $innerForwarder = new class ($dispatchedPeers, $failNext) implements RemoteJobForwarderInterface {
            /** @param list<string> $dispatchedPeers */
            public function __construct(public array &$dispatchedPeers, public bool &$failNext)
            {
            }

            public function canDispatch(string $workloadId, ?string $targetPeer = null): ?string
            {
                return $targetPeer;
            }

            public function dispatch(string $targetPeerId, JobExecutionContext $context): PromiseInterface
            {
                $this->dispatchedPeers[] = $targetPeerId;
                if ($this->failNext) {
                    $this->failNext = false;

                    return reject(new RuntimeException('transient remote error'));
                }

                return resolve(['ok' => true, 'executed_on' => $targetPeerId]);
            }
        };

        $fwd = $nodeOpen->createPlacementAwareForwarder($innerForwarder);
        $nodeOpen->recordWorkloadPlacementMetrics(
            'video.probe',
            new CandidateMetrics('cpu.0', $localId->peerId, false, 20, computeP50Ms: 25.0, computeP95Ms: 28.0, provenance: Provenance::Measured),
            [new CandidateMetrics('gpu.0', $gpuPeerId->peerId, true, 20, wireRttP95Ms: 2.0, computeP50Ms: 5.0, computeP95Ms: 6.0, provenance: Provenance::Measured)],
        );
        $probeRemote = $nodeOpen->submitJob('video.probe', ['input_path' => 'in.mp4'], jobId: 'j_probe_remote');
        self::assertSame($gpuPeerId->peerId, $probeRemote['target_peer']);
        self::assertSame(VerdictKind::Benefits, $nodeOpen->explain('video.probe')?->verdict);

        // First dispatch fails -> peer enters cooldown and canDispatch skips it.
        $ctx1 = new JobExecutionContext('j_probe_remote', 'video.probe', [], 30, 0, 'local-ipc', $nodeOpen->jobManager());
        $nodeOpen->jobManager()->start('j_probe_remote', $gpuPeerId->peerId);
        $failed = false;
        try {
            $this->awaitPromise($fwd->dispatch($gpuPeerId->peerId, $ctx1));
        } catch (RuntimeException) {
            $failed = true;
        }
        self::assertTrue($failed);
        self::assertContains($gpuPeerId->peerId, $nodeOpen->peerDirectory->excludedPeerIds());
        self::assertNull($fwd->canDispatch('video.probe', null));

        // Clear cooldown, retry -> succeeds and stays cleared.
        $nodeOpen->peerDirectory->clearPeerCooldown($gpuPeerId->peerId);
        self::assertSame($gpuPeerId->peerId, $fwd->canDispatch('video.probe', null));
        $okRes = $this->awaitPromise($fwd->dispatch($gpuPeerId->peerId, $ctx1));
        self::assertTrue($okRes['ok']);
        self::assertSame([], $nodeOpen->peerDirectory->excludedPeerIds());

        // Requirement derivation sanity check.
        $mlReq = PlacementAwareJobRouter::requirementForWorkload('ml.infer', ['preferred_device' => 'npu', 'preferred_runtime' => 'openvino']);
        self::assertContains(DeviceKind::Npu, $mlReq->requiredDeviceKinds);
        self::assertContains('ml:openvino', $mlReq->preferredFeatures);
        $buildReq = PlacementAwareJobRouter::requirementForWorkload('build.run', ['adapter' => 'byond']);
        self::assertContains('toolchain:byond', $buildReq->requiredFeatures);
    }

    public function testMcpJobSubmitExecutesOptInVideoMlAndBuildWorkloads(): void
    {
        $loop = new StreamSelectLoop();
        $mediaDir = $this->makeTempDir('media');
        $modelDir = $this->makeTempDir('models');
        $wsRoot = $this->makeTempDir('ws');
        $cacheDir = $this->makeTempDir('cache');

        $jobs = new JobManager();
        $dispatcher = new JobDispatcher($jobs, new RunnerRegistry(), $loop, localPeerId: 'local');
        $node = $this->makeNode($loop, DeviceIdentity::generate(), new TrustStore(), SharePolicy::localOnly());
        $node->configureJobDispatcher($dispatcher);
        $node->configureVideoRunner(VideoPolicy::jailed($mediaDir));
        $node->configureMlRunner(new ModelRegistry(), MlPolicy::jailed($modelDir));
        $node->configureBuildRunner(new BuildArtifactCache($cacheDir), BuildPolicy::jailed($wsRoot, $cacheDir));
        $dispatcher->start();

        $mcp = RigmeshMcpServer::fromNode($node);
        $listRaw = $mcp->handleLine((string) json_encode(['jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/list']));
        $list = json_decode((string) $listRaw, true, 64, JSON_THROW_ON_ERROR);
        self::assertCount(8, $list['result']['tools']);

        foreach ([
            ['id' => 'mcp_vid', 'workload' => 'video.chunk_plan', 'params' => ['total_duration_seconds' => 20.0, 'chunk_seconds' => 10.0]],
            ['id' => 'mcp_ml', 'workload' => 'ml.models.list', 'params' => []],
            ['id' => 'mcp_bld', 'workload' => 'build.cache.list', 'params' => []],
        ] as $idx => $case) {
            $raw = $mcp->handleLine((string) json_encode([
                'jsonrpc' => '2.0',
                'id' => 10 + $idx,
                'method' => 'tools/call',
                'params' => [
                    'name' => 'rigmesh_job_submit',
                    'arguments' => [
                        'job_id' => $case['id'],
                        'workload_id' => $case['workload'],
                        'params' => $case['params'],
                    ],
                ],
            ]));
            $decoded = json_decode((string) $raw, true, 64, JSON_THROW_ON_ERROR);
            self::assertFalse($decoded['result']['isError'] ?? true);
        }

        $ticks = 0;
        $timer = $loop->addPeriodicTimer(0.01, static function () use ($jobs, $loop, &$ticks): void {
            $ticks++;
            $allDone = true;
            foreach (['mcp_vid', 'mcp_ml', 'mcp_bld'] as $id) {
                $st = $jobs->status($id);
                if ($st === null || !JobManager::isTerminalState((string) $st['state'])) {
                    $allDone = false;
                }
            }
            if ($allDone || $ticks > 150) {
                $loop->stop();
            }
        });
        $loop->run();
        $loop->cancelTimer($timer);

        self::assertSame(JobManager::STATE_SUCCEEDED, $jobs->status('mcp_vid')['state'] ?? null);
        self::assertSame(JobManager::STATE_SUCCEEDED, $jobs->status('mcp_ml')['state'] ?? null);
        self::assertSame(JobManager::STATE_SUCCEEDED, $jobs->status('mcp_bld')['state'] ?? null);
    }

    public function testCliVideoMlBuildSubcommandsAndServeValidation(): void
    {
        $root = dirname(__DIR__);
        $bin = $root . '/bin/rigmesh';
        $mediaDir = $this->makeTempDir('cli-media');
        $modelDir = $this->makeTempDir('cli-models');
        $wsDir = $this->makeTempDir('cli-ws');
        $cacheDir = $this->makeTempDir('cli-cache');

        // 1. video --help & chunk-plan
        $vidHelp = $this->runCli($bin, ['video', '--help']);
        self::assertSame(0, $vidHelp['exit']);
        self::assertStringContainsString('chunk-plan', $vidHelp['stdout']);

        $chunkRes = $this->runCli($bin, ['video', 'chunk-plan', '--duration', '30', '--chunk-seconds', '10', '--peers', 'p1,p2']);
        self::assertSame(0, $chunkRes['exit'], $chunkRes['stderr']);
        $chunkJson = json_decode($chunkRes['stdout'], true, 64, JSON_THROW_ON_ERROR);
        self::assertSame(3, $chunkJson['chunk_count'] ?? null);

        // 2. video analyze optical_vibration fails closed without --allow-forensic, succeeds with it
        $pgm = "P5\n16 256\n255\n";
        for ($y = 0; $y < 256; $y++) {
            $val = max(0, min(255, (int) round(128.0 + 40.0 * sin(2.0 * M_PI * 400.0 * $y / 8000.0))));
            $pgm .= str_repeat(chr($val), 16);
        }
        file_put_contents($mediaDir . DIRECTORY_SEPARATOR . 'sample.pgm', $pgm);

        $forensicBlocked = $this->runCli($bin, [
            'video', 'analyze',
            '--analyzer', 'optical_vibration',
            '--input', 'sample.pgm',
            '--root', $mediaDir,
        ]);
        self::assertSame(1, $forensicBlocked['exit']);

        $forensicOk = $this->runCli($bin, [
            'video', 'analyze',
            '--analyzer', 'optical_vibration',
            '--input', 'sample.pgm',
            '--root', $mediaDir,
            '--allow-forensic',
            '--mode', 'rolling_shutter',
            '--row-rate-hz', '8000',
        ]);
        self::assertSame(0, $forensicOk['exit'], $forensicOk['stderr']);
        $forensicJson = json_decode($forensicOk['stdout'], true, 64, JSON_THROW_ON_ERROR);
        self::assertEqualsWithDelta(400.0, (float) ($forensicJson['metrics']['dominant_frequency_hz'] ?? 0.0), 35.0);

        // 3. ml --help, models, verify, infer, benchmark, and unsafe pickle refusal
        $mlHelp = $this->runCli($bin, ['ml', '--help']);
        self::assertSame(0, $mlHelp['exit']);
        self::assertStringContainsString('benchmark', $mlHelp['stdout']);

        $modelJson = (string) json_encode([
            'layers' => [
                ['weights' => [[1.0, 0.0], [0.0, 1.0]], 'bias' => [0.25, -0.25], 'activation' => 'relu'],
            ],
        ], JSON_THROW_ON_ERROR);
        $modelPath = $modelDir . DIRECTORY_SEPARATOR . 'tiny.json';
        file_put_contents($modelPath, $modelJson);
        $picklePath = $modelDir . DIRECTORY_SEPARATOR . 'unsafe.pt';
        file_put_contents($picklePath, 'fake-pickle');

        $registry = new ModelRegistry();
        $registry->register(new ModelDescriptor(
            id: 'tiny-linear',
            version: '1.0',
            format: ModelFormat::JsonLinear,
            relativePath: 'tiny.json',
            sha256: hash('sha256', $modelJson),
            sizeBytes: strlen($modelJson),
        ));
        $registry->register(new ModelDescriptor(
            id: 'unsafe-pt',
            version: '1.0',
            format: ModelFormat::PyTorchPickle,
            relativePath: 'unsafe.pt',
            sha256: hash('sha256', 'fake-pickle'),
            sizeBytes: strlen('fake-pickle'),
        ));
        $manifestPath = $modelDir . DIRECTORY_SEPARATOR . 'manifest.json';
        $registry->saveManifest($manifestPath);

        $mlModels = $this->runCli($bin, ['ml', 'models', '--manifest', $manifestPath]);
        self::assertSame(0, $mlModels['exit'], $mlModels['stderr']);
        self::assertSame(2, json_decode($mlModels['stdout'], true, 64, JSON_THROW_ON_ERROR)['count'] ?? null);

        $mlVerify = $this->runCli($bin, ['ml', 'verify', '--manifest', $manifestPath, '--model', 'tiny-linear', '--root', $modelDir]);
        self::assertSame(0, $mlVerify['exit'], $mlVerify['stderr']);
        self::assertTrue(json_decode($mlVerify['stdout'], true, 64, JSON_THROW_ON_ERROR)['verified'] ?? false);

        $pickleDenied = $this->runCli($bin, ['ml', 'verify', '--manifest', $manifestPath, '--model', 'unsafe-pt', '--root', $modelDir]);
        self::assertSame(1, $pickleDenied['exit']);

        $inputsFile = $modelDir . DIRECTORY_SEPARATOR . 'inputs.json';
        file_put_contents($inputsFile, (string) json_encode([
            ['name' => 'x', 'shape' => [2], 'values' => [1.0, 2.0]],
        ], JSON_THROW_ON_ERROR));

        $mlInfer = $this->runCli($bin, ['ml', 'infer', '--manifest', $manifestPath, '--model', 'tiny-linear', '--root', $modelDir, '--inputs', $inputsFile]);
        self::assertSame(0, $mlInfer['exit'], $mlInfer['stderr']);
        $inferJson = json_decode($mlInfer['stdout'], true, 64, JSON_THROW_ON_ERROR);
        self::assertEqualsWithDelta(1.25, (float) ($inferJson['output_preview'][0] ?? 0.0), 1e-4);
        self::assertEqualsWithDelta(1.75, (float) ($inferJson['output_preview'][1] ?? 0.0), 1e-4);

        $mlBench = $this->runCli($bin, ['ml', 'benchmark', '--manifest', $manifestPath, '--model', 'tiny-linear', '--root', $modelDir, '--inputs', $inputsFile, '--iterations', '3']);
        self::assertSame(0, $mlBench['exit'], $mlBench['stderr']);
        self::assertSame(3, json_decode($mlBench['stdout'], true, 64, JSON_THROW_ON_ERROR)['iterations'] ?? null);

        // 4. build --help, key, run, cache-list, cache-verify (and tamper failure), cache-prune
        $bldHelp = $this->runCli($bin, ['build', '--help']);
        self::assertSame(0, $bldHelp['exit']);
        self::assertStringContainsString('cache-verify', $bldHelp['stdout']);

        $projectDir = $wsDir . DIRECTORY_SEPARATOR . 'project';
        mkdir($projectDir, 0700, true);
        file_put_contents($projectDir . DIRECTORY_SEPARATOR . 'input.txt', 'hello build');
        $paramsFile = $wsDir . DIRECTORY_SEPARATOR . 'build-params.json';
        file_put_contents($paramsFile, (string) json_encode([
            'target' => 'demo',
            'source_revision' => 'rev-1',
            'command' => [PHP_BINARY, '-r', 'file_put_contents("out.txt", strtoupper(file_get_contents("input.txt")));'],
            'input_files' => ['src' => 'input.txt'],
            'expected_outputs' => ['out' => 'out.txt'],
        ], JSON_THROW_ON_ERROR));

        $bldKey = $this->runCli($bin, ['build', 'key', '--workspace', 'project', '--target', 'demo', '--workspace-root', $wsDir, '--params', $paramsFile]);
        self::assertSame(0, $bldKey['exit'], $bldKey['stderr']);
        $keyStr = (string) (json_decode($bldKey['stdout'], true, 64, JSON_THROW_ON_ERROR)['cache_key'] ?? '');
        self::assertNotSame('', $keyStr);

        $bldRun = $this->runCli($bin, ['build', 'run', '--workspace', 'project', '--target', 'demo', '--workspace-root', $wsDir, '--cache-dir', $cacheDir, '--params', $paramsFile]);
        self::assertSame(0, $bldRun['exit'], $bldRun['stderr']);
        self::assertSame($keyStr, json_decode($bldRun['stdout'], true, 64, JSON_THROW_ON_ERROR)['cache_key'] ?? null);

        $bldList = $this->runCli($bin, ['build', 'cache-list', '--cache-dir', $cacheDir]);
        self::assertSame(0, $bldList['exit'], $bldList['stderr']);
        self::assertContains($keyStr, json_decode($bldList['stdout'], true, 64, JSON_THROW_ON_ERROR)['keys'] ?? []);

        $bldVerifyOk = $this->runCli($bin, ['build', 'cache-verify', '--cache-dir', $cacheDir, '--key', $keyStr]);
        self::assertSame(0, $bldVerifyOk['exit'], $bldVerifyOk['stderr']);

        // Tamper with cached artifact and ensure cache-verify fails closed.
        file_put_contents($cacheDir . DIRECTORY_SEPARATOR . $keyStr . DIRECTORY_SEPARATOR . 'artifacts' . DIRECTORY_SEPARATOR . 'out.txt', 'TAMPERED');
        $bldVerifyBad = $this->runCli($bin, ['build', 'cache-verify', '--cache-dir', $cacheDir, '--key', $keyStr]);
        self::assertSame(1, $bldVerifyBad['exit']);

        $bldPrune = $this->runCli($bin, ['build', 'cache-prune', '--cache-dir', $cacheDir, '--max-entries', '0']);
        self::assertSame(0, $bldPrune['exit'], $bldPrune['stderr']);
        self::assertSame(1, json_decode($bldPrune['stdout'], true, 64, JSON_THROW_ON_ERROR)['evicted_count'] ?? null);

        // 5. serve --enable-video without --video-root fails closed.
        $stateDir = $this->makeTempDir('cli-state');
        $serveMissingRoot = $this->runCli($bin, ['--state-dir', $stateDir, 'serve', '--enable-video']);
        self::assertSame(1, $serveMissingRoot['exit']);
        self::assertStringContainsString('--video-root', $serveMissingRoot['stderr']);
    }

    /**
     * @param list<string> $args
     * @return array{exit: int, stdout: string, stderr: string}
     */
    private function runCli(string $bin, array $args): array
    {
        $pipes = [];
        $proc = proc_open(
            [PHP_BINARY, $bin, ...$args],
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

        return ['exit' => proc_close($proc), 'stdout' => trim($stdout), 'stderr' => trim($stderr)];
    }

    /**
     * @template T
     * @param PromiseInterface<T> $promise
     * @return T
     */
    private function awaitPromise(PromiseInterface $promise): mixed
    {
        $done = false;
        $value = null;
        $error = null;
        $promise->then(
            static function (mixed $v) use (&$done, &$value): void {
                $done = true;
                $value = $v;
            },
            static function (Throwable $e) use (&$done, &$error): void {
                $done = true;
                $error = $e;
            },
        );
        self::assertTrue($done, 'Expected promise to settle synchronously.');
        if ($error !== null) {
            throw $error;
        }

        return $value;
    }

    private function makeNode(StreamSelectLoop $loop, DeviceIdentity $id, TrustStore $trust, SharePolicy $policy): Node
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

    private function makeTempDir(string $prefix): string
    {
        $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-rw-' . $prefix . '-' . bin2hex(random_bytes(5));
        mkdir($dir, 0700, true);
        $this->tempDirs[] = $dir;

        return $dir;
    }

    private function removeDir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        $items = @scandir($dir);
        if (is_array($items)) {
            foreach ($items as $item) {
                if ($item === '.' || $item === '..') {
                    continue;
                }
                $path = $dir . DIRECTORY_SEPARATOR . $item;
                if (is_dir($path) && !is_link($path)) {
                    $this->removeDir($path);
                } else {
                    @unlink($path);
                }
            }
        }
        @rmdir($dir);
    }
}
