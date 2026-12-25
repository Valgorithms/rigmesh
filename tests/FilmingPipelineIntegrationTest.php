<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use Throwable;
use Valgorithms\Rigmesh\Byond\ByondJobRunnerRegistrar;
use Valgorithms\Rigmesh\Byond\CameraEndpointSpec;
use Valgorithms\Rigmesh\Byond\CaptureRequest;
use Valgorithms\Rigmesh\Byond\DreamSessionSupervisor;
use Valgorithms\Rigmesh\Byond\FilmSessionConfig;
use Valgorithms\Rigmesh\Byond\SessionAdapterInterface;
use Valgorithms\Rigmesh\Byond\StoryboardScheduler;
use Valgorithms\Rigmesh\Byond\StoryboardSpec;
use Valgorithms\Rigmesh\Capture\CaptureJobRunner;
use Valgorithms\Rigmesh\Capture\TakeQualityReport;
use Valgorithms\Rigmesh\Client\RigmeshIpcClient;
use Valgorithms\Rigmesh\Env\EnvDoctor;
use Valgorithms\Rigmesh\Env\PhpVersionPolicy;
use Valgorithms\Rigmesh\Env\Toolchain\PhpToolchainProvider;
use Valgorithms\Rigmesh\Hardware\Backend\PhpCpuBackend;
use Valgorithms\Rigmesh\Hardware\HardwareRegistry;
use Valgorithms\Rigmesh\Jobs\JobDispatcher;
use Valgorithms\Rigmesh\Jobs\JobExecutionContext;
use Valgorithms\Rigmesh\Jobs\JobManager;
use Valgorithms\Rigmesh\Jobs\RunnerRegistry;
use Valgorithms\Rigmesh\Node;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Service\IpcService;

final class FilmingPipelineIntegrationTest extends TestCase
{
    /** @var list<string> */
    private array $tempDirs = [];

    protected function tearDown(): void
    {
        foreach ($this->tempDirs as $dir) {
            foreach (glob($dir . DIRECTORY_SEPARATOR . '*') ?: [] as $f) {
                @unlink($f);
            }
            @rmdir($dir);
        }
        $this->tempDirs = [];
    }

    public function testEndToEndCaptureQaAndByondBatchViaRigmeshClientPhp(): void
    {
        $loop = new StreamSelectLoop();
        $stateDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-film-int-' . bin2hex(random_bytes(5));
        mkdir($stateDir, 0700, true);
        $this->tempDirs[] = $stateDir;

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
            identity: DeviceIdentity::generate(),
            trustStore: new TrustStore(),
            policy: SharePolicy::localOnly(),
        );

        $jobs = new JobManager();
        $registry = new RunnerRegistry();

        CaptureJobRunner::registerAll($registry, 'ffmpeg', static function (array $argv): string {
            if (in_array('framemd5', $argv, true)) {
                $lines = [];
                for ($i = 0; $i < 25; $i++) {
                    $lines[] = "0, {$i}, {$i}, 1, 10, hash{$i}";
                }

                return implode("\n", $lines);
            }
            if (in_array('signalstats,metadata=mode=print:file=-', $argv, true)) {
                return implode("\n", array_fill(0, 25, 'lavfi.signalstats.YAVG=95.0'));
            }

            return '';
        });

        $adapter = new class () implements SessionAdapterInterface {
            public function startWorld(FilmSessionConfig $config): void
            {
            }

            public function startCamera(FilmSessionConfig $config, CameraEndpointSpec $camera): void
            {
            }

            public function isWorldAlive(FilmSessionConfig $config): bool
            {
                return true;
            }

            public function isCameraAlive(FilmSessionConfig $config, CameraEndpointSpec $camera): bool
            {
                return true;
            }

            public function recordTake(FilmSessionConfig $config, CameraEndpointSpec $camera, CaptureRequest $request, int $attempt): array
            {
                if ($request->name === 's19_turn' && $attempt === 1) {
                    return [
                        'clip_path' => 'takes/drop.mp4',
                        'disconnected' => true,
                        'disconnect_reason' => 'upper-floor disconnect',
                        'qc' => new TakeQualityReport(false, 5, 5, 5.0, 0, 0.0, 0, ['disconnected']),
                    ];
                }

                return [
                    'clip_path' => "takes/{$camera->cameraId}_{$request->name}.mp4",
                    'disconnected' => false,
                    'qc' => new TakeQualityReport(true, 50, 50, 25.0, 0, 1.0, 0, [], 'simulated'),
                ];
            }

            public function stopCamera(FilmSessionConfig $config, CameraEndpointSpec $camera): void
            {
            }

            public function stopWorld(FilmSessionConfig $config): void
            {
            }
        };

        ByondJobRunnerRegistrar::register(
            $registry,
            batchHandler: static function (JobExecutionContext $ctx) use ($adapter): array {
                $supervisor = new DreamSessionSupervisor($adapter);
                $cfg = new FilmSessionConfig(
                    sessionId: 'rave_batch',
                    runDir: 'run',
                    cameras: [
                        new CameraEndpointSpec('floor', 'local', '127.0.0.1:11020', 'offscreen'),
                        new CameraEndpointSpec('gallery', 'remote-tunnel', '127.0.0.1:21020', 'offscreen', peerId: 'peer_remote'),
                    ],
                    maxRetriesPerTake: 2,
                    warmupTake: false,
                );
                $result = $supervisor->runSession($cfg, [new CaptureRequest('take', 's19_turn', 4, 5.1)]);
                $ctx->attachArtifact(['kind' => 'byond_session', ...$result]);

                return $result;
            },
        );

        $dispatcher = new JobDispatcher($jobs, $registry, $loop, localPeerId: $node->identity->peerId, maxConcurrency: 2);
        $node->configureJobDispatcher($dispatcher);
        $dispatcher->start();

        $ipc = new IpcService($node, $stateDir, '127.0.0.1:0');
        $ipc->start();
        $client = RigmeshIpcClient::fromStateDir($stateDir, $loop, timeoutSeconds: 5.0);
        self::assertNotNull($client);

        $workloads = null;
        $qaJob = null;
        $qaArts = null;
        $batchJob = null;
        $batchArts = null;
        $error = null;

        $client->jobWorkloads()
            ->then(static function (array $r) use (&$workloads, $client) {
                $workloads = $r;

                return $client->jobSubmit('capture.qa', ['clip_path' => 'takes/s01.mp4', 'capture_fps' => 25], jobId: 'job_film_qa');
            })
            ->then(static fn () => $client->waitForJob('job_film_qa', 0.02, 5.0))
            ->then(static function (array $j) use (&$qaJob, $client) {
                $qaJob = $j;

                return $client->jobArtifacts('job_film_qa');
            })
            ->then(static function (array $a) use (&$qaArts, $client) {
                $qaArts = $a;

                return $client->jobSubmit('byond.film.batch', ['batch_id' => 'batch_1'], jobId: 'job_film_batch');
            })
            ->then(static fn () => $client->waitForJob('job_film_batch', 0.02, 5.0))
            ->then(static function (array $j) use (&$batchJob, $client) {
                $batchJob = $j;

                return $client->jobArtifacts('job_film_batch');
            })
            ->then(static function (array $a) use (&$batchArts): void {
                $batchArts = $a;
            })
            ->then(null, static function (Throwable $e) use (&$error): void {
                $error = $e;
            })
            ->finally(static function () use ($node, $loop): void {
                $node->stop();
                $loop->stop();
            });

        $safety = $loop->addTimer(10.0, static function () use ($node, $loop): void {
            $node->stop();
            $loop->stop();
        });
        $loop->run();
        $loop->cancelTimer($safety);

        self::assertNull($error, $error?->getMessage() ?? '');
        self::assertContains('capture.qa', $workloads['workloads'] ?? []);
        self::assertContains('byond.film.batch', $workloads['workloads'] ?? []);
        self::assertSame(JobManager::STATE_SUCCEEDED, $qaJob['state'] ?? null);
        self::assertTrue($qaArts['artifacts'][0]['passed'] ?? false);
        self::assertSame(JobManager::STATE_SUCCEEDED, $batchJob['state'] ?? null);
        self::assertTrue($batchArts['artifacts'][0]['passed'] ?? false);
        self::assertCount(2, $batchArts['artifacts'][0]['incidents'] ?? []);

        // Also validate StoryboardScheduler continuity grouping against JobManager.
        $spec = StoryboardSpec::fromArray([
            'schema' => StoryboardSpec::SCHEMA,
            'title' => 'Rave',
            'beat_grid' => ['bpm' => 140],
            'shots' => [
                ['shot_id' => 's01', 'act' => 'act1', 'start_bar' => 0, 'bars' => 2, 'continuity_group' => 'hall'],
                ['shot_id' => 's02', 'act' => 'act1', 'start_bar' => 2, 'bars' => 2, 'continuity_group' => 'hall'],
                ['shot_id' => 's42', 'act' => 'act7', 'start_bar' => 93, 'bars' => 2],
            ],
        ]);
        $sched = StoryboardScheduler::buildSchedule($spec, ['peer_a', 'peer_b']);
        self::assertSame(2, $sched['batch_count']);
    }
}
