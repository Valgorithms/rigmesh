<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use Throwable;
use Valgorithms\Rigmesh\Client\RigmeshIpcClient;
use Valgorithms\Rigmesh\Env\EnvDoctor;
use Valgorithms\Rigmesh\Env\PhpVersionPolicy;
use Valgorithms\Rigmesh\Env\Toolchain\PhpToolchainProvider;
use Valgorithms\Rigmesh\Hardware\Backend\PhpCpuBackend;
use Valgorithms\Rigmesh\Hardware\HardwareRegistry;
use Valgorithms\Rigmesh\Jobs\JobDispatcher;
use Valgorithms\Rigmesh\Jobs\JobManager;
use Valgorithms\Rigmesh\Jobs\RunnerRegistry;
use Valgorithms\Rigmesh\Node;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Service\IpcService;
use Valgorithms\Rigmesh\Video\Job\VideoJobRunner;
use Valgorithms\Rigmesh\Video\Policy\VideoPolicy;

final class VideoPipelineIntegrationTest extends TestCase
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

    public function testEndToEndVideoJobsAndForensicPolicyViaIpc(): void
    {
        $loop = new StreamSelectLoop();
        $stateDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-vid-int-' . bin2hex(random_bytes(5));
        mkdir($stateDir, 0700, true);
        $this->tempDirs[] = $stateDir;

        $mediaDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-vid-media-' . bin2hex(random_bytes(5));
        mkdir($mediaDir, 0700, true);
        $this->tempDirs[] = $mediaDir;

        $pgm = "P5\n16 256\n255\n";
        for ($y = 0; $y < 256; $y++) {
            $val = max(0, min(255, (int) round(128.0 + 40.0 * sin(2.0 * M_PI * 400.0 * $y / 8000.0))));
            $pgm .= str_repeat(chr($val), 16);
        }
        file_put_contents($mediaDir . DIRECTORY_SEPARATOR . 'sample.pgm', $pgm);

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

        $probeJson = (string) json_encode([
            'format' => ['format_name' => 'mp4', 'duration' => '30.0'],
            'streams' => [
                ['index' => 0, 'codec_type' => 'video', 'codec_name' => 'h264', 'width' => 1280, 'height' => 720, 'avg_frame_rate' => '30/1'],
            ],
        ], JSON_THROW_ON_ERROR);

        $jobs = new JobManager();
        $registry = new RunnerRegistry();

        VideoJobRunner::registerAll(
            registry: $registry,
            ffmpegBin: 'ffmpeg',
            ffprobeBin: 'ffprobe',
            policy: VideoPolicy::jailed($mediaDir, allowForensicAnalysis: false),
            osEnv: OsEnvironment::LinuxNative,
            executor: static function (array $argv) use ($probeJson): array {
                if ($argv[0] === 'ffprobe') {
                    return ['exit_code' => 0, 'stdout' => $probeJson, 'stderr' => ''];
                }

                return ['exit_code' => 0, 'stdout' => '', 'stderr' => '[Parsed_showinfo_1] n: 10 pts_time:4.0'];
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
        $probeJob = null;
        $chunkJob = null;
        $transcodeJob = null;
        $sceneJob = null;
        $blockedJob = null;
        $error = null;

        $client->jobWorkloads()
            ->then(static function (array $r) use (&$workloads, $client) {
                $workloads = $r;

                return $client->jobSubmit('video.probe', ['input_path' => 'sample.mp4'], jobId: 'vid_probe');
            })
            ->then(static fn () => $client->waitForJob('vid_probe', 0.02, 5.0))
            ->then(static function (array $j) use (&$probeJob, $client) {
                $probeJob = $j;

                return $client->jobSubmit(
                    'video.chunk_plan',
                    ['total_duration_seconds' => 30.0, 'chunk_seconds' => 10.0, 'keyframe_timestamps' => [0.0, 10.5, 21.0, 30.0], 'peer_ids' => ['p1', 'p2']],
                    jobId: 'vid_chunk',
                );
            })
            ->then(static fn () => $client->waitForJob('vid_chunk', 0.02, 5.0))
            ->then(static function (array $j) use (&$chunkJob, $client) {
                $chunkJob = $j;

                return $client->jobSubmit(
                    'video.transcode',
                    ['input_path' => 'sample.mp4', 'output_path' => 'out.mp4', 'spec' => ['video_codec' => 'libx264']],
                    jobId: 'vid_transcode',
                );
            })
            ->then(static fn () => $client->waitForJob('vid_transcode', 0.02, 5.0))
            ->then(static function (array $j) use (&$transcodeJob, $client) {
                $transcodeJob = $j;

                return $client->jobSubmit(
                    'video.analyze',
                    ['analyzer' => 'scene_cut', 'input_path' => 'sample.mp4'],
                    jobId: 'vid_scene',
                );
            })
            ->then(static fn () => $client->waitForJob('vid_scene', 0.02, 5.0))
            ->then(static function (array $j) use (&$sceneJob, $client) {
                $sceneJob = $j;

                return $client->jobSubmit(
                    'video.analyze',
                    ['analyzer' => 'optical_vibration', 'input_path' => 'sample.pgm'],
                    jobId: 'vid_forensic_blocked',
                );
            })
            ->then(static fn () => $client->waitForJob('vid_forensic_blocked', 0.02, 5.0))
            ->then(static function (array $j) use (&$blockedJob): void {
                $blockedJob = $j;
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
        self::assertContains('video.probe', $workloads['workloads'] ?? []);
        self::assertContains('video.chunk_plan', $workloads['workloads'] ?? []);
        self::assertContains('video.transcode', $workloads['workloads'] ?? []);
        self::assertContains('video.analyze', $workloads['workloads'] ?? []);

        self::assertSame(JobManager::STATE_SUCCEEDED, $probeJob['state'] ?? null);
        self::assertSame(JobManager::STATE_SUCCEEDED, $chunkJob['state'] ?? null);
        self::assertSame(JobManager::STATE_SUCCEEDED, $transcodeJob['state'] ?? null);
        self::assertSame(JobManager::STATE_SUCCEEDED, $sceneJob['state'] ?? null);
        self::assertSame(JobManager::STATE_FAILED, $blockedJob['state'] ?? null);

        // Verify explicit forensic opt-in runs the real zero-dependency Python analyzer cleanly.
        if (!\Valgorithms\Rigmesh\Video\Analysis\OpticalVibrationAnalyzer::isPython3Available()) {
            self::markTestSkipped('Python 3 runtime unavailable on this host (untested).');
        }
        $optInRegistry = new RunnerRegistry();
        VideoJobRunner::registerAll(
            registry: $optInRegistry,
            policy: VideoPolicy::jailed($mediaDir, allowForensicAnalysis: true),
        );
        $optInJobs = new JobManager();
        $optInDispatcher = new JobDispatcher($optInJobs, $optInRegistry, $loop, localPeerId: 'local', maxConcurrency: 1);
        $optInDispatcher->start();
        $optInJobs->submit(
            'video.analyze',
            ['analyzer' => 'optical_vibration', 'input_path' => 'sample.pgm', 'options' => ['mode' => 'rolling_shutter', 'row_rate_hz' => 8000.0]],
            jobId: 'vid_forensic_ok',
        );
        $tick = 0;
        $timer = $loop->addPeriodicTimer(0.01, static function () use ($optInJobs, $loop, &$tick): void {
            $tick++;
            $st = $optInJobs->status('vid_forensic_ok');
            if (($st !== null && JobManager::isTerminalState((string) $st['state'])) || $tick > 200) {
                $loop->stop();
            }
        });
        $loop->run();
        $loop->cancelTimer($timer);

        $okStatus = $optInJobs->status('vid_forensic_ok');
        self::assertSame(JobManager::STATE_SUCCEEDED, $okStatus['state'] ?? null, json_encode($okStatus));
        $okArts = $optInJobs->artifacts('vid_forensic_ok');
        self::assertEqualsWithDelta(400.0, (float) ($okArts['artifacts'][0]['metrics']['dominant_frequency_hz'] ?? 0.0), 35.0);
    }
}
