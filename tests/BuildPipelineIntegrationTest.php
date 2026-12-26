<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use Throwable;
use Valgorithms\Rigmesh\Build\Builder\HermeticBuilder;
use Valgorithms\Rigmesh\Build\Cache\BuildArtifactCache;
use Valgorithms\Rigmesh\Build\Job\BuildJobRunner;
use Valgorithms\Rigmesh\Build\Policy\BuildPolicy;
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

final class BuildPipelineIntegrationTest extends TestCase
{
    /** @var list<string> */
    private array $tempDirs = [];

    protected function tearDown(): void
    {
        foreach ($this->tempDirs as $dir) {
            self::rmDirRecursive($dir);
        }
        $this->tempDirs = [];
    }

    public function testEndToEndBuildJobsCacheIntegrityAndPolicyViaIpc(): void
    {
        $loop = new StreamSelectLoop();
        $root = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-bld-int-' . bin2hex(random_bytes(5));
        $stateDir = $root . DIRECTORY_SEPARATOR . 'state';
        $wsDir = $root . DIRECTORY_SEPARATOR . 'ws';
        $cacheDir = $root . DIRECTORY_SEPARATOR . 'cache';
        mkdir($stateDir, 0700, true);
        mkdir($wsDir, 0700, true);
        $this->tempDirs[] = $root;

        file_put_contents($wsDir . DIRECTORY_SEPARATOR . 'src.txt', 'hello-build-v1');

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

        $cache = new BuildArtifactCache($cacheDir);
        $policy = BuildPolicy::jailed($root, $cacheDir, ['generic', 'cmake']);
        $builder = new HermeticBuilder($cache);

        $jobs = new JobManager();
        $registry = new RunnerRegistry();
        BuildJobRunner::registerAll($registry, $builder, $cache, $policy);

        $dispatcher = new JobDispatcher($jobs, $registry, $loop, localPeerId: $node->identity->peerId, maxConcurrency: 1);
        $node->configureJobDispatcher($dispatcher);
        $dispatcher->start();

        $ipc = new IpcService($node, $stateDir, '127.0.0.1:0');
        $ipc->start();
        $client = RigmeshIpcClient::fromStateDir($stateDir, $loop, timeoutSeconds: 5.0);
        self::assertNotNull($client);

        $params = [
            'adapter' => 'generic',
            'toolchain_version' => PHP_VERSION,
            'target' => 'sample',
            'workspace_path' => 'ws',
            'source_revision' => 'rev1',
            'input_files' => ['src' => 'src.txt'],
            'command' => [PHP_BINARY, '-r', 'file_put_contents("out.txt", file_get_contents("src.txt") . "-built");'],
            'expected_outputs' => ['out' => 'out.txt'],
        ];

        $workloads = null;
        $keyJob = null;
        $run1 = null;
        $run1Arts = null;
        $run2 = null;
        $run2Arts = null;
        $listJob = null;
        $verifyOk = null;
        $deniedJob = null;
        $error = null;

        $client->jobWorkloads()
            ->then(static function (array $r) use (&$workloads, $client, $params) {
                $workloads = $r;

                return $client->jobSubmit('build.key', $params, jobId: 'bi_key');
            })
            ->then(static fn () => $client->waitForJob('bi_key', 0.02, 5.0))
            ->then(static function (array $j) use (&$keyJob, $client, $params) {
                $keyJob = $j;

                return $client->jobSubmit('build.run', $params, jobId: 'bi_run1');
            })
            ->then(static fn () => $client->waitForJob('bi_run1', 0.02, 5.0))
            ->then(static function (array $j) use (&$run1, $client) {
                $run1 = $j;

                return $client->jobArtifacts('bi_run1');
            })
            ->then(static function (array $a) use (&$run1Arts, $client, $params) {
                $run1Arts = $a;

                return $client->jobSubmit('build.run', $params, jobId: 'bi_run2');
            })
            ->then(static fn () => $client->waitForJob('bi_run2', 0.02, 5.0))
            ->then(static function (array $j) use (&$run2, $client) {
                $run2 = $j;

                return $client->jobArtifacts('bi_run2');
            })
            ->then(static function (array $a) use (&$run2Arts, $client) {
                $run2Arts = $a;

                return $client->jobSubmit('build.cache.list', [], jobId: 'bi_list');
            })
            ->then(static fn () => $client->waitForJob('bi_list', 0.02, 5.0))
            ->then(static function (array $j) use (&$listJob, $client, &$run1Arts) {
                $listJob = $j;
                $key = (string) ($run1Arts['artifacts'][0]['cache_key'] ?? '');

                return $client->jobSubmit('build.cache.verify', ['cache_key' => $key], jobId: 'bi_ver');
            })
            ->then(static fn () => $client->waitForJob('bi_ver', 0.02, 5.0))
            ->then(static function (array $j) use (&$verifyOk, $client) {
                $verifyOk = $j;

                return $client->jobSubmit('build.run', [
                    'adapter' => 'godot',
                    'preset' => 'Linux',
                    'output_path' => 'game.x86_64',
                    'workspace_path' => 'ws',
                    'source_revision' => 'rev1',
                ], jobId: 'bi_denied');
            })
            ->then(static fn () => $client->waitForJob('bi_denied', 0.02, 5.0))
            ->then(static function (array $j) use (&$deniedJob): void {
                $deniedJob = $j;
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
        self::assertContains('build.run', $workloads['workloads'] ?? []);
        self::assertSame(JobManager::STATE_SUCCEEDED, $keyJob['state'] ?? null);
        self::assertSame(JobManager::STATE_SUCCEEDED, $run1['state'] ?? null);
        self::assertSame(JobManager::STATE_SUCCEEDED, $run2['state'] ?? null);
        self::assertSame(JobManager::STATE_SUCCEEDED, $listJob['state'] ?? null);
        self::assertSame(JobManager::STATE_SUCCEEDED, $verifyOk['state'] ?? null);
        self::assertSame(JobManager::STATE_FAILED, $deniedJob['state'] ?? null);

        self::assertFalse((bool) ($run1Arts['artifacts'][0]['cache_hit'] ?? true));
        self::assertTrue((bool) ($run2Arts['artifacts'][0]['cache_hit'] ?? false));

        // Verify tamper detection directly against the cache store.
        $cacheKey = (string) ($run1Arts['artifacts'][0]['cache_key'] ?? '');
        file_put_contents($cache->artifactPath($cacheKey, 'out.txt'), 'corrupted');
        self::assertFalse($cache->verify($cacheKey, $policy)['valid']);
        self::assertSame(1, $cache->prune(0));
    }

    private static function rmDirRecursive(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        foreach (scandir($dir) ?: [] as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $p = $dir . DIRECTORY_SEPARATOR . $item;
            if (is_dir($p) && !is_link($p)) {
                self::rmDirRecursive($p);
            } else {
                @unlink($p);
            }
        }
        @rmdir($dir);
    }
}
