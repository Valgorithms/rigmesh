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
use Valgorithms\Rigmesh\Jobs\CommandSpec;
use Valgorithms\Rigmesh\Jobs\JobDispatcher;
use Valgorithms\Rigmesh\Jobs\JobManager;
use Valgorithms\Rigmesh\Jobs\RunnerRegistry;
use Valgorithms\Rigmesh\Jobs\TcpRemoteJobForwarder;
use Valgorithms\Rigmesh\Node;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Service\IpcService;

final class JobExecutionIntegrationTest extends TestCase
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

    public function testLocalNodeJobExecutionViaRigmeshClientPhp(): void
    {
        $loop = new StreamSelectLoop();
        $stateDir = $this->makeTempDir();

        $node = self::makeNode($loop, DeviceIdentity::generate(), new TrustStore(), SharePolicy::localOnly());
        $jobs = new JobManager($stateDir . DIRECTORY_SEPARATOR . 'jobs.json');
        $registry = new RunnerRegistry();
        $registry->registerCommand(new CommandSpec(
            workloadId: 'php.greet',
            argv: [PHP_BINARY, '-r', 'echo "local job ok\n";'],
        ), $loop, pollIntervalSeconds: 0.02);

        $dispatcher = new JobDispatcher($jobs, $registry, $loop, localPeerId: $node->identity->peerId, maxConcurrency: 1, timeoutSweepIntervalSeconds: 0.2);
        $node->configureJobDispatcher($dispatcher);
        $dispatcher->start();

        $ipc = new IpcService($node, $stateDir, '127.0.0.1:0');
        $ipc->start();

        $client = RigmeshIpcClient::fromStateDir($stateDir, $loop, timeoutSeconds: 5.0);
        self::assertNotNull($client);

        $workloads = null;
        $waited = null;
        $logs = null;
        $error = null;

        $client->jobWorkloads()
            ->then(static function (array $r) use (&$workloads, $client) {
                $workloads = $r;

                return $client->jobSubmit('php.greet', jobId: 'job_local_client_1');
            })
            ->then(static function () use ($client) {
                return $client->waitForJob('job_local_client_1', pollIntervalSeconds: 0.03, maxWaitSeconds: 5.0);
            })
            ->then(static function (array $job) use (&$waited, $client) {
                $waited = $job;

                return $client->jobLogs('job_local_client_1');
            })
            ->then(static function (array $res) use (&$logs): void {
                $logs = $res;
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
        self::assertSame(['php.greet'], $workloads['workloads'] ?? null);
        self::assertSame(JobManager::STATE_SUCCEEDED, $waited['state'] ?? null);
        $messages = array_column($logs['lines'] ?? [], 'message');
        self::assertContains('local job ok', $messages);
    }

    public function testTwoNodeEncryptedRemoteJobExecutionAndCancel(): void
    {
        $loop = new StreamSelectLoop();
        $stateDirA = $this->makeTempDir();

        $idA = DeviceIdentity::generate();
        $idB = DeviceIdentity::generate();

        $scopes = [CapabilityScope::Observe, CapabilityScope::Compute, CapabilityScope::Control];
        $trustA = new TrustStore();
        $trustA->trust($idB->publicKey, 'worker-b', $scopes);
        $trustB = new TrustStore();
        $trustB->trust($idA->publicKey, 'controller-a', $scopes);

        $policyA = new SharePolicy(networkEnabled: true, enabledScopes: $scopes);
        $policyB = new SharePolicy(networkEnabled: true, enabledScopes: $scopes);

        // Node B (worker): runs real PHP child processes over encrypted TCP.
        $nodeB = self::makeNode($loop, $idB, $trustB, $policyB);
        $jobsB = new JobManager();
        $regB = new RunnerRegistry();
        $regB->registerCommand(new CommandSpec(
            workloadId: 'remote.echo',
            argv: [PHP_BINARY, '-r', 'echo "hello from worker B\n";'],
        ), $loop, pollIntervalSeconds: 0.02);
        $regB->registerCommand(new CommandSpec(
            workloadId: 'remote.sleep',
            argv: [PHP_BINARY, '-r', 'echo "sleeping on B\n"; flush(); sleep(30);'],
        ), $loop, pollIntervalSeconds: 0.02);

        $dispB = new JobDispatcher($jobsB, $regB, $loop, localPeerId: $idB->peerId, maxConcurrency: 2, timeoutSweepIntervalSeconds: 0.2);
        $nodeB->configureJobDispatcher($dispB);
        $dispB->start();
        $netAddrB = $nodeB->startNetworkListener(static fn ($f) => $f, '127.0.0.1:0');
        $endpointB = preg_replace('#^tcp://#', '', $netAddrB) ?: '';

        // Node A (controller): NO local runners; forwards jobs to Node B via TcpRemoteJobForwarder.
        $nodeA = self::makeNode($loop, $idA, $trustA, $policyA);
        $jobsA = new JobManager();
        $forwarderA = new TcpRemoteJobForwarder(
            identity: $idA,
            trustStore: $trustA,
            endpointProvider: static fn (): array => [$idB->peerId => $endpointB],
            loop: $loop,
            defaultPeerId: $idB->peerId,
            rpcTimeoutSeconds: 5.0,
            pollIntervalSeconds: 0.05,
        );
        $dispA = new JobDispatcher($jobsA, new RunnerRegistry(), $loop, $forwarderA, localPeerId: $idA->peerId, maxConcurrency: 2, timeoutSweepIntervalSeconds: 0.2);
        $nodeA->configureJobDispatcher($dispA);
        $dispA->start();

        $ipcA = new IpcService($nodeA, $stateDirA, '127.0.0.1:0');
        $ipcA->start();
        $clientA = RigmeshIpcClient::fromStateDir($stateDirA, $loop, timeoutSeconds: 5.0);
        self::assertNotNull($clientA);

        $echoDone = null;
        $echoLogs = null;
        $cancelReply = null;
        $remoteJobIdForCancel = null;
        $error = null;
        $cancelStart = 0.0;

        $clientA->jobSubmit('remote.echo', jobId: 'job_a_echo', targetPeer: $idB->peerId)
            ->then(static fn () => $clientA->waitForJob('job_a_echo', pollIntervalSeconds: 0.04, maxWaitSeconds: 6.0))
            ->then(static function (array $job) use (&$echoDone, $clientA) {
                $echoDone = $job;

                return $clientA->jobLogs('job_a_echo');
            })
            ->then(static function (array $res) use (&$echoLogs, $clientA, $idB) {
                $echoLogs = $res;

                return $clientA->jobSubmit('remote.sleep', jobId: 'job_a_sleep', targetPeer: $idB->peerId);
            })
            ->then(static function () use ($loop, $jobsA, $clientA, &$remoteJobIdForCancel, &$cancelStart) {
                $deferred = new \React\Promise\Deferred();
                $timer = $loop->addPeriodicTimer(0.04, static function () use (&$timer, $loop, $jobsA, $clientA, &$remoteJobIdForCancel, &$cancelStart, $deferred): void {
                    $st = $jobsA->status('job_a_sleep');
                    if (is_string($st['remote_job_id'] ?? null) && $st['remote_job_id'] !== '') {
                        $loop->cancelTimer($timer);
                        $remoteJobIdForCancel = $st['remote_job_id'];
                        $cancelStart = microtime(true);
                        $clientA->jobCancel('job_a_sleep', 'remote stop test')->then(
                            static fn (array $r) => $deferred->resolve($r),
                            static fn (Throwable $e) => $deferred->reject($e),
                        );
                    }
                });

                return $deferred->promise();
            })
            ->then(static function (array $res) use (&$cancelReply, $loop) {
                $cancelReply = $res;
                $deferred = new \React\Promise\Deferred();
                $loop->addTimer(0.2, static fn () => $deferred->resolve(true));

                return $deferred->promise();
            })
            ->then(null, static function (Throwable $e) use (&$error): void {
                $error = $e;
            })
            ->finally(static function () use ($nodeA, $nodeB, $loop): void {
                $nodeA->stop();
                $nodeB->stop();
                $loop->stop();
            });

        $safety = $loop->addTimer(12.0, static function () use ($nodeA, $nodeB, $loop): void {
            $nodeA->stop();
            $nodeB->stop();
            $loop->stop();
        });
        $loop->run();
        $loop->cancelTimer($safety);

        self::assertNull($error, $error?->getMessage() ?? '');
        self::assertSame(JobManager::STATE_SUCCEEDED, $echoDone['state'] ?? null);
        self::assertSame($idB->peerId, $echoDone['executed_peer_id'] ?? null);
        self::assertContains('hello from worker B', array_column($echoLogs['lines'] ?? [], 'message'));

        self::assertNotNull($remoteJobIdForCancel);
        self::assertSame(JobManager::STATE_CANCELED, $cancelReply['job']['state'] ?? null);
        self::assertSame(JobManager::STATE_CANCELED, $jobsB->status($remoteJobIdForCancel)['state'] ?? null);
        self::assertLessThan(8.0, microtime(true) - $cancelStart);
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
        $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-job-int-' . bin2hex(random_bytes(6));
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
