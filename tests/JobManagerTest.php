<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use RuntimeException;
use Valgorithms\Rigmesh\Env\EnvDoctor;
use Valgorithms\Rigmesh\Env\PhpVersionPolicy;
use Valgorithms\Rigmesh\Env\Toolchain\PhpToolchainProvider;
use Valgorithms\Rigmesh\Hardware\Backend\PhpCpuBackend;
use Valgorithms\Rigmesh\Hardware\HardwareRegistry;
use Valgorithms\Rigmesh\Jobs\JobManager;
use Valgorithms\Rigmesh\Node;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Transport\TcpTransportClient;

final class JobManagerTest extends TestCase
{
    private const string TOKEN = 'test-job-ipc-token';

    /** @var list<string> */
    private array $tempDirs = [];

    protected function tearDown(): void
    {
        foreach ($this->tempDirs as $dir) {
            if (!is_dir($dir)) {
                continue;
            }
            foreach (glob($dir . DIRECTORY_SEPARATOR . '*') ?: [] as $f) {
                @unlink($f);
            }
            @rmdir($dir);
        }
        $this->tempDirs = [];
    }

    public function testLifecyclePersistenceReloadAndSymlinkRefusal(): void
    {
        $dir = $this->makeTempDir();
        $stateFile = $dir . DIRECTORY_SEPARATOR . 'jobs.json';

        $mgr = new JobManager($stateFile, maxLogLines: 5, defaultTimeoutSeconds: 120);
        self::assertTrue($mgr->isPersistent());

        $submitted = $mgr->submit(
            workloadId: 'render.scene',
            params: ['frames' => 24, 'api_key' => 'super-secret-value', 'local_path' => '/home/alice/project'],
            jobId: 'job_life_1',
            initialLog: 'queued at ' . implode('.', [192, 0, 2, 10]),
            nowUnix: 1_000,
        );
        self::assertSame(JobManager::STATE_QUEUED, $submitted['state']);
        self::assertSame('[REDACTED]', $submitted['params']['api_key']);
        self::assertSame('[REDACTED]', $submitted['params']['local_path']);

        $started = $mgr->start('job_life_1', 'peer_worker_1', nowUnix: 1_005);
        self::assertSame(JobManager::STATE_RUNNING, $started['state']);
        self::assertSame('peer_worker_1', $started['executed_peer_id']);

        $hb = $mgr->heartbeat('job_life_1', nowUnix: 1_020, statusMessage: 'frame 12/24 /home/bob/out.bin');
        self::assertSame(1_020, $hb['heartbeat_at_unix']);
        self::assertStringNotContainsString('bob', (string) $hb['status_message']);

        // CheckpointSyncService-compatible artifact metadata.
        $art = $mgr->attachArtifacts('job_life_1', [
            'ok' => true,
            'committed' => true,
            'checkpoint_id' => 'ckpt-001',
            'marker_present' => true,
            'files_count' => 3,
            'total_bytes' => 4096,
            'provenance' => 'measured',
            'secret_token' => 'should-redact',
            'host_path' => '/home/alice/ckpt',
        ], nowUnix: 1_025);
        self::assertSame('checkpoint', $art['kind']);
        self::assertSame('[REDACTED]', $art['secret_token']);
        self::assertSame('[REDACTED]', $art['host_path']);

        $completed = $mgr->complete('job_life_1', ['frames_done' => 24], nowUnix: 1_030);
        self::assertSame(JobManager::STATE_SUCCEEDED, $completed['state']);
        self::assertSame(1, $completed['artifact_count']);

        // Reload in a fresh manager instance.
        $reloaded = new JobManager($stateFile, maxLogLines: 5, defaultTimeoutSeconds: 120);
        $got = $reloaded->status('job_life_1');
        self::assertNotNull($got);
        self::assertSame(JobManager::STATE_SUCCEEDED, $got['state']);
        self::assertSame(['frames_done' => 24], $got['result_summary']);
        $arts = $reloaded->artifacts('job_life_1');
        self::assertSame(1, $arts['count']);
        self::assertSame('ckpt-001', $arts['artifacts'][0]['checkpoint_id']);

        $logs = $reloaded->logs('job_life_1');
        self::assertStringContainsString('[REDACTED_IP]', $logs['lines'][0]['message']);
    }

    public function testSymlinkRefusal(): void
    {
        $dir = $this->makeTempDir();
        $realTarget = $dir . DIRECTORY_SEPARATOR . 'real.json';
        file_put_contents($realTarget, '{}');
        $linkFile = $dir . DIRECTORY_SEPARATOR . 'link-jobs.json';
        if (!@symlink($realTarget, $linkFile)) {
            self::markTestSkipped('Symlink creation is not permitted in this environment.');
        }

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('symlink');
        new JobManager($linkFile);
    }

    public function testBoundedLogRingBufferAndSanitization(): void
    {
        $mgr = new JobManager(null, maxLogLines: 200);
        self::assertFalse($mgr->isPersistent());
        $mgr->submit('train.step', jobId: 'job_ring', nowUnix: 100);

        $fakeIp = implode('.', [198, 51, 100, 7]);
        for ($i = 1; $i <= 215; $i++) {
            $mgr->appendLog('job_ring', "line {$i} from {$fakeIp} /home/testuser/model.pt\r\n", nowUnix: 100 + $i);
        }

        $res = $mgr->logs('job_ring', limit: 200);
        self::assertSame(200, $res['total_retained']);
        self::assertSame(15, $res['dropped_count']);
        self::assertCount(200, $res['lines']);
        self::assertStringStartsWith('line 16 ', $res['lines'][0]['message']);
        self::assertStringStartsWith('line 215 ', $res['lines'][199]['message']);
        $encoded = (string) json_encode($res, JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString($fakeIp, $encoded);
        self::assertStringNotContainsString('testuser', $encoded);
        self::assertStringContainsString('[REDACTED_IP]', $encoded);
        self::assertStringContainsString('[REDACTED_USER]', $encoded);
    }

    public function testTimeoutSweepAndCancelCallbacks(): void
    {
        $mgr = new JobManager();
        $mgr->submit('work.wall', jobId: 'job_wall', timeoutSeconds: 30, nowUnix: 1_000);
        $mgr->submit('work.hb', jobId: 'job_hb', timeoutSeconds: 300, heartbeatTimeoutSeconds: 20, nowUnix: 1_000);
        $mgr->start('job_hb', nowUnix: 1_005);
        $mgr->heartbeat('job_hb', nowUnix: 1_010);
        $mgr->submit('work.cancel', jobId: 'job_cancel', timeoutSeconds: 300, nowUnix: 1_000);

        $fired = [];
        $mgr->onCancel('job_wall', static function (array $job) use (&$fired): void {
            $fired[] = $job['job_id'] . ':' . $job['state'];
        });
        $mgr->onCancel('job_hb', static function (array $job) use (&$fired): void {
            throw new RuntimeException('callback failure must not block other hooks');
        });
        $mgr->onCancel('job_hb', static function (array $job) use (&$fired): void {
            $fired[] = $job['job_id'] . ':' . $job['state'];
        });
        $mgr->onCancel('job_cancel', static function (array $job) use (&$fired): void {
            $fired[] = $job['job_id'] . ':' . $job['state'];
        });

        // Not overdue yet.
        self::assertSame([], $mgr->sweepTimeouts(nowUnix: 1_025));

        // Now wall timeout (1000+30=1030) and heartbeat timeout (1010+20=1030) trigger.
        $swept = $mgr->sweepTimeouts(nowUnix: 1_030);
        self::assertCount(2, $swept);
        self::assertSame(JobManager::STATE_TIMED_OUT, $mgr->status('job_wall')['state'] ?? null);
        self::assertSame(JobManager::STATE_TIMED_OUT, $mgr->status('job_hb')['state'] ?? null);
        self::assertSame(JobManager::STATE_QUEUED, $mgr->status('job_cancel')['state'] ?? null);

        $canceled = $mgr->cancel('job_cancel', 'user stopped', nowUnix: 1_035);
        self::assertSame(JobManager::STATE_CANCELED, $canceled['state']);
        self::assertFalse($canceled['already_terminal']);

        $repeat = $mgr->cancel('job_cancel', 'again', nowUnix: 1_040);
        self::assertTrue($repeat['already_terminal']);

        self::assertSame([
            'job_wall:timed_out',
            'job_hb:timed_out',
            'job_cancel:canceled',
        ], $fired);

        // Fail transition guard.
        $mgr->submit('work.fail', jobId: 'job_fail', nowUnix: 1_040);
        $failed = $mgr->fail('job_fail', 'boom');
        self::assertSame(JobManager::STATE_FAILED, $failed['state']);

        $this->expectException(InvalidArgumentException::class);
        $mgr->submit('work.dup', jobId: 'job_fail');
    }

    public function testIpcAndEncryptedR3NetworkScopeEnforcement(): void
    {
        $loop = new StreamSelectLoop();
        $jobs = new JobManager();

        $serverId = DeviceIdentity::generate();
        $obsId = DeviceIdentity::generate();
        $cmpId = DeviceIdentity::generate();
        $ctlId = DeviceIdentity::generate();

        $trust = new TrustStore();
        $trust->trust($obsId->publicKey, 'observer', [CapabilityScope::Observe]);
        $trust->trust($cmpId->publicKey, 'compute', [CapabilityScope::Observe, CapabilityScope::Compute]);
        $trust->trust($ctlId->publicKey, 'control', [CapabilityScope::Observe, CapabilityScope::Compute, CapabilityScope::Control]);

        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::Observe, CapabilityScope::Compute, CapabilityScope::Control],
        );

        $node = self::makeNode($loop, $serverId, $trust, $policy);
        $node->configureJobManager($jobs);
        // Reconfiguring must be idempotent.
        $node->configureJobManager($jobs);

        $ipcPort = (int) parse_url($node->startLocalIpcServer(self::TOKEN), PHP_URL_PORT);
        $netAddr = $node->startNetworkListener(static fn (Frame $f): Frame => new Frame(['error' => 'fallback']), '127.0.0.1:0');

        // IPC full flow.
        $status = IpcOpsTest::request($loop, $ipcPort, new Frame(['op' => 'status', 'token' => self::TOKEN]));
        self::assertTrue($status?->header['jobs_attached'] ?? false);

        $subIpc = IpcOpsTest::request($loop, $ipcPort, new Frame([
            'op' => 'job.submit',
            'token' => self::TOKEN,
            'job_id' => 'job_ipc_1',
            'workload_id' => 'encode.h264',
            'initial_log' => 'ipc started',
        ]));
        self::assertTrue($subIpc?->header['ok'] ?? false);
        $jobs->attachArtifacts('job_ipc_1', ['checkpoint_id' => 'ckpt-ipc', 'files_count' => 1, 'total_bytes' => 128]);

        $getIpc = IpcOpsTest::request($loop, $ipcPort, new Frame(['op' => 'job.status', 'token' => self::TOKEN, 'job_id' => 'job_ipc_1']));
        self::assertSame('queued', $getIpc?->header['job']['state'] ?? null);

        $logsIpc = IpcOpsTest::request($loop, $ipcPort, new Frame(['op' => 'job.logs', 'token' => self::TOKEN, 'job_id' => 'job_ipc_1']));
        self::assertSame('ipc started', $logsIpc?->header['lines'][0]['message'] ?? null);

        $artsIpc = IpcOpsTest::request($loop, $ipcPort, new Frame(['op' => 'job.artifacts', 'token' => self::TOKEN, 'job_id' => 'job_ipc_1']));
        self::assertSame('ckpt-ipc', $artsIpc?->header['artifacts'][0]['checkpoint_id'] ?? null);

        $cancelIpc = IpcOpsTest::request($loop, $ipcPort, new Frame(['op' => 'job.cancel', 'token' => self::TOKEN, 'job_id' => 'job_ipc_1', 'reason' => 'done']));
        self::assertSame('canceled', $cancelIpc?->header['job']['state'] ?? null);

        // Encrypted R3 network scope enforcement.
        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'server', [CapabilityScope::Observe]);
        $obsClient = new TcpTransportClient($netAddr, $obsId, $clientTrust, 3.0, $loop);
        $cmpClient = new TcpTransportClient($netAddr, $cmpId, $clientTrust, 3.0, $loop);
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

        // Observe cannot submit (requires compute).
        $obsSubmit = $send($obsClient, new Frame(['op' => 'job.submit', 'workload_id' => 'denied.job']));
        self::assertNotNull($obsSubmit['error']);
        self::assertStringContainsString("not granted scope 'compute'", $obsSubmit['error']);

        // Compute can submit.
        $cmpSubmit = $send($cmpClient, new Frame(['op' => 'job.submit', 'job_id' => 'job_net_1', 'workload_id' => 'net.job']));
        self::assertNull($cmpSubmit['error']);
        self::assertTrue($cmpSubmit['frame']?->header['ok'] ?? false);
        self::assertSame($cmpId->peerId, $cmpSubmit['frame']?->header['job']['submitted_by_peer'] ?? null);

        // Observe can read status, logs, artifacts.
        $obsStatus = $send($obsClient, new Frame(['op' => 'job.status', 'job_id' => 'job_net_1']));
        self::assertNull($obsStatus['error']);
        self::assertSame('queued', $obsStatus['frame']?->header['job']['state'] ?? null);

        $obsLogs = $send($obsClient, new Frame(['op' => 'job.logs', 'job_id' => 'job_net_1']));
        self::assertNull($obsLogs['error']);
        self::assertTrue($obsLogs['frame']?->header['ok'] ?? false);

        $obsArts = $send($obsClient, new Frame(['op' => 'job.artifacts', 'job_id' => 'job_net_1']));
        self::assertNull($obsArts['error']);
        self::assertTrue($obsArts['frame']?->header['ok'] ?? false);

        // Compute (without control) cannot cancel.
        $cmpCancel = $send($cmpClient, new Frame(['op' => 'job.cancel', 'job_id' => 'job_net_1']));
        self::assertNotNull($cmpCancel['error']);
        self::assertStringContainsString("not granted scope 'control'", $cmpCancel['error']);

        // Control can cancel.
        $ctlCancel = $send($ctlClient, new Frame(['op' => 'job.cancel', 'job_id' => 'job_net_1', 'reason' => 'net_cancel']));
        self::assertNull($ctlCancel['error']);
        self::assertSame('canceled', $ctlCancel['frame']?->header['job']['state'] ?? null);

        $node->stop();
    }

    private function makeTempDir(): string
    {
        $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-jobs-test-' . bin2hex(random_bytes(5));
        mkdir($dir, 0700, true);
        $this->tempDirs[] = $dir;

        return $dir;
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
}
