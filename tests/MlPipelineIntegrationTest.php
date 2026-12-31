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
use Valgorithms\Rigmesh\Ml\Job\MlJobRunner;
use Valgorithms\Rigmesh\Ml\Model\ModelDescriptor;
use Valgorithms\Rigmesh\Ml\Model\ModelFormat;
use Valgorithms\Rigmesh\Ml\Model\ModelRegistry;
use Valgorithms\Rigmesh\Ml\Policy\MlPolicy;
use Valgorithms\Rigmesh\Ml\Runtime\InferenceRequest;
use Valgorithms\Rigmesh\Ml\Runtime\InferenceResult;
use Valgorithms\Rigmesh\Ml\Runtime\LoopbackMlWorkerClient;
use Valgorithms\Rigmesh\Ml\Runtime\PhpLinearBackend;
use Valgorithms\Rigmesh\Ml\Tensor\TensorBuffer;
use Valgorithms\Rigmesh\Node;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Service\IpcService;

final class MlPipelineIntegrationTest extends TestCase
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

    public function testEndToEndMlJobsPolicyAndLivePythonRm01Parity(): void
    {
        $loop = new StreamSelectLoop();
        $stateDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-ml-int-s-' . bin2hex(random_bytes(5));
        $modelDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-ml-int-m-' . bin2hex(random_bytes(5));
        mkdir($stateDir, 0700, true);
        mkdir($modelDir, 0700, true);
        $this->tempDirs[] = $stateDir;
        $this->tempDirs[] = $modelDir;

        $json = (string) json_encode([
            'layers' => [
                ['weights' => [[1.0, 0.0], [0.0, 1.0]], 'bias' => [0.25, -0.25], 'activation' => 'relu'],
                ['weights' => [[1.0, -1.0], [-1.0, 1.0]], 'bias' => [0.0, 0.0], 'activation' => 'softmax'],
            ],
        ], JSON_THROW_ON_ERROR);
        $modelPath = $modelDir . DIRECTORY_SEPARATOR . 'tiny.json';
        file_put_contents($modelPath, $json);
        $sha = hash('sha256', $json);

        $tinyModel = new ModelDescriptor('tiny', '1.0.0', ModelFormat::JsonLinear, 'tiny.json', $sha, strlen($json), 'classification');
        $models = new ModelRegistry();
        $models->register($tinyModel);
        $models->register(new ModelDescriptor('tampered', '1.0.0', ModelFormat::JsonLinear, 'tiny.json', str_repeat('0', 64), strlen($json)));
        $models->register(new ModelDescriptor('unsafe_pickle', '1.0.0', ModelFormat::PyTorchPickle, 'tiny.json', $sha, strlen($json)));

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

        $policy = MlPolicy::jailed($modelDir);
        $jobs = new JobManager();
        $registry = new RunnerRegistry();
        MlJobRunner::registerAll($registry, $models, $policy);

        $dispatcher = new JobDispatcher($jobs, $registry, $loop, localPeerId: $node->identity->peerId, maxConcurrency: 2);
        $node->configureJobDispatcher($dispatcher);
        $dispatcher->start();

        $ipc = new IpcService($node, $stateDir, '127.0.0.1:0');
        $ipc->start();
        $client = RigmeshIpcClient::fromStateDir($stateDir, $loop, timeoutSeconds: 5.0);
        self::assertNotNull($client);

        $workloads = null;
        $listJob = null;
        $verOk = null;
        $verBad = null;
        $verPickle = null;
        $inferJob = null;
        $benchJob = null;
        $error = null;

        $client->jobWorkloads()
            ->then(static function (array $r) use (&$workloads, $client) {
                $workloads = $r;

                return $client->jobSubmit('ml.models.list', [], jobId: 'ml_i_list');
            })
            ->then(static fn () => $client->waitForJob('ml_i_list', 0.02, 5.0))
            ->then(static function (array $j) use (&$listJob, $client) {
                $listJob = $j;

                return $client->jobSubmit('ml.model.verify', ['model_id' => 'tiny'], jobId: 'ml_i_ok');
            })
            ->then(static fn () => $client->waitForJob('ml_i_ok', 0.02, 5.0))
            ->then(static function (array $j) use (&$verOk, $client) {
                $verOk = $j;

                return $client->jobSubmit('ml.model.verify', ['model_id' => 'tampered'], jobId: 'ml_i_bad');
            })
            ->then(static fn () => $client->waitForJob('ml_i_bad', 0.02, 5.0))
            ->then(static function (array $j) use (&$verBad, $client) {
                $verBad = $j;

                return $client->jobSubmit('ml.model.verify', ['model_id' => 'unsafe_pickle'], jobId: 'ml_i_pkl');
            })
            ->then(static fn () => $client->waitForJob('ml_i_pkl', 0.02, 5.0))
            ->then(static function (array $j) use (&$verPickle, $client) {
                $verPickle = $j;

                return $client->jobSubmit(
                    'ml.infer',
                    ['model_id' => 'tiny', 'inputs' => [['name' => 'input', 'shape' => [1, 2], 'values' => [1.5, 0.2]]]],
                    jobId: 'ml_i_infer',
                );
            })
            ->then(static fn () => $client->waitForJob('ml_i_infer', 0.02, 5.0))
            ->then(static function (array $j) use (&$inferJob, $client) {
                $inferJob = $j;

                return $client->jobSubmit(
                    'ml.benchmark',
                    ['model_id' => 'tiny', 'iterations' => 4, 'inputs' => [['name' => 'input', 'shape' => [1, 2], 'values' => [1.5, 0.2]]]],
                    jobId: 'ml_i_bench',
                );
            })
            ->then(static fn () => $client->waitForJob('ml_i_bench', 0.02, 5.0))
            ->then(static function (array $j) use (&$benchJob): void {
                $benchJob = $j;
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
        self::assertContains('ml.infer', $workloads['workloads'] ?? []);
        self::assertSame(JobManager::STATE_SUCCEEDED, $listJob['state'] ?? null);
        self::assertSame(JobManager::STATE_SUCCEEDED, $verOk['state'] ?? null);
        self::assertSame(JobManager::STATE_FAILED, $verBad['state'] ?? null);
        self::assertSame(JobManager::STATE_FAILED, $verPickle['state'] ?? null);
        self::assertSame(JobManager::STATE_SUCCEEDED, $inferJob['state'] ?? null);
        self::assertSame(JobManager::STATE_SUCCEEDED, $benchJob['state'] ?? null);

        // Live PHP <-> Python RM01 loopback parity check.
        $pyCmd = LoopbackMlWorkerClient::defaultPythonCommand();
        if (!LoopbackMlWorkerClient::isPython3Available($pyCmd)) {
            self::markTestSkipped('Python 3 runtime unavailable on this host (untested).');
        }
        $token = bin2hex(random_bytes(16));
        $script = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'components' . DIRECTORY_SEPARATOR . 'rigmesh-ml' . DIRECTORY_SEPARATOR . 'python' . DIRECTORY_SEPARATOR . 'rigmesh_ml_worker.py';
        $stdoutFile = $modelDir . DIRECTORY_SEPARATOR . 'worker.out';
        $stderrFile = $modelDir . DIRECTORY_SEPARATOR . 'worker.err';
        $env = array_merge($_ENV, getenv() ?: [], ['RIGMESH_ML_WORKER_TOKEN' => $token]);

        $pipes = [];
        $proc = proc_open(
            [...$pyCmd, $script, '--serve', '--host', '127.0.0.1', '--port', '0'],
            [0 => ['pipe', 'r'], 1 => ['file', $stdoutFile, 'wb'], 2 => ['file', $stderrFile, 'wb']],
            $pipes,
            null,
            $env,
            ['bypass_shell' => true],
        );
        self::assertIsResource($proc);
        if (isset($pipes[0]) && is_resource($pipes[0])) {
            fclose($pipes[0]);
        }

        try {
            $readyUri = '';
            $deadline = microtime(true) + 5.0;
            while (microtime(true) < $deadline) {
                $out = is_file($stdoutFile) ? (string) file_get_contents($stdoutFile) : '';
                if (preg_match('/^READY\s+(127\.0\.0\.1:\d+)\r?$/m', $out, $m) === 1) {
                    $readyUri = $m[1];
                    break;
                }
                usleep(25_000);
            }
            self::assertNotSame('', $readyUri);

            $mlLoop = new StreamSelectLoop();
            $mlClient = new LoopbackMlWorkerClient($readyUri, $token, timeoutSeconds: 5.0, loop: $mlLoop);
            $req = new InferenceRequest('tiny', [TensorBuffer::fromFloat32Array('input', [1.5, 0.2], [1, 2])]);
            $pyRes = null;
            $mlErr = null;

            $mlClient->loadModel($tinyModel, $modelPath)
                ->then(static fn () => $mlClient->infer($tinyModel, $modelPath, $req, $policy))
                ->then(static function (InferenceResult $r) use (&$pyRes, $mlClient) {
                    $pyRes = $r;

                    return $mlClient->shutdown();
                })
                ->then(null, static function (Throwable $e) use (&$mlErr): void {
                    $mlErr = $e;
                })
                ->finally(static fn () => $mlLoop->stop());

            $safety2 = $mlLoop->addTimer(10.0, static fn () => $mlLoop->stop());
            $mlLoop->run();
            $mlLoop->cancelTimer($safety2);

            self::assertNull($mlErr, $mlErr?->getMessage() ?? '');
            self::assertInstanceOf(InferenceResult::class, $pyRes);

            $phpRes = null;
            (new PhpLinearBackend())->infer($tinyModel, $modelPath, $req, $policy)->then(static function (InferenceResult $r) use (&$phpRes): void {
                $phpRes = $r;
            });
            self::assertInstanceOf(InferenceResult::class, $phpRes);

            $a = $pyRes->outputs[0]->toFloat32Array();
            $b = $phpRes->outputs[0]->toFloat32Array();
            self::assertEqualsWithDelta($b[0], $a[0], 1e-5);
            self::assertEqualsWithDelta($b[1], $a[1], 1e-5);
        } finally {
            $status = proc_get_status($proc);
            if ($status['running']) {
                @proc_terminate($proc);
            }
            proc_close($proc);
        }
    }
}
