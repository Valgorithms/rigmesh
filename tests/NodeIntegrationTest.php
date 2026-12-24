<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use React\Promise\PromiseInterface;
use Valgorithms\Rigmesh\Discord\AuthorizationGate;
use Valgorithms\Rigmesh\Discord\MessagePublisherInterface;
use Valgorithms\Rigmesh\Env\EnvDoctor;
use Valgorithms\Rigmesh\Env\PhpVersionPolicy;
use Valgorithms\Rigmesh\Env\Toolchain\CommandResult;
use Valgorithms\Rigmesh\Env\Toolchain\CommandRunnerInterface;
use Valgorithms\Rigmesh\Env\Toolchain\ComposerToolchainProvider;
use Valgorithms\Rigmesh\Env\Toolchain\PhpToolchainProvider;
use Valgorithms\Rigmesh\Hardware\Backend\LoopbackWorkerClient;
use Valgorithms\Rigmesh\Hardware\Backend\PhpCpuBackend;
use Valgorithms\Rigmesh\Hardware\HardwareRegistry;
use Valgorithms\Rigmesh\Node;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;

use function React\Promise\resolve;

final class NodeIntegrationTest extends TestCase
{
    public function testAllEightComponentSubmodulesAreMounted(): void
    {
        $root = dirname(__DIR__);
        $expected = [
            'rigmesh-protocol',
            'rigmesh-env',
            'rigmesh-security',
            'rigmesh-placement',
            'rigmesh-hardware',
            'rigmesh-transport',
            'rigmesh-discord',
            'rigmesh-bench',
        ];

        foreach ($expected as $component) {
            self::assertDirectoryExists($root . DIRECTORY_SEPARATOR . 'components' . DIRECTORY_SEPARATOR . $component);
            self::assertFileExists($root . DIRECTORY_SEPARATOR . 'components' . DIRECTORY_SEPARATOR . $component . DIRECTORY_SEPARATOR . 'LICENSE');
        }
    }

    public function testNodeComposesEnvHardwareAndDiscordManagementOffline(): void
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

        $inv = null;
        $doc = null;
        $stopped = null;

        $node->commands->dispatch('owner-1', 'inventory')->then(static function (array $r) use (&$inv): void {
            $inv = $r;
        });
        $node->commands->dispatch('owner-1', 'doctor')->then(static function (array $r) use (&$doc): void {
            $doc = $r;
        });
        $node->commands->dispatch('owner-1', 'stop')->then(static function (array $r) use (&$stopped): void {
            $stopped = $r;
        });

        self::assertTrue($inv['ok']);
        self::assertSame(1, $inv['data']['device_count']);
        self::assertTrue($doc['ok']);
        self::assertTrue($doc['data']['healthy']);
        self::assertTrue($stopped['ok']);
        self::assertTrue($node->isStopped());
        self::assertCount(1, $logs);
        self::assertStringContainsString('graceful stop', $logs[0]);
    }

    public function testPhpLoopbackClientTalksToRealPythonWorkerOverRm01(): void
    {
        $python = self::findPython();
        if ($python === null) {
            self::markTestSkipped('No working Python 3 interpreter found for cross-language loopback test.');
        }

        $root = dirname(__DIR__);
        $workerScript = $root . DIRECTORY_SEPARATOR . 'components' . DIRECTORY_SEPARATOR . 'rigmesh-hardware' . DIRECTORY_SEPARATOR . 'python' . DIRECTORY_SEPARATOR . 'worker.py';
        $protocolPy = $root . DIRECTORY_SEPARATOR . 'components' . DIRECTORY_SEPARATOR . 'rigmesh-protocol' . DIRECTORY_SEPARATOR . 'python' . DIRECTORY_SEPARATOR . 'src';
        $token = bin2hex(random_bytes(16));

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
