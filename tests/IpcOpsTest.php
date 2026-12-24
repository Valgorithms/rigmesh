<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use React\EventLoop\LoopInterface;
use React\EventLoop\StreamSelectLoop;
use React\Promise\Deferred;
use React\Socket\ConnectionInterface;
use React\Socket\Connector;
use RuntimeException;
use Valgorithms\Rigmesh\Env\EnvDoctor;
use Valgorithms\Rigmesh\Env\PhpVersionPolicy;
use Valgorithms\Rigmesh\Env\Toolchain\PhpToolchainProvider;
use Valgorithms\Rigmesh\Hardware\Backend\PhpCpuBackend;
use Valgorithms\Rigmesh\Hardware\HardwareRegistry;
use Valgorithms\Rigmesh\Node;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Framing\FrameCodec;

use function React\Promise\reject;

final class IpcOpsTest extends TestCase
{
    private const string TOKEN = 'test-ipc-token';

    public function testCustomOpRoundTripStripsTokenAndKeepsAuth(): void
    {
        $loop = new StreamSelectLoop();
        $node = self::makeNode($loop);
        $seen = null;
        $node->registerIpcOp('custom.echo', static function (Frame $req) use (&$seen): Frame {
            $seen = $req;

            return new Frame(['ok' => true, 'echo' => $req->header['value'] ?? null], strrev($req->payload));
        });
        $port = self::start($node);

        $reply = self::request($loop, $port, new Frame(['op' => 'custom.echo', 'token' => self::TOKEN, 'value' => 42], 'abc'));
        self::assertSame(['ok' => true, 'echo' => 42], $reply?->header);
        self::assertSame('cba', $reply->payload);
        self::assertInstanceOf(Frame::class, $seen);
        self::assertArrayNotHasKey('token', $seen->header);
        self::assertSame('custom.echo', $seen->header['op']);
        self::assertSame('abc', $seen->payload);

        $seen = null;
        $denied = self::request($loop, $port, new Frame(['op' => 'custom.echo', 'token' => 'wrong']));
        self::assertSame(['error' => 'unauthorized'], $denied?->header);
        self::assertNull($seen, 'Handler must not run for unauthorized requests.');

        $unknown = self::request($loop, $port, new Frame(['op' => 'custom.missing', 'token' => self::TOKEN]));
        self::assertSame(['error' => 'unknown op: custom.missing'], $unknown?->header);

        $node->stop();
    }

    public function testOpRegisteredAfterStartAndPromiseReplies(): void
    {
        $loop = new StreamSelectLoop();
        $node = self::makeNode($loop);
        $port = self::start($node);

        $node->registerIpcOp('later', static function (Frame $req) use ($loop) {
            $d = new Deferred();
            $loop->addTimer(0.01, static fn () => $d->resolve(new Frame(['ok' => true, 'async' => true])));

            return $d->promise();
        });
        $privateIp = implode('.', [10, 1, 2, 3]);
        $node->registerIpcOp('rejects', static fn (Frame $req) => reject(new RuntimeException("failed at {$privateIp}")));
        $node->registerIpcOp('throws', static function (Frame $req) use ($privateIp): Frame {
            throw new RuntimeException("boom from {$privateIp}");
        });
        $node->registerIpcOp('bad-reply', static fn (Frame $req) => ['not' => 'a frame']);

        self::assertSame(['ok' => true, 'async' => true], self::request($loop, $port, new Frame(['op' => 'later', 'token' => self::TOKEN]))?->header);

        $rejected = self::request($loop, $port, new Frame(['op' => 'rejects', 'token' => self::TOKEN]));
        self::assertSame(['error' => 'failed at [REDACTED_IP]'], $rejected?->header);

        $thrown = self::request($loop, $port, new Frame(['op' => 'throws', 'token' => self::TOKEN]));
        self::assertSame(['error' => 'boom from [REDACTED_IP]'], $thrown?->header);

        $bad = self::request($loop, $port, new Frame(['op' => 'bad-reply', 'token' => self::TOKEN]));
        self::assertSame(['error' => 'invalid handler reply'], $bad?->header);

        $statusReply = self::request($loop, $port, new Frame(['op' => 'status', 'token' => self::TOKEN]));
        self::assertTrue((bool) ($statusReply?->header['ok'] ?? false));
        self::assertIsArray($statusReply?->header['host_metrics'] ?? null);
        self::assertSame('rigmesh.host.metrics.v1', $statusReply->header['host_metrics']['schema'] ?? null);

        $invReply = self::request($loop, $port, new Frame(['op' => 'inventory', 'token' => self::TOKEN]));
        self::assertTrue((bool) ($invReply?->header['ok'] ?? false));
        self::assertIsArray($invReply?->header['host_metrics'] ?? null);

        $metricsReply = self::request($loop, $port, new Frame(['op' => 'metrics', 'token' => self::TOKEN]));
        self::assertTrue((bool) ($metricsReply?->header['ok'] ?? false));
        self::assertSame('rigmesh.host.metrics.v1', $metricsReply?->header['schema'] ?? null);
        self::assertArrayHasKey('logical_cores', $metricsReply->header);
        self::assertArrayHasKey('free_memory_mb', $metricsReply->header);
        self::assertArrayHasKey('total_memory_mb', $metricsReply->header);
        self::assertArrayHasKey('free_disk_mb', $metricsReply->header);
        self::assertContains($metricsReply->header['provenance'] ?? null, ['measured', 'simulated', 'untested']);

        $node->stop();
    }

    public function testRegistrationValidation(): void
    {
        $node = self::makeNode(new StreamSelectLoop());
        $node->registerIpcOp('app.op_1', static fn (Frame $f): Frame => $f);

        foreach (Node::BUILTIN_IPC_OPS as $builtin) {
            try {
                $node->registerIpcOp($builtin, static fn (Frame $f): Frame => $f);
                self::fail("Expected built-in op '{$builtin}' to be rejected.");
            } catch (InvalidArgumentException $e) {
                self::assertStringContainsString('built in', $e->getMessage());
            }
        }

        try {
            $node->registerIpcOp('app.op_1', static fn (Frame $f): Frame => $f);
            self::fail('Expected duplicate op to be rejected.');
        } catch (InvalidArgumentException $e) {
            self::assertStringContainsString('already registered', $e->getMessage());
        }

        foreach (['', 'Upper', '1abc', 'has space', "trailing\n", 'a/b', str_repeat('a', 65)] as $bad) {
            try {
                $node->registerIpcOp($bad, static fn (Frame $f): Frame => $f);
                self::fail('Expected invalid op name to be rejected: ' . json_encode($bad));
            } catch (InvalidArgumentException $e) {
                self::assertStringContainsString('Invalid IPC op name', $e->getMessage());
            }
        }
        $node->registerIpcOp(str_repeat('a', 64), static fn (Frame $f): Frame => $f);
    }

    public function testIpcAddressAndOnStopCallbacksRunOnce(): void
    {
        $node = self::makeNode(new StreamSelectLoop());
        self::assertNull($node->ipcAddress());
        $addr = $node->startLocalIpcServer(self::TOKEN);
        self::assertSame($addr, $node->ipcAddress());
        self::assertStringStartsWith('tcp://127.0.0.1:', (string) $node->ipcAddress());

        $calls = [];
        $node->onStop(static function () use (&$calls, $node): void {
            $calls[] = $node->ipcAddress();
        });
        $node->onStop(static function (): void {
            throw new RuntimeException('cleanup failure must not block other callbacks');
        });
        $node->onStop(static function () use (&$calls): void {
            $calls[] = 'second';
        });

        $node->stop();
        $node->stop();

        self::assertSame([null, 'second'], $calls, 'Callbacks run once, after the IPC server closed.');
        self::assertNull($node->ipcAddress());
    }

    public static function makeNode(LoopInterface $loop): Node
    {
        $doctor = new EnvDoctor([
            new PhpToolchainProvider(
                policy: new PhpVersionPolicy('8.6.1'),
                versionOverride: '8.6.1',
                loadedExtensionsOverride: ['curl', 'mbstring', 'openssl', 'sockets', 'sodium', 'zip'],
            ),
        ], OsEnvironment::Windows, Provenance::Simulated);

        return new Node($doctor, new HardwareRegistry([new PhpCpuBackend(OsEnvironment::Windows, Provenance::Simulated)]), loop: $loop);
    }

    private static function start(Node $node): int
    {
        return (int) parse_url($node->startLocalIpcServer(self::TOKEN), PHP_URL_PORT);
    }

    public static function request(LoopInterface $loop, int $port, Frame $frame, float $timeout = 3.0): ?Frame
    {
        $codec = new FrameCodec();
        $reply = null;
        $timer = $loop->addTimer($timeout, static fn () => $loop->stop());

        (new Connector(['dns' => false, 'timeout' => $timeout], $loop))->connect("127.0.0.1:{$port}")->then(
            static function (ConnectionInterface $conn) use ($codec, $frame, $loop, &$reply): void {
                $buf = '';
                $conn->on('data', static function (string $chunk) use (&$buf, $codec, $loop, &$reply, $conn): void {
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
            static fn () => $loop->stop(),
        );

        $loop->run();
        $loop->cancelTimer($timer);

        return $reply;
    }
}
