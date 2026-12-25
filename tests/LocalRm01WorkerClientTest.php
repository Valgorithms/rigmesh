<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use React\Socket\ConnectionInterface;
use React\Socket\SocketServer;
use Throwable;
use Valgorithms\Rigmesh\LocalRm01WorkerClient;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Framing\FrameCodec;
use Valgorithms\Rigmesh\Transport\Wan\StunCodec;

use function React\Promise\all;

final class LocalRm01WorkerClientTest extends TestCase
{
    public function testSequentialAndConcurrentRunsReuseSinglePersistentConnection(): void
    {
        $loop = new StreamSelectLoop();
        $codec = new FrameCodec();
        $token = 'worker-tok-' . bin2hex(random_bytes(8));
        $connects = 0;
        $requests = 0;

        $server = new SocketServer('127.0.0.1:0', [], $loop);
        $server->on('connection', static function (ConnectionInterface $conn) use (&$connects, &$requests, $codec, $token, $loop): void {
            $connects++;
            $buf = '';
            $conn->on('data', static function (string $chunk) use ($conn, &$buf, &$requests, $codec, $token, $loop): void {
                $buf .= $chunk;
                foreach ($codec->drain($buf) as $req) {
                    $requests++;
                    if (!hash_equals($token, (string) ($req->header['token'] ?? ''))) {
                        $conn->write($codec->encode(new Frame(['error' => 'unauthorized'])));

                        continue;
                    }
                    $payload = $req->payload;
                    $wid = (string) ($req->header['workload_id'] ?? '');
                    // Slight jitter on first concurrent request to verify serialization avoids interleaving.
                    $delay = $payload === 'c1' ? 0.03 : 0.0;
                    $send = static function () use ($conn, $codec, $wid, $payload): void {
                        $conn->write($codec->encode(new Frame(
                            ['ok' => true, 'workload_id' => $wid],
                            'ok:' . strtoupper($payload),
                        )));
                    };
                    if ($delay > 0.0) {
                        $loop->addTimer($delay, $send);
                    } else {
                        $send();
                    }
                }
            });
        });

        $port = $this->extractPort($server);
        $client = new LocalRm01WorkerClient('127.0.0.1', $port, $token, 2.0, $loop);

        $results = [];
        $error = null;

        try {
            $client->run('demo.w', 'seq1')
                ->then(static function (Frame $f) use (&$results, $client): \React\Promise\PromiseInterface {
                    $results['seq1'] = $f->payload;

                    return $client->run('demo.w', 'seq2');
                })
                ->then(static function (Frame $f) use (&$results, $client): \React\Promise\PromiseInterface {
                    $results['seq2'] = $f->payload;

                    return all([
                        'c1' => $client->run('demo.w', 'c1'),
                        'c2' => $client->run('demo.w', 'c2'),
                        'c3' => $client->run('demo.w', 'c3'),
                    ]);
                })
                ->then(
                    static function (array $batch) use (&$results, $loop): void {
                        foreach ($batch as $k => $frame) {
                            $results[$k] = $frame->payload;
                        }
                        $loop->stop();
                    },
                    static function (Throwable $e) use (&$error, $loop): void {
                        $error = $e;
                        $loop->stop();
                    },
                );

            $loop->addTimer(3.0, static fn () => $loop->stop());
            $loop->run();

            self::assertNull($error, $error?->getMessage() ?? '');
            self::assertSame(1, $connects, 'Expected sequential and concurrent runs to reuse one TCP connection.');
            self::assertSame(5, $requests);
            self::assertSame([
                'seq1' => 'ok:SEQ1',
                'seq2' => 'ok:SEQ2',
                'c1' => 'ok:C1',
                'c2' => 'ok:C2',
                'c3' => 'ok:C3',
            ], $results);
        } finally {
            $client->close();
            $client->close(); // idempotent
            $server->close();
        }
    }

    public function testTransparentOneShotReconnectAfterServerSideDisconnect(): void
    {
        $loop = new StreamSelectLoop();
        $codec = new FrameCodec();
        $token = 'worker-reconnect-' . bin2hex(random_bytes(8));
        $connects = 0;
        /** @var ConnectionInterface|null $lastConn */
        $lastConn = null;

        $server = new SocketServer('127.0.0.1:0', [], $loop);
        $server->on('connection', static function (ConnectionInterface $conn) use (&$connects, &$lastConn, $codec, $token): void {
            $connects++;
            $lastConn = $conn;
            $buf = '';
            $conn->on('data', static function (string $chunk) use ($conn, &$buf, &$connects, $codec, $token): void {
                $buf .= $chunk;
                foreach ($codec->drain($buf) as $req) {
                    if (!hash_equals($token, (string) ($req->header['token'] ?? ''))) {
                        $conn->end($codec->encode(new Frame(['error' => 'unauthorized'])));

                        return;
                    }
                    $conn->write($codec->encode(new Frame(
                        ['ok' => true, 'conn' => $connects],
                        'reply:' . $req->payload . ':' . $connects,
                    )));
                }
            });
        });

        $port = $this->extractPort($server);
        $client = new LocalRm01WorkerClient('127.0.0.1', $port, $token, 2.0, $loop);

        $first = null;
        $second = null;
        $third = null;
        $error = null;

        try {
            $client->run('demo.w', 'one')
                ->then(static function (Frame $f) use (&$first, &$lastConn, $client): \React\Promise\PromiseInterface {
                    $first = $f->payload;
                    // Force server-side disconnect immediately before next call (before client loop sees FIN).
                    $lastConn?->close();

                    return $client->run('demo.w', 'two');
                })
                ->then(static function (Frame $f) use (&$second, $client): \React\Promise\PromiseInterface {
                    $second = $f->payload;

                    return $client->run('demo.w', 'three');
                })
                ->then(
                    static function (Frame $f) use (&$third, $loop): void {
                        $third = $f->payload;
                        $loop->stop();
                    },
                    static function (Throwable $e) use (&$error, $loop): void {
                        $error = $e;
                        $loop->stop();
                    },
                );

            $loop->addTimer(3.0, static fn () => $loop->stop());
            $loop->run();

            self::assertNull($error, $error?->getMessage() ?? '');
            self::assertSame(2, $connects, 'Expected exactly one reconnect after server closed connection.');
            self::assertSame('reply:one:1', $first);
            self::assertSame('reply:two:2', $second);
            self::assertSame('reply:three:2', $third);
        } finally {
            $client->close();
            $server->close();
        }
    }

    public function testRejectsNonLoopbackHostsAndInvalidArguments(): void
    {
        foreach (['0.0.0.0', '192.0.2.10', 'example.invalid'] as $host) {
            try {
                new LocalRm01WorkerClient($host, 50123, 'tok');
                self::fail("Expected non-loopback host to be rejected: {$host}");
            } catch (InvalidArgumentException) {
                self::assertTrue(true);
            }
        }

        try {
            new LocalRm01WorkerClient('127.0.0.1', 0, 'tok');
            self::fail('Expected port 0 to be rejected.');
        } catch (InvalidArgumentException) {
            self::assertTrue(true);
        }

        try {
            new LocalRm01WorkerClient('127.0.0.1', 50123, '');
            self::fail('Expected empty token to be rejected.');
        } catch (InvalidArgumentException) {
            self::assertTrue(true);
        }
    }

    public function testBadTokenMalformedFrameTimeoutAndTokenRedaction(): void
    {
        $loop = new StreamSelectLoop();
        $codec = new FrameCodec();
        $secretToken = 'super-secret-worker-token-' . bin2hex(random_bytes(4));

        $server = new SocketServer('127.0.0.1:0', [], $loop);
        $server->on('connection', static function (ConnectionInterface $conn) use ($codec): void {
            $buf = '';
            $conn->on('data', static function (string $chunk) use ($conn, &$buf, $codec): void {
                $buf .= $chunk;
                foreach ($codec->drain($buf) as $req) {
                    $wid = (string) ($req->header['workload_id'] ?? '');
                    if ($wid === 'bad-auth') {
                        $echoedTok = (string) ($req->header['token'] ?? '');
                        $conn->end($codec->encode(new Frame(['error' => "unauthorized for {$echoedTok}"])));

                        return;
                    }
                    if ($wid === 'malformed') {
                        $conn->write('NOT-RM01-GARBAGE-BYTES');

                        return;
                    }
                    if ($wid === 'hang') {
                        // Intentionally never reply to trigger client timeout.
                        return;
                    }
                    $conn->write($codec->encode(new Frame(['ok' => true], 'recovered:' . $req->payload)));
                }
            });
        });

        $port = $this->extractPort($server);
        $client = new LocalRm01WorkerClient('127.0.0.1', $port, $secretToken, 0.25, $loop);

        $badAuthMsg = '';
        $malformedMsg = '';
        $timeoutMsg = '';
        $recoveredPayload = null;

        try {
            $client->run('bad-auth', 'a')->then(
                static fn () => null,
                static function (Throwable $e) use (&$badAuthMsg, $client): \React\Promise\PromiseInterface {
                    $badAuthMsg = $e->getMessage();

                    return $client->run('malformed', 'b');
                },
            )->then(
                static fn () => null,
                static function (Throwable $e) use (&$malformedMsg, $client): \React\Promise\PromiseInterface {
                    $malformedMsg = $e->getMessage();

                    return $client->run('hang', 'c');
                },
            )->then(
                static fn () => null,
                static function (Throwable $e) use (&$timeoutMsg, $client): \React\Promise\PromiseInterface {
                    $timeoutMsg = $e->getMessage();

                    return $client->run('ok', 'd');
                },
            )->then(
                static function (Frame $f) use (&$recoveredPayload, $loop): void {
                    $recoveredPayload = $f->payload;
                    $loop->stop();
                },
                static function () use ($loop): void {
                    $loop->stop();
                },
            );

            $loop->addTimer(3.0, static fn () => $loop->stop());
            $loop->run();

            self::assertStringContainsString('unauthorized', $badAuthMsg);
            self::assertStringContainsString('[REDACTED]', $badAuthMsg);
            self::assertStringNotContainsString($secretToken, $badAuthMsg);

            self::assertStringContainsString('invalid RM01 reply', $malformedMsg);
            self::assertStringNotContainsString($secretToken, $malformedMsg);

            self::assertStringContainsString('timed out', $timeoutMsg);
            self::assertStringNotContainsString($secretToken, $timeoutMsg);

            self::assertSame('recovered:d', $recoveredPayload);
        } finally {
            $client->close();
            $server->close();
        }
    }

    public function testCloseRejectsPendingAndInFlightRequests(): void
    {
        $loop = new StreamSelectLoop();
        $server = new SocketServer('127.0.0.1:0', [], $loop);
        $server->on('connection', static function (ConnectionInterface $conn): void {
            // Never respond.
        });

        $port = $this->extractPort($server);
        $client = new LocalRm01WorkerClient('127.0.0.1', $port, 'tok-close', 2.0, $loop);
        $errors = [];

        try {
            $p1 = $client->run('demo', '1')->then(null, static function (Throwable $e) use (&$errors): void {
                $errors[] = $e->getMessage();
            });
            $p2 = $client->run('demo', '2')->then(null, static function (Throwable $e) use (&$errors): void {
                $errors[] = $e->getMessage();
            });

            $loop->addTimer(0.05, static function () use ($client, $loop): void {
                $client->close();
                $loop->addTimer(0.05, static fn () => $loop->stop());
            });
            $loop->run();

            self::assertCount(2, $errors);
            foreach ($errors as $msg) {
                self::assertStringContainsString('closed', $msg);
                self::assertStringNotContainsString('tok-close', $msg);
            }
            unset($p1, $p2);
        } finally {
            $client->close();
            $server->close();
        }
    }

    private function extractPort(SocketServer $server): int
    {
        $addr = (string) preg_replace('#^tcp://#i', '', (string) $server->getAddress());
        [, $port] = StunCodec::splitHostPort($addr);

        return $port;
    }
}
