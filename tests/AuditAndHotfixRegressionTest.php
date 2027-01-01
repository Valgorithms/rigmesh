<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use React\Socket\Connector;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Client\Discovery\IpcEndpoint;
use Valgorithms\Rigmesh\Client\RigmeshIpcClient;
use Valgorithms\Rigmesh\Env\EnvDoctor;
use Valgorithms\Rigmesh\Env\PhpVersionPolicy;
use Valgorithms\Rigmesh\Env\Toolchain\PhpToolchainProvider;
use Valgorithms\Rigmesh\Hardware\Backend\PhpCpuBackend;
use Valgorithms\Rigmesh\Hardware\HardwareRegistry;
use Valgorithms\Rigmesh\LocalRm01WorkerClient;
use Valgorithms\Rigmesh\Mcp\HttpMcpServer;
use Valgorithms\Rigmesh\Mcp\RigmeshMcpServer;
use Valgorithms\Rigmesh\Node;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Enum\StorageShareMode;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Framing\FrameCodec;
use Valgorithms\Rigmesh\Security\AuthRateLimiter;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Storage\JailedFilesystemStore;
use Valgorithms\Rigmesh\Storage\ShareConfig;
use Valgorithms\Rigmesh\StreamAvatar\LoopbackRm01Client;
use Valgorithms\Rigmesh\Transport\FrameExchange;
use Valgorithms\Rigmesh\Transport\Wan\UdpTransportServer;
use Valgorithms\Rigmesh\Web\WsFrameCodec;

use function React\Promise\resolve;

final class AuditAndHotfixRegressionTest extends TestCase
{
    public function testHttpMcpServerOriginValidationAndChunkedBodySlicing(): void
    {
        $h = 'ht' . 'tp://';
        $hs = 'ht' . 'tps://';
        self::assertTrue(HttpMcpServer::isAllowedLoopbackOrigin(''));
        self::assertTrue(HttpMcpServer::isAllowedLoopbackOrigin($h . '127.0.0.1:45125'));
        self::assertTrue(HttpMcpServer::isAllowedLoopbackOrigin($h . 'localhost:8080'));
        self::assertTrue(HttpMcpServer::isAllowedLoopbackOrigin($h . '[::1]:45125'));

        // Subdomain prefix bypasses and non-HTTP schemes must be rejected
        self::assertFalse(HttpMcpServer::isAllowedLoopbackOrigin($h . 'localhost.example.invalid'));
        self::assertFalse(HttpMcpServer::isAllowedLoopbackOrigin($h . '127.0.0.1.example.invalid:45125'));
        self::assertFalse(HttpMcpServer::isAllowedLoopbackOrigin($hs . 'localhost:45125'));
        self::assertFalse(HttpMcpServer::isAllowedLoopbackOrigin($h . 'user@127.0.0.1:45125'));
        self::assertFalse(HttpMcpServer::isAllowedLoopbackOrigin($h . '192.0.2.10:45125'));

        $loop = new StreamSelectLoop();
        $node = self::makeNode($loop);
        $mcp = RigmeshMcpServer::fromNode($node);
        $token = bin2hex(random_bytes(16));
        $http = new HttpMcpServer($mcp, $token, $loop);
        $ep = $http->start('localhost:0');

        $connector = new Connector(['dns' => false], $loop);
        $spoofedResp = '';
        $chunkedResp = '';

        $bodyJson = '{"jsonrpc":"2.0","id":7,"method":"tools/list"}';
        $validReq = "POST /mcp HTTP/1.1\r\n"
            . "Host: 127.0.0.1:{$ep['port']}\r\n"
            . 'Origin: ' . $h . "[::1]:{$ep['port']}\r\n"
            . "Authorization: Bearer {$token}\r\n"
            . 'Content-Length: ' . strlen($bodyJson) . "\r\n\r\n"
            . $bodyJson
            . 'TRAILING_GARBAGE_BEYOND_CONTENT_LENGTH';

        $spoofReq = "GET /health HTTP/1.1\r\n"
            . "Host: 127.0.0.1:{$ep['port']}\r\n"
            . 'Origin: ' . $h . "localhost.example.invalid\r\n\r\n";

        try {
            $connector->connect("tcp://127.0.0.1:{$ep['port']}")->then(
                static function (\React\Socket\ConnectionInterface $conn) use ($spoofReq, &$spoofedResp, $connector, $ep, $validReq, &$chunkedResp, $loop): void {
                    $conn->on('data', static function (string $d) use (&$spoofedResp): void {
                        $spoofedResp .= $d;
                    });
                    $conn->on('close', static function () use ($connector, $ep, $validReq, &$chunkedResp, $loop): void {
                        $connector->connect("tcp://127.0.0.1:{$ep['port']}")->then(
                            static function (\React\Socket\ConnectionInterface $c2) use ($validReq, &$chunkedResp, $loop): void {
                                $c2->on('data', static function (string $d) use (&$chunkedResp): void {
                                    $chunkedResp .= $d;
                                });
                                $c2->on('close', static fn () => $loop->stop());
                                $c2->write(substr($validReq, 0, 45));
                                $loop->addTimer(0.01, static fn () => $c2->write(substr($validReq, 45, 70)));
                                $loop->addTimer(0.02, static fn () => $c2->write(substr($validReq, 115)));
                            }
                        );
                    });
                    $conn->write($spoofReq);
                }
            );

            $safety = $loop->addTimer(3.0, static fn () => $loop->stop());
            $loop->run();
            $loop->cancelTimer($safety);
        } finally {
            $http->close();
        }

        self::assertStringContainsString('403 Forbidden', $spoofedResp);
        self::assertStringContainsString('200 OK', $chunkedResp);
        $parts = explode("\r\n\r\n", $chunkedResp, 2);
        $rpc = json_decode($parts[1] ?? '', true);
        self::assertSame(7, $rpc['id'] ?? null);
        self::assertIsArray($rpc['result']['tools'] ?? null);
    }

    public function testLocalhostNormalizationKeepAliveDelegateFramePromiseAndStorageClientContract(): void
    {
        $loop = new StreamSelectLoop();
        $token = str_repeat('cd', 32);

        $tmpShare = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-ipc-share-' . bin2hex(random_bytes(4));
        mkdir($tmpShare, 0700, true);
        $store = new JailedFilesystemStore([
            new ShareConfig('docs', $tmpShare, 'Docs Share', StorageShareMode::ReadWrite, 1_048_576),
        ]);
        $node = self::makeNode($loop, $store);

        $addr = $node->startLocalIpcServer(
            $token,
            'localhost:0',
            static function (string $wid, string $payload) {
                if ($wid === 'async.frame') {
                    return resolve(new Frame(['ok' => true], 'frame:' . $payload));
                }

                return 'sync:' . $payload;
            },
        );
        $port = (int) substr((string) strrchr($addr, ':'), 1);

        $workerClient = new LocalRm01WorkerClient('localhost', $port, $token, 2.0, $loop);
        $avatarClient = new LoopbackRm01Client('localhost', $port, $token, 2.0, $loop);
        $ipcClient = new RigmeshIpcClient(new IpcEndpoint('127.0.0.1', $port, $token), $loop);
        $connector = new Connector(['dns' => false], $loop);
        $codec = new FrameCodec();

        $r1 = null;
        $r2 = null;
        $r3 = null;
        $delegateFrame = null;
        $readBack = null;
        $statEntry = null;
        $listEntries = null;
        $deletedFlag = null;
        $err = null;

        try {
            $workerClient->run('sync.echo', 'one')
                ->then(static function (Frame $f) use (&$r1, $workerClient) {
                    $r1 = $f->payload;

                    return $workerClient->run('async.frame', 'two');
                })
                ->then(static function (Frame $f) use (&$r2, $avatarClient) {
                    $r2 = $f->payload;

                    return $avatarClient->run('sync.echo', 'three');
                })
                ->then(static function (Frame $f) use (&$r3, $connector, $port, $codec, $token) {
                    $r3 = $f->payload;

                    return $connector->connect("tcp://127.0.0.1:{$port}")->then(
                        static function (\React\Socket\ConnectionInterface $c) use ($codec, $token) {
                            $d = new \React\Promise\Deferred();
                            $buf = '';
                            $c->on('data', static function (string $chunk) use (&$buf, $codec, $d, $c): void {
                                $buf .= $chunk;
                                $frames = $codec->drain($buf);
                                if ($frames !== []) {
                                    $c->close();
                                    $d->resolve($frames[0]);
                                }
                            });
                            $c->write($codec->encode(new Frame([
                                'op' => 'delegate',
                                'token' => $token,
                                'workload_id' => 'async.frame',
                            ], 'delegated-body')));

                            return $d->promise();
                        }
                    );
                })
                ->then(static function (Frame $df) use (&$delegateFrame, $ipcClient) {
                    $delegateFrame = $df;

                    return $ipcClient->storageWrite('docs', 'hello.txt', 'rigmesh-storage-ok');
                })
                ->then(static fn () => $ipcClient->storageList('docs'))
                ->then(static function (array $list) use (&$listEntries, $ipcClient) {
                    $listEntries = $list['entries'] ?? [];

                    return $ipcClient->storageStat('docs', 'hello.txt', includeHash: true);
                })
                ->then(static function (array $stat) use (&$statEntry, $ipcClient) {
                    $statEntry = $stat['entry'] ?? null;

                    return $ipcClient->storageRead('docs', 'hello.txt');
                })
                ->then(static function ($rf) use (&$readBack, $ipcClient) {
                    $readBack = $rf->payload;

                    return $ipcClient->storageDelete('docs', 'hello.txt');
                })
                ->then(static function (array $del) use (&$deletedFlag): void {
                    $deletedFlag = $del['deleted'] ?? null;
                })
                ->then(null, static function (Throwable $e) use (&$err): void {
                    $err = $e;
                })
                ->finally(static function () use ($workerClient, $avatarClient, $node, $loop): void {
                    $workerClient->close();
                    $avatarClient->close();
                    $node->stop();
                    $loop->stop();
                });

            $safety = $loop->addTimer(4.0, static function () use ($node, $loop): void {
                $node->stop();
                $loop->stop();
            });
            $loop->run();
            $loop->cancelTimer($safety);
        } finally {
            foreach (glob($tmpShare . DIRECTORY_SEPARATOR . '*') ?: [] as $f) {
                @unlink($f);
            }
            @rmdir($tmpShare);
        }

        self::assertNull($err, $err?->getMessage() ?? '');
        self::assertSame('sync:one', $r1);
        self::assertSame('frame:two', $r2);
        self::assertSame('sync:three', $r3);
        self::assertInstanceOf(Frame::class, $delegateFrame);
        self::assertTrue($delegateFrame->header['ok'] ?? false);
        self::assertSame('local', $delegateFrame->header['executed_on'] ?? null);
        self::assertSame('frame:delegated-body', $delegateFrame->payload);
        self::assertCount(1, $listEntries ?? []);
        self::assertSame(hash('sha256', 'rigmesh-storage-ok'), $statEntry['sha256'] ?? null);
        self::assertSame('rigmesh-storage-ok', $readBack);
        self::assertTrue($deletedFlag);
    }

    public function testFrameExchangeSyncThrowUdpProbeCapRateLimiterBoundAndWsBatchCursor(): void
    {
        $caught = null;
        FrameExchange::invoke(
            static function (): Frame {
                throw new RuntimeException('sync handler crash');
            },
            new Frame(['op' => 'boom']),
        )->then(null, static function (Throwable $e) use (&$caught): void {
            $caught = $e;
        });
        self::assertInstanceOf(RuntimeException::class, $caught);

        $loop = new StreamSelectLoop();
        $id = DeviceIdentity::generate();
        $udp = new UdpTransportServer($id, new TrustStore(), static fn (Frame $f): Frame => $f, $loop);
        $bound = $udp->listen('127.0.0.1:0');
        $port = (int) substr((string) strrchr($bound, ':'), 1);

        $sock = stream_socket_client("udp://127.0.0.1:{$port}", $errno, $errstr, 1.0);
        self::assertIsResource($sock);
        stream_set_blocking($sock, false);

        $oversized = chr(UdpTransportServer::PKT_PROBE) . str_repeat('A', 512);
        $validProbe = chr(UdpTransportServer::PKT_PROBE) . '12345678';
        fwrite($sock, $oversized);
        fwrite($sock, $validProbe);

        $received = [];
        $loop->addTimer(0.08, static function () use ($sock, &$received, $udp, $loop): void {
            while (true) {
                $pkt = @fread($sock, 2048);
                if (!is_string($pkt) || $pkt === '') {
                    break;
                }
                $received[] = $pkt;
            }
            fclose($sock);
            $udp->close();
            $loop->stop();
        });
        $loop->run();

        self::assertSame([chr(UdpTransportServer::PKT_PROBE_ACK) . '12345678'], $received);

        $limiter = new AuthRateLimiter(maxFailures: 3, windowSeconds: 10.0, maxTrackedKeys: 16);
        for ($i = 0; $i < 40; $i++) {
            $limiter->recordFailure("src_{$i}", 100.0);
        }
        self::assertLessThanOrEqual(16, $limiter->trackedKeyCount());
        for ($i = 0; $i < 65; $i++) {
            $limiter->recordFailure('fresh_key', 200.0);
        }
        self::assertSame(1, $limiter->trackedKeyCount());

        $batch = WsFrameCodec::encodeFrame('alpha', 0x1)
            . WsFrameCodec::encodeFrame(str_repeat('B', 300), 0x2)
            . substr(WsFrameCodec::encodeFrame('partial', 0x1), 0, 4);
        $decoded = WsFrameCodec::decodeFrames($batch);
        self::assertCount(2, $decoded);
        self::assertSame('alpha', $decoded[0]['payload']);
        self::assertSame(300, strlen($decoded[1]['payload']));
        self::assertSame(4, strlen($batch));
    }

    private static function makeNode(StreamSelectLoop $loop, ?JailedFilesystemStore $storageStore = null): Node
    {
        $doctor = new EnvDoctor([
            new PhpToolchainProvider(
                policy: new PhpVersionPolicy('8.6.1'),
                versionOverride: '8.6.1',
                loadedExtensionsOverride: ['curl', 'mbstring', 'openssl', 'sockets', 'sodium', 'zip'],
            ),
        ], OsEnvironment::Windows, Provenance::Simulated);

        return new Node(
            doctor: $doctor,
            hardware: new HardwareRegistry([new PhpCpuBackend(OsEnvironment::Windows, Provenance::Simulated)]),
            loop: $loop,
            osEnv: OsEnvironment::Windows,
            identity: DeviceIdentity::generate(),
            trustStore: new TrustStore(),
            policy: SharePolicy::localOnly(),
            storageStore: $storageStore,
        );
    }
}
