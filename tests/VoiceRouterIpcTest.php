<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use React\Socket\ConnectionInterface;
use React\Socket\Connector;
use Valgorithms\Rigmesh\Audio\Codec\AudioPacketCodec;
use Valgorithms\Rigmesh\Audio\Dsp\PcmMath;
use Valgorithms\Rigmesh\Audio\Model\AudioFrame;
use Valgorithms\Rigmesh\Audio\Model\AudioSampleFormat;
use Valgorithms\Rigmesh\Audio\Voice\ProximityVoiceRouter;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Framing\FrameCodec;

final class VoiceRouterIpcTest extends TestCase
{
    private function ipcCall(string $addr, string $token, array $header): array
    {
        $uri = str_starts_with($addr, 'tcp://') ? $addr : 'tcp://' . $addr;
        $errno = 0;
        $errstr = '';
        $stream = @stream_socket_client($uri, $errno, $errstr, 3.0);
        self::assertIsResource($stream, "Failed connecting to {$uri}: {$errstr}");
        stream_set_timeout($stream, 3);
        $codec = new FrameCodec();
        $header['token'] = $token;
        fwrite($stream, $codec->encode(new Frame($header)));
        $raw = stream_get_contents($stream);
        fclose($stream);
        self::assertIsString($raw);
        $frames = $codec->drain($raw);
        self::assertCount(1, $frames);

        return $frames[0]->header;
    }

    public function testIpcOpsRosterGrantStatusAndRevokeWithAdversarialIsolation(): void
    {
        $loop = new StreamSelectLoop();
        $node = IpcOpsTest::makeNode($loop);
        $router = $node->voiceRouter();
        $token = bin2hex(random_bytes(32));
        $ipcAddr = $node->startLocalIpcServer($token);
        $voiceAddr = $node->startVoiceRouterServer('127.0.0.1:0');

        // Drive client IPC calls in a separate child process? No — just invoke handler directly
        // for synchronous IPC ops, plus a loopback TCP check against the real Node IPC server.
        $tokA = str_repeat('a', 32);
        $tokB = str_repeat('b', 32);
        $tokE = str_repeat('e', 32);

        $connector = new Connector(['tls' => false, 'dns' => false], $loop);
        $codec = new FrameCodec();
        $results = [];

        $sendIpc = static function (string $key, array $header) use ($connector, $ipcAddr, $token, $codec, &$results): \React\Promise\PromiseInterface {
            $header['token'] = $token;

            return $connector->connect($ipcAddr)->then(static function (ConnectionInterface $conn) use ($key, $header, $codec, &$results): void {
                $buf = '';
                $conn->on('data', static function (string $chunk) use (&$buf, $codec, $key, &$results, $conn): void {
                    $buf .= $chunk;
                    $frames = $codec->drain($buf);
                    if ($frames !== []) {
                        $results[$key] = $frames[0]->header;
                        $conn->close();
                    }
                });
                $conn->write($codec->encode(new Frame($header)));
            });
        };

        $sendIpc('roster', [
            'op' => 'voice_router_roster',
            'world' => 'tdm',
            'gen' => 1,
            'members' => [
                ['ckey' => 'alice', 'user_id' => '1001', 'team' => 'red'],
                ['ckey' => 'bob', 'user_id' => '1002', 'team' => 'red'],
                ['ckey' => 'eve', 'user_id' => '1003', 'team' => 'blue'],
            ],
            'matrix' => [
                ['s' => '1001', 'l' => '1002', 'g' => 90, 'm' => 0, 'c' => 'p'],
            ],
        ])->then(static fn () => $sendIpc('grant_a', [
            'op' => 'voice_router_grant',
            'world' => 'tdm',
            'ckey' => 'alice',
            'user_id' => '1001',
            'session_token' => $tokA,
        ]))->then(static fn () => $sendIpc('grant_b', [
            'op' => 'voice_router_grant',
            'world' => 'tdm',
            'ckey' => 'bob',
            'user_id' => '1002',
            'session_token' => $tokB,
        ]))->then(static fn () => $sendIpc('grant_e', [
            'op' => 'voice_router_grant',
            'world' => 'tdm',
            'ckey' => 'eve',
            'user_id' => '1003',
            'session_token' => $tokE,
        ]))->then(static fn () => $sendIpc('status', [
            'op' => 'voice_router_status',
        ]))->then(static function () use ($loop, $router, $sendIpc, &$results): void {
            $loop->addTimer(0.15, static function () use ($loop, $router, $sendIpc, &$results): void {
                $frame = new AudioFrame(
                    streamId: 1,
                    seq: 1,
                    codec: AudioSampleFormat::S16le,
                    sampleRateHz: 48_000,
                    channels: 1,
                    frameCount: 160,
                    ptsUs: 10_000,
                    flags: 0,
                    payload: PcmMath::floatsToS16le(array_fill(0, 160, 0.25)),
                );
                $routed = $router->routeFrame('tdm', '1001', $frame, 'proximity');
                $results['routed_before'] = array_map('strval', array_keys($routed));
                $sendIpc('revoke', [
                    'op' => 'voice_router_revoke',
                    'world' => 'tdm',
                    'user_id' => '1002',
                ]);
                $loop->addTimer(0.15, static function () use ($loop, $router, $frame, &$results): void {
                    $results['routed_after'] = array_keys($router->routeFrame('tdm', '1001', $frame, 'proximity'));
                    $loop->stop();
                });
            });
        });

        $loop->addTimer(2.0, static function () use ($loop): void {
            $loop->stop();
        });
        $loop->run();
        $node->stop();

        self::assertTrue($results['roster']['ok'] ?? false);
        self::assertSame(3, $results['roster']['members'] ?? null);
        self::assertSame(1, $results['roster']['edges'] ?? null);
        self::assertTrue($results['grant_a']['ok'] ?? false);
        self::assertTrue($results['grant_b']['ok'] ?? false);
        self::assertTrue($results['grant_e']['ok'] ?? false);
        self::assertTrue($results['status']['ok'] ?? false);
        self::assertTrue($results['status']['listening'] ?? false);
        self::assertSame($voiceAddr, $results['status']['address'] ?? null);
        self::assertSame(['1002'], $results['routed_before'] ?? null);
        self::assertTrue($results['revoke']['revoked'] ?? false);
        self::assertSame([], $results['routed_after'] ?? null);
    }
}
