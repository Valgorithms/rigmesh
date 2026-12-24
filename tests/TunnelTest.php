<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use React\Socket\ConnectionInterface;
use React\Socket\Connector;
use React\Socket\SocketServer;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Tunnel\TunnelClient;
use Valgorithms\Rigmesh\Tunnel\TunnelServer;

final class TunnelTest extends TestCase
{
    public function testEncryptedLoopbackEchoAllowsMultiChunkAndRefusesUnauthorizedTargets(): void
    {
        $loop = new StreamSelectLoop();
        $echo = new SocketServer('127.0.0.1:0', [], $loop);
        $echoPort = (int) parse_url((string) $echo->getAddress(), PHP_URL_PORT);
        $echo->on('connection', static function (ConnectionInterface $conn): void {
            $conn->on('data', static function (string $data) use ($conn): void {
                $conn->write($data);
            });
        });

        $blocked = new SocketServer('127.0.0.1:0', [], $loop);
        $blockedPort = (int) parse_url((string) $blocked->getAddress(), PHP_URL_PORT);
        $blockedHits = 0;
        $blocked->on('connection', static function (ConnectionInterface $conn) use (&$blockedHits): void {
            $blockedHits++;
            $conn->close();
        });

        $serverId = DeviceIdentity::generate();
        $ctlId = DeviceIdentity::generate();
        $obsId = DeviceIdentity::generate();

        $serverTrust = new TrustStore();
        $serverTrust->trust($ctlId->publicKey, 'controller', [CapabilityScope::Observe, CapabilityScope::Control]);
        $serverTrust->trust($obsId->publicKey, 'observer', [CapabilityScope::Observe]);

        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'server', [CapabilityScope::Control]);

        $policy = new SharePolicy(networkEnabled: true, enabledScopes: [CapabilityScope::Observe, CapabilityScope::Control]);
        $server = new TunnelServer($serverId, $serverTrust, $policy, [$echoPort], $loop);
        $serverAddr = $server->listen('127.0.0.1:0');

        // Authorized peer with multi-chunk payload written immediately on connect.
        $client = new TunnelClient($ctlId, $clientTrust, $loop);
        $fwd = $client->openForward($serverAddr, 0, $echoPort);
        $payload = str_repeat('RIGMESH-TUNNEL-DATA-', 5000); // 100 KB (> 64 KB chunk)
        $received = '';
        $timer = $loop->addTimer(5.0, static fn () => $loop->stop());

        (new Connector(['dns' => false, 'timeout' => 3.0], $loop))->connect('127.0.0.1:' . $fwd['local_port'])->then(
            static function (ConnectionInterface $conn) use ($payload, &$received, $loop): void {
                $conn->on('data', static function (string $chunk) use (&$received, $payload, $conn, $loop): void {
                    $received .= $chunk;
                    if (strlen($received) >= strlen($payload)) {
                        $conn->close();
                        $loop->stop();
                    }
                });
                $conn->write($payload);
            },
            static fn () => $loop->stop(),
        );
        $loop->run();
        $loop->cancelTimer($timer);
        self::assertSame($payload, $received);

        // Non-allowlisted target port must be refused without dialing the target.
        $badFwd = $client->openForward($serverAddr, 0, $blockedPort);
        $closed = false;
        $timer = $loop->addTimer(2.0, static fn () => $loop->stop());
        (new Connector(['dns' => false, 'timeout' => 2.0], $loop))->connect('127.0.0.1:' . $badFwd['local_port'])->then(
            static function (ConnectionInterface $conn) use (&$closed, $loop): void {
                $conn->on('close', static function () use (&$closed, $loop): void {
                    $closed = true;
                    $loop->stop();
                });
                $conn->write('nope');
            },
            static fn () => $loop->stop(),
        );
        $loop->run();
        $loop->cancelTimer($timer);
        self::assertTrue($closed);
        self::assertSame(0, $blockedHits);

        // Observe-only peer (missing Control scope) must be refused.
        $obsClient = new TunnelClient($obsId, $clientTrust, $loop);
        $obsFwd = $obsClient->openForward($serverAddr, 0, $echoPort);
        $obsData = '';
        $obsClosed = false;
        $timer = $loop->addTimer(2.0, static fn () => $loop->stop());
        (new Connector(['dns' => false, 'timeout' => 2.0], $loop))->connect('127.0.0.1:' . $obsFwd['local_port'])->then(
            static function (ConnectionInterface $conn) use (&$obsData, &$obsClosed, $loop): void {
                $conn->on('data', static function (string $chunk) use (&$obsData): void {
                    $obsData .= $chunk;
                });
                $conn->on('close', static function () use (&$obsClosed, $loop): void {
                    $obsClosed = true;
                    $loop->stop();
                });
                $conn->write('hello');
            },
            static fn () => $loop->stop(),
        );
        $loop->run();
        $loop->cancelTimer($timer);
        self::assertTrue($obsClosed);
        self::assertSame('', $obsData);

        $obsClient->closeAll();
        $client->closeAll();
        $server->close();
        $echo->close();
        $blocked->close();
        self::assertSame(0, $server->activeConnections());
        self::assertSame([], $client->forwards());
    }
}
