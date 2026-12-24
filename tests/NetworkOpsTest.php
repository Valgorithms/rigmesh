<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use Valgorithms\Rigmesh\Env\EnvDoctor;
use Valgorithms\Rigmesh\Env\PhpVersionPolicy;
use Valgorithms\Rigmesh\Env\Toolchain\PhpToolchainProvider;
use Valgorithms\Rigmesh\Hardware\Backend\PhpCpuBackend;
use Valgorithms\Rigmesh\Hardware\HardwareRegistry;
use Valgorithms\Rigmesh\Node;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Transport\TcpTransportClient;

final class NetworkOpsTest extends TestCase
{
    public function testScopedAndDynamicNetworkOps(): void
    {
        $loop = new StreamSelectLoop();
        $serverId = DeviceIdentity::generate();
        $observeId = DeviceIdentity::generate();
        $controlId = DeviceIdentity::generate();

        $serverTrust = new TrustStore();
        $serverTrust->trust($observeId->publicKey, 'observer', [CapabilityScope::Observe]);
        $serverTrust->trust($controlId->publicKey, 'controller', [CapabilityScope::Observe, CapabilityScope::Lifecycle, CapabilityScope::Control]);

        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::Observe, CapabilityScope::Lifecycle, CapabilityScope::Control],
        );

        $server = self::makeNetworkNode($loop, $serverId, $serverTrust, $policy);
        $server->registerNetworkOp('app.read', CapabilityScope::Observe, static fn (Frame $f, string $peer): Frame => new Frame(['ok' => true, 'op' => 'read', 'from' => $peer]));
        $server->registerNetworkOp('app.lifecycle', CapabilityScope::Lifecycle, static fn (Frame $f): Frame => new Frame(['ok' => true, 'op' => 'lifecycle']));
        $server->registerNetworkOp('app.dynamic', static function (Frame $f): CapabilityScope {
            return ($f->header['mode'] ?? 'read') === 'write' ? CapabilityScope::Control : CapabilityScope::Observe;
        }, static fn (Frame $f): Frame => new Frame(['ok' => true, 'mode' => $f->header['mode'] ?? 'read']));

        $addr = $server->startNetworkListener(static fn (Frame $f): Frame => new Frame(['error' => 'fallback']), '127.0.0.1:0');
        self::assertSame($addr, $server->networkAddress());

        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'server', [CapabilityScope::Observe]);

        $obsClient = new TcpTransportClient($addr, $observeId, $clientTrust, 3.0, $loop);
        $ctlClient = new TcpTransportClient($addr, $controlId, $clientTrust, 3.0, $loop);

        $send = static function (TcpTransportClient $client, Frame $frame) use ($loop): ?Frame {
            $out = null;
            $timer = $loop->addTimer(3.0, static fn () => $loop->stop());
            $client->sendFrame($frame)->then(
                static function (Frame $r) use (&$out, $loop): void {
                    $out = $r;
                    $loop->stop();
                },
                static function () use ($loop): void {
                    $loop->stop();
                },
            );
            $loop->run();
            $loop->cancelTimer($timer);

            return $out;
        };

        $readReply = $send($obsClient, new Frame(['op' => 'app.read']));
        self::assertTrue($readReply?->header['ok'] ?? false);
        self::assertSame($observeId->peerId, $readReply?->header['from'] ?? null);

        $lifeDenied = $send($obsClient, new Frame(['op' => 'app.lifecycle']));
        self::assertArrayHasKey('error', $lifeDenied?->header ?? []);

        $dynRead = $send($obsClient, new Frame(['op' => 'app.dynamic', 'mode' => 'read']));
        self::assertTrue($dynRead?->header['ok'] ?? false);

        $dynWriteDenied = $send($obsClient, new Frame(['op' => 'app.dynamic', 'mode' => 'write']));
        self::assertArrayHasKey('error', $dynWriteDenied?->header ?? []);

        $dynWriteOk = $send($ctlClient, new Frame(['op' => 'app.dynamic', 'mode' => 'write']));
        self::assertTrue($dynWriteOk?->header['ok'] ?? false);

        $serverTrust->revoke($observeId->peerId);
        $revoked = $send($obsClient, new Frame(['op' => 'app.read']));
        self::assertTrue($revoked === null || isset($revoked->header['error']));

        $server->stop();
        self::assertNull($server->networkAddress());
    }

    public function testNetworkOpRegistrationRejectsBuiltinsAndDuplicates(): void
    {
        $node = IpcOpsTest::makeNode(new StreamSelectLoop());
        $node->registerNetworkOp('app.custom', CapabilityScope::Observe, static fn (Frame $f): Frame => $f);
        foreach (Node::BUILTIN_NETWORK_OPS as $builtin) {
            try {
                $node->registerNetworkOp($builtin, CapabilityScope::Observe, static fn (Frame $f): Frame => $f);
                self::fail("Expected built-in network op '{$builtin}' to be rejected.");
            } catch (InvalidArgumentException) {
                self::addToAssertionCount(1);
            }
        }
        try {
            $node->registerNetworkOp('app.custom', CapabilityScope::Observe, static fn (Frame $f): Frame => $f);
            self::fail('Expected duplicate network op to be rejected.');
        } catch (InvalidArgumentException) {
            self::addToAssertionCount(1);
        }
    }

    private static function makeNetworkNode(StreamSelectLoop $loop, DeviceIdentity $id, TrustStore $trust, SharePolicy $policy): Node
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
