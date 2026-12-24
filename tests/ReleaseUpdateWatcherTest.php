<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use PHPUnit\Framework\TestCase;
use React\EventLoop\Factory as LoopFactory;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\ReleaseUpdateWatcher;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Transport\TcpTransportClient;
use Valgorithms\Rigmesh\Transport\TcpTransportServer;

final class ReleaseUpdateWatcherTest extends TestCase
{
    public function testEtag304CachingAndNewerReleaseDetection(): void
    {
        $now = 1000;
        $calls = [];
        $step = 0;

        $watcher = new ReleaseUpdateWatcher(
            watchedRepositories: ['Valgorithms/rigmesh' => '0.15.0'],
            minIntervalSeconds: 300,
            httpGet: static function (string $url, ?string $etag) use (&$calls, &$step): array {
                $calls[] = ['url' => $url, 'etag' => $etag];
                $step++;
                if ($step === 1) {
                    return [
                        'status' => 200,
                        'body' => json_encode(['tag_name' => 'v0.15.0'], JSON_THROW_ON_ERROR),
                        'etag' => 'W/"etag-v0150"',
                    ];
                }
                if ($step === 2) {
                    return ['status' => 304, 'body' => '', 'etag' => null];
                }

                return [
                    'status' => 200,
                    'body' => json_encode(['tag_name' => 'v0.16.0'], JSON_THROW_ON_ERROR),
                    'etag' => 'W/"etag-v0160"',
                ];
            },
            clockSeconds: static function () use (&$now): int {
                return $now;
            },
        );

        $first = $watcher->check();
        self::assertTrue($first['checked']);
        self::assertSame('up_to_date', $first['status']);
        self::assertFalse($first['update_available']);
        self::assertNull($calls[0]['etag']);

        $now = 1100;
        $throttled = $watcher->check();
        self::assertFalse($throttled['checked']);
        self::assertSame('throttled', $throttled['status']);
        self::assertCount(1, $calls);

        $now = 1301;
        $notModified = $watcher->check();
        self::assertTrue($notModified['checked']);
        self::assertSame('not_modified', $notModified['status']);
        self::assertSame('W/"etag-v0150"', $calls[1]['etag']);

        $now = 1602;
        $newer = $watcher->check();
        self::assertTrue($newer['checked']);
        self::assertTrue($newer['update_available']);
        self::assertTrue($newer['should_restart']);
        self::assertSame('0.16.0', $newer['latest_version']);
        self::assertSame('v0.16.0', $newer['tag_name']);
        self::assertTrue($watcher->hasPendingUpdate());
    }

    public function testBusyDeferralDelaysRestartUntilIdle(): void
    {
        $now = 2000;
        $calls = 0;

        $watcher = new ReleaseUpdateWatcher(
            watchedRepositories: ['Valgorithms/rigmesh' => '0.15.0'],
            minIntervalSeconds: 300,
            httpGet: static function () use (&$calls): array {
                $calls++;

                return [
                    'status' => 200,
                    'body' => json_encode(['tag_name' => 'v0.16.0'], JSON_THROW_ON_ERROR),
                    'etag' => 'W/"etag-v0160"',
                ];
            },
            clockSeconds: static function () use (&$now): int {
                return $now;
            },
        );

        $deferredBeforeFetch = $watcher->check(force: false, isBusy: true);
        self::assertFalse($deferredBeforeFetch['checked']);
        self::assertTrue($deferredBeforeFetch['deferred_busy']);
        self::assertFalse($deferredBeforeFetch['should_restart']);
        self::assertSame(0, $calls);

        $detected = $watcher->check(force: false, isBusy: false);
        self::assertTrue($detected['should_restart']);
        self::assertSame(1, $calls);

        $deferredPending = $watcher->check(force: false, isBusy: true);
        self::assertTrue($deferredPending['update_available']);
        self::assertTrue($deferredPending['deferred_busy']);
        self::assertFalse($deferredPending['should_restart']);

        $readyAgain = $watcher->check(force: false, isBusy: false);
        self::assertTrue($readyAgain['should_restart']);
        self::assertSame('0.16.0', $readyAgain['latest_version']);
        self::assertSame(1, $calls);
    }

    public function testTriggerUpdateRpcWorksOverEncryptedTcpLoopback(): void
    {
        $loop = LoopFactory::create();
        $serverId = DeviceIdentity::generate();
        $clientId = DeviceIdentity::generate();
        $trust = new TrustStore();
        $trust->trust($serverId->publicKey, 'server', [CapabilityScope::Observe]);
        $trust->trust($clientId->publicKey, 'client', [CapabilityScope::Observe]);

        $watcher = new ReleaseUpdateWatcher(
            watchedRepositories: ['Valgorithms/rigmesh' => '0.15.0'],
            minIntervalSeconds: 300,
            httpGet: static fn (): array => [
                'status' => 200,
                'body' => json_encode(['tag_name' => 'v0.16.0'], JSON_THROW_ON_ERROR),
                'etag' => 'W/"etag-16"',
            ],
        );

        $server = new TcpTransportServer(
            identity: $serverId,
            trustStore: $trust,
            handler: static function (Frame $frame) use ($watcher): Frame {
                if (($frame->header['op'] ?? '') === 'trigger_update') {
                    $res = $watcher->check(force: true, isBusy: false);

                    return new Frame([
                        'ok' => true,
                        'action' => $res['should_restart'] ? 'update_restart_scheduled' : 'up_to_date',
                        'latest_version' => $res['latest_version'],
                    ]);
                }

                return new Frame(['ok' => false]);
            },
            loop: $loop,
        );
        $addr = $server->listen('127.0.0.1:0');
        $client = new TcpTransportClient($addr, $clientId, $trust, 2.0, $loop);

        $reply = null;
        $client->sendFrame(new Frame(['op' => 'trigger_update']))->then(
            static function (Frame $r) use (&$reply, $loop): void {
                $reply = $r;
                $loop->stop();
            },
            static function () use ($loop): void {
                $loop->stop();
            },
        );
        $loop->addTimer(2.0, static function () use ($loop): void {
            $loop->stop();
        });
        $loop->run();
        $server->close();

        self::assertInstanceOf(Frame::class, $reply);
        self::assertTrue($reply->header['ok']);
        self::assertSame('update_restart_scheduled', $reply->header['action']);
        self::assertSame('0.16.0', $reply->header['latest_version']);
    }
}
