<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use PHPUnit\Framework\TestCase;
use React\EventLoop\Factory as LoopFactory;
use React\Socket\ConnectionInterface;
use React\Socket\Connector;
use Valgorithms\Rigmesh\DesktopAppBridge;
use Valgorithms\Rigmesh\LanPairingService;
use Valgorithms\Rigmesh\PersistentNodeState;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\ViewerWebBridge;
use Valgorithms\Rigmesh\Web\WsFrameCodec;

final class LanPairingAndAutomationPrefsTest extends TestCase
{
    public function testDiscoveryModeRulesRespectOffPairedOnlyAllAndOpenPinOverride(): void
    {
        $stateDir = $this->makeTempDir('rigmesh-lan-rules-');
        try {
            $state = new PersistentNodeState($stateDir);
            $hostId = DeviceIdentity::generate();
            $pairedId = DeviceIdentity::generate();
            $strangerId = DeviceIdentity::generate();
            $expiredId = DeviceIdentity::generate();

            $now = time();
            $trust = new TrustStore();
            $trust->trust($pairedId->publicKey, 'paired-laptop', [CapabilityScope::Observe]);
            $trust->trust($expiredId->publicKey, 'expired-device', [CapabilityScope::Observe], expiresAtUnix: $now - 10);

            $service = new LanPairingService($hostId, $state, $trust, 'host-node', OsEnvironment::LinuxNative, 45120);
            self::assertSame(LanPairingService::DISCOVERY_MODE_ALL, $service->discoveryMode());

            $makeProbe = static function (DeviceIdentity $from): string {
                return LanPairingService::encodePacket(
                    LanPairingService::buildDiscoverProbe($from, 'probe-node', OsEnvironment::LinuxNative, base64_encode(random_bytes(16)), 45120),
                );
            };

            // Default 'all': both paired and stranger receive announcements when window is closed.
            self::assertNotNull($service->handleDatagram($makeProbe($pairedId), '192.0.2.10', 45121, $now));
            self::assertNotNull($service->handleDatagram($makeProbe($strangerId), '192.0.2.20', 45121, $now));

            // 'paired_only': only non-revoked, non-expired trusted peers receive announcements when window is closed.
            $service->setDiscoveryMode(LanPairingService::DISCOVERY_MODE_PAIRED_ONLY);
            self::assertSame(LanPairingService::DISCOVERY_MODE_PAIRED_ONLY, $service->discoveryMode());
            self::assertNotNull($service->handleDatagram($makeProbe($pairedId), '192.0.2.10', 45121, $now));
            self::assertNull($service->handleDatagram($makeProbe($strangerId), '192.0.2.20', 45121, $now));
            self::assertNull($service->handleDatagram($makeProbe($expiredId), '192.0.2.30', 45121, $now));

            // Revoked peer must also be rejected under 'paired_only'.
            $trust->revoke($pairedId->peerId);
            self::assertNull($service->handleDatagram($makeProbe($pairedId), '192.0.2.10', 45121, $now));

            // 'off': nobody receives announcements while window is closed.
            $service->setDiscoveryMode(LanPairingService::DISCOVERY_MODE_OFF);
            self::assertSame(LanPairingService::DISCOVERY_MODE_OFF, $service->discoveryMode());
            self::assertNull($service->handleDatagram($makeProbe($strangerId), '192.0.2.20', 45121, $now));

            // Open PIN window overrides 'off' and 'paired_only' so new devices can pair.
            $service->openPairingWindow('123456', 300, LanPairingService::MAX_PIN_ATTEMPTS, persistWindowFile: false, nowUnix: $now);
            $reply = $service->handleDatagram($makeProbe($strangerId), '192.0.2.20', 45121, $now);
            self::assertNotNull($reply);
            $decoded = LanPairingService::decodePacket($reply['packet']);
            self::assertIsArray($decoded);
            self::assertTrue($decoded['pairing_open']);

            // Invalid mode normalizes safely to 'all'.
            $service->setDiscoveryMode('unexpected');
            self::assertSame(LanPairingService::DISCOVERY_MODE_ALL, $service->discoveryMode());
        } finally {
            $this->removeDir($stateDir);
        }
    }

    public function testRefreshPairedEndpointsUpdatesOnlyValidTrustedPeers(): void
    {
        $stateDir = $this->makeTempDir('rigmesh-lan-refresh-');
        try {
            $state = new PersistentNodeState($stateDir);
            $trustedId = DeviceIdentity::generate();
            $revokedId = DeviceIdentity::generate();
            $untrustedId = DeviceIdentity::generate();

            $trust = new TrustStore();
            $trust->trust($trustedId->publicKey, 'trusted-pc', [CapabilityScope::Observe]);
            $trust->trust($revokedId->publicKey, 'revoked-pc', [CapabilityScope::Observe]);
            $trust->revoke($revokedId->peerId);

            $state->savePeerEndpoint($trustedId->peerId, '192.0.2.10:45120');

            $discovered = [
                [
                    'peer_id' => $trustedId->peerId,
                    'public_key_b64' => base64_encode($trustedId->publicKey),
                    'host' => '192.0.2.42',
                    'service_port' => 45125,
                ],
                // Same peer again with mismatched public key must be ignored.
                [
                    'peer_id' => $trustedId->peerId,
                    'public_key_b64' => base64_encode($untrustedId->publicKey),
                    'host' => '192.0.2.99',
                    'service_port' => 45120,
                ],
                [
                    'peer_id' => $revokedId->peerId,
                    'public_key_b64' => base64_encode($revokedId->publicKey),
                    'host' => '192.0.2.50',
                    'service_port' => 45120,
                ],
                [
                    'peer_id' => $untrustedId->peerId,
                    'public_key_b64' => base64_encode($untrustedId->publicKey),
                    'host' => '192.0.2.60',
                    'service_port' => 45120,
                ],
            ];

            $updated = LanPairingService::refreshPairedEndpoints($state, $trust, $discovered);
            self::assertSame(1, $updated);
            $endpoints = $state->loadPeerEndpoints();
            self::assertSame('192.0.2.42:45125', $endpoints[$trustedId->peerId] ?? null);
            self::assertArrayNotHasKey($revokedId->peerId, $endpoints);
            self::assertArrayNotHasKey($untrustedId->peerId, $endpoints);

            // Re-running with the same endpoint reports zero updates.
            self::assertSame(0, LanPairingService::refreshPairedEndpoints($state, $trust, [$discovered[0]]));
        } finally {
            $this->removeDir($stateDir);
        }
    }

    public function testDesktopPrefsRoundTripAutomationFields(): void
    {
        $stateDir = $this->makeTempDir('rigmesh-prefs-auto-');
        try {
            $state = new PersistentNodeState($stateDir);
            $defaults = $state->loadDesktopPrefs();
            self::assertSame('all', $defaults['lan_discovery_mode']);
            self::assertTrue($defaults['auto_refresh_lan_endpoints']);
            self::assertFalse($defaults['auto_reconnect']);
            self::assertSame('', $defaults['auto_reconnect_peer_id']);
            self::assertFalse($defaults['unattended_control']);
            self::assertSame('', $defaults['last_connected_peer_id']);

            $longPeerId = str_repeat('p', 80);
            $state->saveDesktopPrefs([
                'lan_discovery_mode' => 'PAIRED_ONLY',
                'auto_refresh_lan_endpoints' => false,
                'auto_reconnect' => true,
                'auto_reconnect_peer_id' => '  ' . $longPeerId . '  ',
                'unattended_control' => true,
                'last_connected_peer_id' => 'peer_last123',
            ]);

            $saved = $state->loadDesktopPrefs();
            self::assertSame('paired_only', $saved['lan_discovery_mode']);
            self::assertFalse($saved['auto_refresh_lan_endpoints']);
            self::assertTrue($saved['auto_reconnect']);
            self::assertSame(64, strlen($saved['auto_reconnect_peer_id']));
            self::assertTrue($saved['unattended_control']);
            self::assertSame('peer_last123', $saved['last_connected_peer_id']);

            // Invalid discovery mode normalizes to 'all'.
            $state->saveDesktopPrefs(['lan_discovery_mode' => 'invalid']);
            self::assertSame('all', $state->loadDesktopPrefs()['lan_discovery_mode']);
        } finally {
            $this->removeDir($stateDir);
        }
    }

    public function testDesktopAppBridgeSavePrefsAndManualDryRunOverride(): void
    {
        $stateDir = $this->makeTempDir('rigmesh-bridge-prefs-');
        $loop = LoopFactory::create();
        try {
            $state = new PersistentNodeState($stateDir);
            $localId = $state->loadOrCreateIdentity();
            $peerIdObj = DeviceIdentity::generate();
            $trust = new TrustStore();
            $trust->trust($peerIdObj->publicKey, 'remote-box', [CapabilityScope::Observe, CapabilityScope::StreamView]);
            $state->saveTrustStore($trust);
            $state->savePeerEndpoint($peerIdObj->peerId, '127.0.0.1:45120');

            $liveHid = false;
            $discoveryMode = LanPairingService::DISCOVERY_MODE_ALL;
            $callbacks = [
                'get_host_status' => static function () use (&$liveHid, &$discoveryMode): array {
                    return [
                        'listening' => true,
                        'hid_live' => $liveHid,
                        'hid_mode' => $liveHid ? 'native-live' : 'native-dry-run',
                        'has_native_hid' => true,
                        'lan_discovery_mode' => $discoveryMode,
                    ];
                },
                'set_discovery_mode' => static function (string $mode) use (&$discoveryMode): array {
                    $discoveryMode = LanPairingService::normalizeDiscoveryMode($mode);

                    return ['ok' => true, 'lan_discovery_mode' => $discoveryMode];
                },
                'toggle_live_hid' => static function (bool $live) use (&$liveHid): array {
                    $liveHid = $live;

                    return ['ok' => true, 'live' => $liveHid];
                },
            ];

            $viewer = new ViewerWebBridge($localId, $trust, $state, $loop, OsEnvironment::LinuxNative);
            $bridge = new DesktopAppBridge($localId, $trust, $state, $viewer, $loop, '0.17.0', 'test-host', OsEnvironment::LinuxNative, $callbacks, 'tok');
            $info = $bridge->start(0);

            $savedAck = null;
            $connector = new Connector(['dns' => false], $loop);
            $loop->addTimer(4.0, static function () use ($loop): void {
                $loop->stop();
            });

            $connector->connect("127.0.0.1:{$info['port']}")->then(static function (ConnectionInterface $conn) use ($info, $peerIdObj, &$savedAck, $loop): void {
                $buf = '';
                $step = 0;
                $handshakeDone = false;
                $sendWs = static function (array $payload) use ($conn): void {
                    $json = json_encode($payload, JSON_UNESCAPED_SLASHES) ?: '{}';
                    $len = strlen($json);
                    $mask = "\x12\x34\x56\x78";
                    $header = "\x81" . chr(0x80 | $len);
                    if ($len > 125) {
                        $header = "\x81\xFE" . pack('n', $len);
                    }
                    $masked = '';
                    for ($i = 0; $i < $len; $i++) {
                        $masked .= $json[$i] ^ $mask[$i % 4];
                    }
                    $conn->write($header . $mask . $masked);
                };

                $conn->on('data', static function (string $chunk) use (&$buf, &$handshakeDone, &$step, &$savedAck, $sendWs, $peerIdObj, $loop): void {
                    $buf .= $chunk;
                    if (!$handshakeDone) {
                        $end = strpos($buf, "\r\n\r\n");
                        if ($end === false) {
                            return;
                        }
                        $buf = substr($buf, $end + 4);
                        $handshakeDone = true;
                        $sendWs([
                            'type' => 'save_prefs',
                            'lan_discovery_mode' => 'paired_only',
                            'auto_refresh_lan_endpoints' => false,
                            'auto_reconnect' => true,
                            'auto_reconnect_peer_id' => $peerIdObj->peerId,
                            'unattended_control' => true,
                        ]);
                    }
                    $frames = WsFrameCodec::decodeFrames($buf, 1_048_576);
                    foreach ($frames as $frame) {
                        if ($frame['opcode'] !== 1) {
                            continue;
                        }
                        $msg = json_decode($frame['payload'], true);
                        if (!is_array($msg)) {
                            continue;
                        }
                        if (($msg['type'] ?? '') === 'prefs_saved' && $step === 0) {
                            $savedAck = $msg;
                            $step = 1;
                            // Manually disabling Live OS Input must clear unattended_control.
                            $sendWs(['type' => 'toggle_live_hid', 'live' => false]);
                        } elseif (($msg['type'] ?? '') === 'desktop_status' && $step === 1 && ($msg['prefs']['live_hid'] ?? true) === false) {
                            $step = 2;
                            $loop->stop();
                        }
                    }
                });

                $conn->write(
                    "GET /ws?token=tok HTTP/1.1\r\n"
                    . "Host: 127.0.0.1:{$info['port']}\r\n"
                    . "Origin: http://127.0.0.1:{$info['port']}\r\n"
                    . "Upgrade: websocket\r\n"
                    . "Connection: Upgrade\r\n"
                    . "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                    . "Sec-WebSocket-Version: 13\r\n\r\n",
                );
            });

            $loop->run();
            $bridge->close();

            self::assertSame('paired_only', $discoveryMode);
            self::assertIsArray($savedAck);
            self::assertTrue($savedAck['ok']);
            self::assertSame('paired_only', $savedAck['prefs']['lan_discovery_mode']);
            self::assertTrue($savedAck['prefs']['auto_reconnect']);
            self::assertTrue($savedAck['prefs']['unattended_control']);
            self::assertTrue($savedAck['prefs']['live_hid']);

            $afterManualDryRun = $state->loadDesktopPrefs();
            self::assertFalse($afterManualDryRun['live_hid']);
            self::assertFalse($afterManualDryRun['unattended_control']);
            self::assertFalse($liveHid);
        } finally {
            $this->removeDir($stateDir);
        }
    }

    private function makeTempDir(string $prefix): string
    {
        $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . $prefix . bin2hex(random_bytes(4));
        mkdir($dir, 0700, true);

        return $dir;
    }

    private function removeDir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        $items = scandir($dir);
        if (is_array($items)) {
            foreach ($items as $item) {
                if ($item === '.' || $item === '..') {
                    continue;
                }
                $full = $dir . DIRECTORY_SEPARATOR . $item;
                if (is_dir($full)) {
                    $this->removeDir($full);
                } else {
                    @unlink($full);
                }
            }
        }
        @rmdir($dir);
    }
}
