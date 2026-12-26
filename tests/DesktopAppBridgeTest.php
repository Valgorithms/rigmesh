<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use PHPUnit\Framework\TestCase;
use React\EventLoop\Factory as LoopFactory;
use React\Socket\ConnectionInterface;
use React\Socket\Connector;
use Valgorithms\Rigmesh\DesktopAppBridge;
use Valgorithms\Rigmesh\Peripherals\Driver\VirtualInputInjector;
use Valgorithms\Rigmesh\Peripherals\Model\InputEventKind;
use Valgorithms\Rigmesh\Peripherals\PeripheralServer;
use Valgorithms\Rigmesh\PersistentNodeState;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Stream\Capture\SyntheticCaptureEncoder;
use Valgorithms\Rigmesh\Stream\Model\EncodedFrame;
use Valgorithms\Rigmesh\Stream\Model\MediaTrack;
use Valgorithms\Rigmesh\Stream\Packet\MediaPacketCodec;
use Valgorithms\Rigmesh\Stream\StreamServer;
use Valgorithms\Rigmesh\SwitchableInputInjector;
use Valgorithms\Rigmesh\Transport\Wan\StunCodec;
use Valgorithms\Rigmesh\Transport\Wan\UdpTransportServer;
use Valgorithms\Rigmesh\ViewerWebBridge;

use function React\Promise\resolve;

final class DesktopAppBridgeTest extends TestCase
{
    public function testSwitchableInputInjectorModes(): void
    {
        $missing = new SwitchableInputInjector(null, true);
        self::assertFalse($missing->hasNativeBinary());
        self::assertFalse($missing->isLiveMode());
        self::assertSame('virtual-simulated', $missing->modeLabel());
        self::assertSame('virtual-memory', $missing->driverName());
        self::assertSame(Provenance::Simulated, $missing->provenance());
        self::assertFalse($missing->setLiveMode(true));

        $fakeBin = tempnam(sys_get_temp_dir(), 'rigmesh-hid-');
        self::assertIsString($fakeBin);
        try {
            $switch = new SwitchableInputInjector($fakeBin, false);
            self::assertTrue($switch->hasNativeBinary());
            self::assertFalse($switch->isLiveMode());
            self::assertSame('native-dry-run', $switch->modeLabel());
            self::assertSame('native-hid-bridge-dry-run', $switch->driverName());
            self::assertSame(Provenance::Simulated, $switch->provenance());

            self::assertTrue($switch->setLiveMode(true));
            self::assertTrue($switch->isLiveMode());
            self::assertSame('native-live', $switch->modeLabel());
            self::assertSame('native-hid-bridge', $switch->driverName());
            self::assertSame(Provenance::Measured, $switch->provenance());

            self::assertFalse($switch->setLiveMode(false));
            self::assertSame('native-dry-run', $switch->modeLabel());
            $switch->close();
        } finally {
            @unlink($fakeBin);
        }
    }

    public function testPersistentNodeStateDesktopPrefsSessionAndPeerManagement(): void
    {
        $stateDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-state-desk-' . bin2hex(random_bytes(4));
        mkdir($stateDir, 0700, true);
        try {
            $state = new PersistentNodeState($stateDir);
            $defaults = $state->loadDesktopPrefs();
            self::assertFalse($defaults['live_hid']);
            self::assertSame(1280, $defaults['default_width']);

            $state->saveDesktopPrefs([
                'live_hid' => true,
                'default_width' => 1920,
                'default_height' => 1080,
                'default_fps' => 60,
                'default_bitrate_kbps' => 12000,
            ]);
            $saved = $state->loadDesktopPrefs();
            self::assertTrue($saved['live_hid']);
            self::assertSame(1920, $saved['default_width']);
            self::assertSame(1080, $saved['default_height']);
            self::assertSame(60, $saved['default_fps']);
            self::assertSame(12000, $saved['default_bitrate_kbps']);

            self::assertNull($state->loadDesktopSession());
            $state->saveDesktopSession([
                'pid' => 4242,
                'host' => '127.0.0.1',
                'port' => 54321,
                'token' => 'abc123',
                'url' => 'http://127.0.0.1:54321/?token=abc123',
                'version' => '0.17.0',
            ]);
            $sess = $state->loadDesktopSession();
            self::assertIsArray($sess);
            self::assertSame(4242, $sess['pid']);
            self::assertSame(54321, $sess['port']);
            self::assertSame('abc123', $sess['token']);
            $state->clearDesktopSession();
            self::assertNull($state->loadDesktopSession());

            $peerIdObj = DeviceIdentity::generate();
            $trust = $state->loadTrustStore();
            $trust->trust($peerIdObj->publicKey, 'old-label', [CapabilityScope::Observe]);
            $state->saveTrustStore($trust);

            self::assertTrue($state->updatePeer($peerIdObj->peerId, 'new-label', '127.0.0.1:45120'));
            self::assertSame('new-label', $state->loadTrustStore()->get($peerIdObj->peerId)?->label);
            self::assertSame('127.0.0.1:45120', $state->loadPeerEndpoints()[$peerIdObj->peerId] ?? null);

            self::assertTrue($state->revokePeer($peerIdObj->peerId));
            self::assertTrue($state->loadTrustStore()->get($peerIdObj->peerId)?->revoked);
            self::assertFalse($state->updatePeer($peerIdObj->peerId, 'ignored'));
        } finally {
            $this->removeDir($stateDir);
        }
    }

    public function testDesktopBridgeHttpAuthWsActionsAndEmbeddedViewer(): void
    {
        $stateDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-desktop-e2e-' . bin2hex(random_bytes(4));
        mkdir($stateDir, 0700, true);
        $loop = LoopFactory::create();

        $localState = new PersistentNodeState($stateDir);
        $localId = $localState->loadOrCreateIdentity();
        $hostId = DeviceIdentity::generate();

        $allScopes = [
            CapabilityScope::Observe,
            CapabilityScope::Compute,
            CapabilityScope::StreamView,
            CapabilityScope::InputPointer,
            CapabilityScope::InputKeyboard,
            CapabilityScope::InputGamepad,
        ];

        $hostTrust = new TrustStore();
        $hostTrust->trust($localId->publicKey, 'desktop-pc', $allScopes);
        $localTrust = new TrustStore();
        $localTrust->trust($hostId->publicKey, 'remote-peer', $allScopes);
        $localState->saveTrustStore($localTrust);

        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: $allScopes,
            wanEnabled: true,
            allowGuestSharing: true,
            maxConcurrentGuests: 2,
            maxWanBitrateKbps: 12_000,
        );
        $injector = new VirtualInputInjector();
        $peripheralServer = new PeripheralServer($injector, $policy, $hostTrust, localPeerId: $hostId->peerId);
        $streamServer = new StreamServer(new SyntheticCaptureEncoder(), $policy, $hostTrust, OsEnvironment::LinuxNative);

        $udpServer = new UdpTransportServer(
            identity: $hostId,
            trustStore: $hostTrust,
            handler: static function (Frame $frame, string $remotePeerId) use ($streamServer, $peripheralServer): Frame {
                $op = (string) ($frame->header['op'] ?? '');
                if (str_starts_with($op, 'stream_')) {
                    return $streamServer->handleFrame($frame, $remotePeerId, NetworkScope::WanDirect);
                }
                if (str_starts_with($op, 'peripheral_')) {
                    return $peripheralServer->handleFrame($frame, $remotePeerId, NetworkScope::WanDirect);
                }

                return new Frame(['ok' => false, 'error' => 'unsupported']);
            },
            loop: $loop,
            datagramHandler: static function (string $payload, string $remotePeerId) use ($peripheralServer): void {
                $peripheralServer->handleDatagram($payload, $remotePeerId, NetworkScope::WanDirect);
            },
            enableStunResponder: false,
        );
        $udpAddr = $udpServer->listen('127.0.0.1:0');
        [, $udpPort] = StunCodec::splitHostPort($udpAddr);
        $localState->savePeerEndpoint($hostId->peerId, "127.0.0.1:{$udpPort}");

        $liveState = false;
        $emergencyStopped = false;
        $pairingOpen = false;
        $callbacks = [
            'get_host_status' => static function () use (&$liveState, &$emergencyStopped, &$pairingOpen): array {
                return [
                    'listening' => true,
                    'host_error' => null,
                    'tcp_address' => 'tcp://127.0.0.1:45120',
                    'udp_address' => '127.0.0.1:45120',
                    'hid_mode' => $liveState ? 'native-live' : 'native-dry-run',
                    'hid_live' => $liveState,
                    'has_native_hid' => true,
                    'emergency_stopped' => $emergencyStopped,
                    'active_stream_sessions' => 0,
                    'auto_update_interval_seconds' => 300,
                    'pairing' => [
                        'open' => $pairingOpen,
                        'formatted_pin' => $pairingOpen ? '123 456' : null,
                        'remaining_seconds' => $pairingOpen ? 300 : 0,
                        'attempts_left' => $pairingOpen ? 5 : 0,
                        'expires_at_unix' => $pairingOpen ? time() + 300 : 0,
                    ],
                ];
            },
            'toggle_live_hid' => static function (bool $live) use (&$liveState): array {
                $liveState = $live;

                return ['ok' => true, 'live' => $liveState];
            },
            'set_emergency_stop' => static function (bool $stopped) use (&$emergencyStopped): array {
                $emergencyStopped = $stopped;

                return ['ok' => true, 'emergency_stopped' => $emergencyStopped];
            },
            'open_pairing_window' => static function () use (&$pairingOpen): array {
                $pairingOpen = true;

                return ['ok' => true, 'formatted_pin' => '123 456'];
            },
            'close_pairing_window' => static function () use (&$pairingOpen): array {
                $pairingOpen = false;

                return ['ok' => true];
            },
            'probe_mesh' => static fn () => resolve(['ok' => true, 'reachable_count' => 1, 'peers' => [['peer_id' => 'p1', 'reachable' => true, 'rtt_ms' => 4.2]]]),
            'mesh_update' => static fn () => resolve(['ok' => true, 'reachable_count' => 1, 'peers' => []]),
            'delegate_test' => static fn (array $p) => resolve(['ok' => true, 'executed_on' => 'remote', 'result' => 'ok:' . $p['require_feature']]),
            'verify_encoders' => static fn () => ['ok' => true, 'verified_encoders' => ['libx264'], 'benchmarks' => ['libx264' => ['encoder' => 'libx264', 'passed' => true]]],
            'check_updates' => static fn () => ['ok' => true, 'status' => 'up_to_date', 'update_available' => false],
        ];

        $viewer = new ViewerWebBridge($localId, $localTrust, $localState, $loop, OsEnvironment::LinuxNative);
        $desktop = new DesktopAppBridge($localId, $localTrust, $localState, $viewer, $loop, '0.17.0', 'test-pc', OsEnvironment::LinuxNative, $callbacks, 'desk-token');
        $info = $desktop->start(0);

        $connector = new Connector(['dns' => false], $loop);
        $httpResponses = [];
        $fetch = static function (string $rawReq) use ($connector, $info) {
            return $connector->connect("127.0.0.1:{$info['port']}")->then(static function (ConnectionInterface $conn) use ($rawReq) {
                $d = new \React\Promise\Deferred();
                $buf = '';
                $conn->on('data', static function (string $chunk) use (&$buf): void {
                    $buf .= $chunk;
                });
                $conn->on('close', static function () use (&$buf, $d): void {
                    $d->resolve($buf);
                });
                $conn->write($rawReq);

                return $d->promise();
            });
        };

        $receivedTypes = [];
        $receivedBinary = null;
        $receivedLog = false;
        $revokedSeen = false;
        $videoSent = false;
        $videoPayload = "\x00\x00\x00\x01\x67\x42\xC0\x1E\x00\x00\x00\x01\x68\xCE\x3C\x80\x00\x00\x00\x01\x65\x88\x84" . str_repeat("\xCD", 400);

        $loop->addTimer(6.0, static function () use ($loop): void {
            $loop->stop();
        });

        $fetch("GET / HTTP/1.1\r\nHost: 127.0.0.1:{$info['port']}\r\nConnection: close\r\n\r\n")
            ->then(static function (string $r) use (&$httpResponses, $fetch, $info) {
                $httpResponses['no_token'] = $r;

                return $fetch("GET /api/ping?token=desk-token HTTP/1.1\r\nHost: 127.0.0.1:{$info['port']}\r\nConnection: close\r\n\r\n");
            })
            ->then(static function (string $r) use (&$httpResponses, $fetch, $info) {
                $httpResponses['ping'] = $r;

                return $fetch("GET /api/state?token=desk-token HTTP/1.1\r\nHost: 127.0.0.1:{$info['port']}\r\nConnection: close\r\n\r\n");
            })
            ->then(static function (string $r) use (&$httpResponses, $fetch, $info) {
                $httpResponses['state'] = $r;

                return $fetch("GET /ws?token=desk-token HTTP/1.1\r\nHost: 127.0.0.1:{$info['port']}\r\nOrigin: https://evil.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
            })
            ->then(static function (string $r) use (&$httpResponses, $fetch, $info) {
                $httpResponses['bad_origin'] = $r;

                return $fetch("GET /?token=desk-token HTTP/1.1\r\nHost: 127.0.0.1:{$info['port']}\r\nConnection: close\r\n\r\n");
            })
            ->then(static function (string $r) use (&$httpResponses, $connector, $info, $hostId, $udpServer, $videoPayload, &$receivedTypes, &$receivedBinary, &$receivedLog, &$revokedSeen, &$videoSent, $loop): void {
                $httpResponses['html'] = $r;

                $connector->connect("127.0.0.1:{$info['port']}")->then(static function (ConnectionInterface $conn) use ($info, $hostId, $udpServer, $videoPayload, &$receivedTypes, &$receivedBinary, &$receivedLog, &$revokedSeen, &$videoSent, $loop): void {
                    $buf = '';
                    $upgraded = false;
                    $sentActions = false;
                    $sentRevoke = false;

                    $conn->on('data', static function (string $chunk) use ($conn, &$buf, &$upgraded, &$sentActions, &$sentRevoke, &$videoSent, &$receivedTypes, &$receivedBinary, &$receivedLog, &$revokedSeen, $hostId, $udpServer, $videoPayload, $loop): void {
                        $buf .= $chunk;
                        if (!$upgraded) {
                            $end = strpos($buf, "\r\n\r\n");
                            if ($end === false) {
                                return;
                            }
                            $upgraded = true;
                            $buf = substr($buf, $end + 4);
                        }
                        $frames = ViewerWebBridge::decodeWsFrames($buf);
                        foreach ($frames as $frame) {
                            if ($frame['opcode'] === 0x2) {
                                $receivedBinary = $frame['payload'];
                                continue;
                            }
                            if ($frame['opcode'] !== 0x1) {
                                continue;
                            }
                            $msg = json_decode($frame['payload'], true);
                            if (!is_array($msg)) {
                                continue;
                            }
                            $type = (string) ($msg['type'] ?? '');
                            $receivedTypes[$type] = true;
                            if ($type === 'log_entry') {
                                $receivedLog = true;
                            }
                            if ($type === 'revoke_result' && ($msg['ok'] ?? false) === true) {
                                $revokedSeen = true;
                                $loop->stop();
                            }

                            if (!$sentActions && $type === 'desktop_status') {
                                $sentActions = true;
                                foreach ([
                                    ['type' => 'toggle_live_hid', 'live' => true],
                                    ['type' => 'set_emergency_stop', 'stopped' => true],
                                    ['type' => 'open_pairing', 'ttl' => 120],
                                    ['type' => 'close_pairing'],
                                    ['type' => 'probe_mesh'],
                                    ['type' => 'mesh_update'],
                                    ['type' => 'delegate_test', 'require_feature' => 'nnapi'],
                                    ['type' => 'verify_encoders'],
                                    ['type' => 'check_updates', 'force' => true],
                                    ['type' => 'connect', 'target' => 'remote-peer', 'width' => 1280, 'height' => 720, 'fps' => 30, 'bitrate' => 4000],
                                ] as $cmd) {
                                    $conn->write(self::encodeMaskedWsClientFrame(json_encode($cmd, JSON_THROW_ON_ERROR)));
                                }
                            }

                            if ($type === 'viewer_status' && ($msg['connected'] ?? false) === true && !$videoSent) {
                                $videoSent = true;
                                $tokens = $udpServer->activeSessionTokens();
                                if ($tokens !== []) {
                                    $encFrame = new EncodedFrame(
                                        track: MediaTrack::Video,
                                        frameId: 1,
                                        ptsUs: 1000,
                                        isKeyframe: true,
                                        codec: 'h264',
                                        payload: $videoPayload,
                                        width: 1280,
                                        height: 720,
                                    );
                                    foreach (MediaPacketCodec::fragment($encFrame, 1170) as $frag) {
                                        $udpServer->sendDatagram($tokens[0], $frag);
                                    }
                                }
                                $conn->write(self::encodeMaskedWsClientFrame(json_encode(['type' => 'mouse_rel', 'dx' => 7, 'dy' => -3])));
                                $loop->addTimer(0.2, static function () use ($conn, $hostId, &$sentRevoke): void {
                                    if (!$sentRevoke) {
                                        $sentRevoke = true;
                                        $conn->write(self::encodeMaskedWsClientFrame(json_encode(['type' => 'revoke_peer', 'peer_id' => $hostId->peerId])));
                                    }
                                });
                            }
                        }
                    });

                    $conn->write("GET /ws?token=desk-token HTTP/1.1\r\nHost: 127.0.0.1:{$info['port']}\r\nOrigin: http://127.0.0.1:{$info['port']}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
                });
            });

        $loop->run();
        $desktop->close();
        $udpServer->close();
        $this->removeDir($stateDir);

        self::assertStringStartsWith('HTTP/1.1 403 Forbidden', $httpResponses['no_token'] ?? '');
        self::assertStringStartsWith('HTTP/1.1 403 Forbidden', $httpResponses['bad_origin'] ?? '');
        self::assertStringStartsWith('HTTP/1.1 200 OK', $httpResponses['ping'] ?? '');
        self::assertStringContainsString('rigmesh.desktop.ping.v1', $httpResponses['ping'] ?? '');
        self::assertStringStartsWith('HTTP/1.1 200 OK', $httpResponses['state'] ?? '');
        self::assertStringStartsWith('HTTP/1.1 200 OK', $httpResponses['html'] ?? '');
        self::assertStringContainsString('Rigmesh Desktop', $httpResponses['html'] ?? '');

        self::assertTrue($liveState, 'Expected toggle_live_hid to enable live mode.');
        self::assertTrue($emergencyStopped, 'Expected set_emergency_stop to trigger stop.');
        self::assertFalse($pairingOpen, 'Expected close_pairing to close pairing window.');
        self::assertTrue($receivedLog, 'Expected log_entry broadcasts.');
        self::assertArrayHasKey('probe_result', $receivedTypes);
        self::assertArrayHasKey('mesh_update_result', $receivedTypes);
        self::assertArrayHasKey('delegate_result', $receivedTypes);
        self::assertArrayHasKey('verify_encoders_result', $receivedTypes);
        self::assertArrayHasKey('update_check_result', $receivedTypes);
        self::assertTrue($revokedSeen, 'Expected revoke_result ok.');
        self::assertNotNull($receivedBinary, 'Expected embedded viewer binary video frame.');
        self::assertSame(0x01, ord($receivedBinary[0]));
        self::assertNotEmpty(array_filter($injector->injectedEvents(), static fn ($e): bool => $e->kind === InputEventKind::PointerMoveRel));
    }

    public function testCliDesktopCommandSmokeTestNoHost(): void
    {
        $stateDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-cli-desk-' . bin2hex(random_bytes(4));
        mkdir($stateDir, 0700, true);
        $stderrFile = $stateDir . DIRECTORY_SEPARATOR . 'stderr.log';
        $bin = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'bin' . DIRECTORY_SEPARATOR . 'rigmesh';
        $pipes = [];
        $proc = null;
        $ready = null;
        $stderr = '';

        try {
            $proc = proc_open(
                [PHP_BINARY, $bin, '--state-dir', $stateDir, 'desktop', '--no-host', '--ui-port', '0', '--no-auto-update'],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['file', $stderrFile, 'w']],
                $pipes,
                dirname(__DIR__),
                null,
                ['bypass_shell' => true],
            );
            self::assertIsResource($proc);
            fclose($pipes[0]);

            while (($line = fgets($pipes[1])) !== false) {
                if (str_contains($line, 'rigmesh.desktop.ready.v1')) {
                    $ready = json_decode(trim($line), true);
                    break;
                }
            }

            self::assertIsArray($ready, 'Expected rigmesh.desktop.ready.v1 JSON.');
            $port = (int) ($ready['port'] ?? 0);
            $token = (string) ($ready['token'] ?? '');
            self::assertGreaterThan(0, $port);
            self::assertNotSame('', $token);

            $pingRaw = @file_get_contents("http://127.0.0.1:{$port}/api/ping?token=" . rawurlencode($token));
            self::assertIsString($pingRaw);
            $ping = json_decode($pingRaw, true);
            self::assertIsArray($ping);
            self::assertTrue($ping['ok'] ?? false);
            self::assertSame('rigmesh.desktop.ping.v1', $ping['schema'] ?? null);

            $sessionFile = $stateDir . DIRECTORY_SEPARATOR . 'desktop-session.json';
            self::assertFileExists($sessionFile);

            proc_terminate($proc);
            @fclose($pipes[1]);
            proc_close($proc);
            $proc = null;
            $stderr = is_file($stderrFile) ? (string) file_get_contents($stderrFile) : '';
        } finally {
            if (is_resource($proc)) {
                @proc_terminate($proc);
                if (isset($pipes[1]) && is_resource($pipes[1])) {
                    @fclose($pipes[1]);
                }
                @proc_close($proc);
            }
            $this->removeDir($stateDir);
        }

        self::assertStringNotContainsString('Undefined variable', $stderr);
        self::assertStringNotContainsString('Fatal error', $stderr);
        self::assertStringNotContainsString('PHP Warning', $stderr);
    }

    public function testDesktopUiDiscoverResultHandlesPairedAndClosedWindows(): void
    {
        $uiPath = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'DesktopUi.html';
        $html = file_get_contents($uiPath);
        self::assertIsString($html);

        $discPos = strpos($html, "case 'discover_result':");
        self::assertIsInt($discPos);
        $nextCasePos = strpos($html, "case 'prefs_saved':", $discPos);
        self::assertIsInt($nextCasePos);
        $discBlock = substr($html, $discPos, $nextCasePos - $discPos);

        self::assertStringContainsString('PAIRED', $discBlock);
        self::assertStringContainsString('PAIRING OPEN', $discBlock);
        self::assertStringContainsString('data-disc-connect=', $discBlock);
        self::assertStringContainsString('placeholder="Pairing closed"', $discBlock);
        self::assertStringContainsString('disabled>Pair</button>', $discBlock);
        self::assertStringContainsString('desktopState?.peers', $discBlock);

        $clickPos = strpos($html, "$('discoveredList').addEventListener('click'");
        self::assertIsInt($clickPos);
        $clickBlock = substr($html, $clickPos, 700);
        self::assertStringContainsString("button[data-disc-connect]", $clickBlock);
        self::assertStringContainsString('connectToPeer(pid)', $clickBlock);
        self::assertStringContainsString('btn.disabled', $clickBlock);
    }

    public function testPeerGrantScopeCliCommand(): void
    {
        $stateDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-cli-grant-' . bin2hex(random_bytes(4));
        mkdir($stateDir, 0700, true);
        $bin = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'bin' . DIRECTORY_SEPARATOR . 'rigmesh';

        $runCli = static function (array $args) use ($bin, $stateDir): array {
            $pipes = [];
            $proc = proc_open(
                [PHP_BINARY, $bin, '--state-dir', $stateDir, ...$args],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                $pipes,
                dirname(__DIR__),
                null,
                ['bypass_shell' => true],
            );
            self::assertIsResource($proc);
            fclose($pipes[0]);
            $stdout = (string) stream_get_contents($pipes[1]);
            $stderr = (string) stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            $exit = proc_close($proc);

            return ['exit' => $exit, 'stdout' => $stdout, 'stderr' => $stderr];
        };

        try {
            $state = new PersistentNodeState($stateDir);
            $activePeer = DeviceIdentity::generate();
            $revokedPeer = DeviceIdentity::generate();
            $expiresAt = time() + 3600;

            $trust = $state->loadTrustStore();
            $trust->trust(
                $activePeer->publicKey,
                'Desk-Host',
                [CapabilityScope::Observe, CapabilityScope::StreamView],
                \Valgorithms\Rigmesh\Protocol\Enum\PeerTrustTier::TrustedFriend,
                $expiresAt,
                ['editor.exe'],
            );
            $trust->trust($revokedPeer->publicKey, 'Revoked-Host', [CapabilityScope::Observe]);
            $trust->revoke($revokedPeer->peerId);
            $state->saveTrustStore($trust);

            // Grant input_keyboard via case-insensitive label match.
            $grant = $runCli(['peer-grant-scope', 'desk-host', 'input_keyboard']);
            self::assertSame(0, $grant['exit'], $grant['stderr']);
            $grantJson = json_decode($grant['stdout'], true);
            self::assertIsArray($grantJson);
            self::assertTrue($grantJson['ok']);
            self::assertSame($activePeer->peerId, $grantJson['peer_id']);
            self::assertSame('Desk-Host', $grantJson['label']);
            self::assertSame(['input_keyboard'], $grantJson['added_scopes']);
            self::assertSame(['observe', 'stream_view', 'input_keyboard'], $grantJson['scopes']);

            // Verify trust tier, expiry, and allowed applications are preserved on disk.
            $reloaded = $state->loadTrustStore()->get($activePeer->peerId);
            self::assertNotNull($reloaded);
            self::assertSame(\Valgorithms\Rigmesh\Protocol\Enum\PeerTrustTier::TrustedFriend, $reloaded->trustTier);
            self::assertSame($expiresAt, $reloaded->expiresAtUnix);
            self::assertSame(['editor.exe'], $reloaded->allowedApplications);
            self::assertTrue($reloaded->hasScope(CapabilityScope::InputKeyboard));

            // Idempotent re-run reports no newly added scopes.
            $idem = $runCli(['peer-grant-scope', $activePeer->peerId, 'input_keyboard,observe']);
            self::assertSame(0, $idem['exit'], $idem['stderr']);
            $idemJson = json_decode($idem['stdout'], true);
            self::assertIsArray($idemJson);
            self::assertTrue($idemJson['ok']);
            self::assertSame([], $idemJson['added_scopes']);
            self::assertSame(['observe', 'stream_view', 'input_keyboard'], $idemJson['scopes']);

            // Invalid scope is rejected with non-zero exit and JSON error.
            $badScope = $runCli(['peer-grant-scope', $activePeer->peerId, 'not_a_real_scope']);
            self::assertNotSame(0, $badScope['exit']);
            $badScopeJson = json_decode($badScope['stderr'], true);
            self::assertIsArray($badScopeJson);
            self::assertFalse($badScopeJson['ok']);

            // Revoked peer is rejected with non-zero exit and JSON error.
            $revokedRes = $runCli(['peer-grant-scope', $revokedPeer->peerId, 'input_keyboard']);
            self::assertNotSame(0, $revokedRes['exit']);
            $revokedJson = json_decode($revokedRes['stderr'], true);
            self::assertIsArray($revokedJson);
            self::assertFalse($revokedJson['ok']);
        } finally {
            $this->removeDir($stateDir);
        }
    }

    private static function encodeMaskedWsClientFrame(string $payload, int $opcode = 0x1): string
    {
        $mask = "\x12\x34\x56\x78";
        $len = strlen($payload);
        $hdr = chr(0x80 | ($opcode & 0x0F));
        if ($len <= 125) {
            $hdr .= chr(0x80 | $len);
        } else {
            $hdr .= chr(0x80 | 126) . pack('n', $len);
        }
        $masked = $payload;
        for ($i = 0; $i < $len; $i++) {
            $masked[$i] = $masked[$i] ^ $mask[$i & 3];
        }

        return $hdr . $mask . $masked;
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
                $p = $dir . DIRECTORY_SEPARATOR . $item;
                if (is_dir($p)) {
                    $this->removeDir($p);
                } else {
                    @unlink($p);
                }
            }
        }
        @rmdir($dir);
    }
}
