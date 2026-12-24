<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use PHPUnit\Framework\TestCase;
use React\EventLoop\Factory as LoopFactory;
use React\Socket\ConnectionInterface;
use React\Socket\Connector;
use Valgorithms\Rigmesh\Peripherals\Driver\VirtualInputInjector;
use Valgorithms\Rigmesh\Peripherals\Model\InputEventKind;
use Valgorithms\Rigmesh\Peripherals\PeripheralServer;
use Valgorithms\Rigmesh\PersistentNodeState;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Stream\Capture\SyntheticCaptureEncoder;
use Valgorithms\Rigmesh\Stream\Model\EncodedFrame;
use Valgorithms\Rigmesh\Stream\Model\MediaTrack;
use Valgorithms\Rigmesh\Stream\Packet\MediaPacketCodec;
use Valgorithms\Rigmesh\Stream\StreamServer;
use Valgorithms\Rigmesh\Transport\Wan\StunCodec;
use Valgorithms\Rigmesh\Transport\Wan\UdpTransportServer;
use Valgorithms\Rigmesh\ViewerWebBridge;

final class ViewerWebBridgeTest extends TestCase
{
    public function testWsFrameEncodeDecodeHandlesMaskedAndFragmentedFrames(): void
    {
        $short = ViewerWebBridge::encodeWsFrame('hello', 0x1);
        $buf = $short;
        $decoded = ViewerWebBridge::decodeWsFrames($buf);
        self::assertCount(1, $decoded);
        self::assertSame(0x1, $decoded[0]['opcode']);
        self::assertSame('hello', $decoded[0]['payload']);
        self::assertSame('', $buf);

        $mediumPayload = str_repeat('A', 300);
        $mediumWire = ViewerWebBridge::encodeWsFrame($mediumPayload, 0x2);
        $part1 = substr($mediumWire, 0, 100);
        $part2 = substr($mediumWire, 100);
        $chunkBuf = $part1;
        self::assertSame([], ViewerWebBridge::decodeWsFrames($chunkBuf));
        $chunkBuf .= $part2;
        $medDecoded = ViewerWebBridge::decodeWsFrames($chunkBuf);
        self::assertCount(1, $medDecoded);
        self::assertSame(0x2, $medDecoded[0]['opcode']);
        self::assertSame($mediumPayload, $medDecoded[0]['payload']);

        $clientPayload = '{"type":"release_all"}';
        $maskedWire = self::encodeMaskedWsClientFrame($clientPayload, 0x1);
        $mBuf = $maskedWire;
        $mDecoded = ViewerWebBridge::decodeWsFrames($mBuf);
        self::assertCount(1, $mDecoded);
        self::assertSame($clientPayload, $mDecoded[0]['payload']);
    }

    public function testHttpTokenAuthAndCrossOriginRejection(): void
    {
        $stateDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-viewer-auth-' . bin2hex(random_bytes(4));
        mkdir($stateDir, 0700, true);
        $loop = LoopFactory::create();
        $state = new PersistentNodeState($stateDir);
        $id = $state->loadOrCreateIdentity();
        $trust = new TrustStore();
        $bridge = new ViewerWebBridge($id, $trust, $state, $loop, OsEnvironment::LinuxNative, sessionToken: 'secret-token-123');
        $info = $bridge->start(0);

        $connector = new Connector(['dns' => false], $loop);
        $responses = [];

        $fetch = static function (string $rawReq) use ($connector, $info, &$responses, $loop): \React\Promise\PromiseInterface {
            return $connector->connect("127.0.0.1:{$info['port']}")->then(static function (ConnectionInterface $conn) use ($rawReq): \React\Promise\PromiseInterface {
                $deferred = new \React\Promise\Deferred();
                $data = '';
                $conn->on('data', static function (string $chunk) use (&$data): void {
                    $data .= $chunk;
                });
                $conn->on('close', static function () use (&$data, $deferred): void {
                    $deferred->resolve($data);
                });
                $conn->write($rawReq);

                return $deferred->promise();
            });
        };

        $done = false;
        $loop->addTimer(3.0, static function () use ($loop): void {
            $loop->stop();
        });

        $fetch("GET / HTTP/1.1\r\nHost: 127.0.0.1:{$info['port']}\r\nConnection: close\r\n\r\n")
            ->then(static function (string $r) use (&$responses, $fetch, $info) {
                $responses['no_token'] = $r;

                return $fetch("GET /?token=wrong HTTP/1.1\r\nHost: 127.0.0.1:{$info['port']}\r\nConnection: close\r\n\r\n");
            })
            ->then(static function (string $r) use (&$responses, $fetch, $info) {
                $responses['bad_token'] = $r;

                return $fetch("GET /ws?token=secret-token-123 HTTP/1.1\r\nHost: 127.0.0.1:{$info['port']}\r\nOrigin: https://evil.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
            })
            ->then(static function (string $r) use (&$responses, $fetch, $info) {
                $responses['bad_origin'] = $r;

                return $fetch("GET /?token=secret-token-123 HTTP/1.1\r\nHost: 127.0.0.1:{$info['port']}\r\nConnection: close\r\n\r\n");
            })
            ->then(static function (string $r) use (&$responses, &$done, $loop): void {
                $responses['valid_html'] = $r;
                $done = true;
                $loop->stop();
            });

        $loop->run();
        $bridge->close();
        $this->removeDir($stateDir);

        self::assertTrue($done, 'HTTP auth test timed out.');
        self::assertStringStartsWith('HTTP/1.1 403 Forbidden', $responses['no_token']);
        self::assertStringStartsWith('HTTP/1.1 403 Forbidden', $responses['bad_token']);
        self::assertStringStartsWith('HTTP/1.1 403 Forbidden', $responses['bad_origin']);
        self::assertStringStartsWith('HTTP/1.1 200 OK', $responses['valid_html']);
        self::assertStringContainsString('Rigmesh Remote Viewer', $responses['valid_html']);
    }

    public function testEndToEndLoopbackStreamAndHidViaViewerWebBridge(): void
    {
        $stateDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-viewer-e2e-' . bin2hex(random_bytes(4));
        mkdir($stateDir, 0700, true);
        $loop = LoopFactory::create();

        $viewerState = new PersistentNodeState($stateDir);
        $viewerId = $viewerState->loadOrCreateIdentity();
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
        $hostTrust->trust($viewerId->publicKey, 'viewer-pc', $allScopes);
        $viewerTrust = new TrustStore();
        $viewerTrust->trust($hostId->publicKey, 'host-pc', $allScopes);
        $viewerState->saveTrustStore($viewerTrust);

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
        $hostEndpoint = "127.0.0.1:{$udpPort}";
        $viewerState->savePeerEndpoint($hostId->peerId, $hostEndpoint);

        $bridge = new ViewerWebBridge($viewerId, $viewerTrust, $viewerState, $loop, OsEnvironment::LinuxNative, sessionToken: 'e2e-token');
        $info = $bridge->start(0);

        $videoPayload = "\x00\x00\x00\x01\x67\x42\xC0\x1E\x00\x00\x00\x01\x68\xCE\x3C\x80\x00\x00\x00\x01\x65\x88\x84" . str_repeat("\xAB", 1400);
        $connectedStatus = null;
        $receivedBinary = null;
        $disconnectedStatus = null;
        $postVideoStatus = null;
        $videoPushed = false;
        $sentHid = false;
        $disconnectSent = false;

        $connector = new Connector(['dns' => false], $loop);
        $loop->addTimer(4.0, static function () use ($loop): void {
            $loop->stop();
        });

        $connector->connect("127.0.0.1:{$info['port']}")->then(function (ConnectionInterface $conn) use (
            $info,
            $loop,
            $udpServer,
            $bridge,
            $videoPayload,
            &$connectedStatus,
            &$receivedBinary,
            &$postVideoStatus,
            &$disconnectedStatus,
            &$videoPushed,
            &$sentHid,
            &$disconnectSent,
        ): void {
            $rawBuf = '';
            $upgraded = false;

            $conn->on('data', function (string $chunk) use (
                $conn,
                $loop,
                $udpServer,
                $bridge,
                $videoPayload,
                &$rawBuf,
                &$upgraded,
                &$connectedStatus,
                &$receivedBinary,
                &$postVideoStatus,
                &$disconnectedStatus,
                &$videoPushed,
                &$sentHid,
                &$disconnectSent,
            ): void {
                $rawBuf .= $chunk;
                if (!$upgraded) {
                    $hdrEnd = strpos($rawBuf, "\r\n\r\n");
                    if ($hdrEnd === false) {
                        return;
                    }
                    $hdr = substr($rawBuf, 0, $hdrEnd);
                    self::assertStringStartsWith('HTTP/1.1 101 Switching Protocols', $hdr);
                    $rawBuf = substr($rawBuf, $hdrEnd + 4);
                    $upgraded = true;
                    $conn->write(self::encodeMaskedWsClientFrame(json_encode(['type' => 'connect', 'target' => 'host-pc'], JSON_THROW_ON_ERROR)));
                }

                $frames = ViewerWebBridge::decodeWsFrames($rawBuf);
                foreach ($frames as $frame) {
                    if ($frame['opcode'] === 0x2) {
                        $receivedBinary = $frame['payload'];
                        $postVideoStatus = $bridge->statusPayload();
                        if (!$sentHid) {
                            $sentHid = true;
                            foreach ([
                                ['type' => 'mouse_rel', 'dx' => 15, 'dy' => -8],
                                ['type' => 'mouse_abs', 'x' => 32000, 'y' => 16000],
                                ['type' => 'mouse_btn', 'code' => 0, 'pressed' => true],
                                ['type' => 'mouse_btn', 'code' => 0, 'pressed' => false],
                                ['type' => 'key', 'code' => 0x04, 'pressed' => true],
                                ['type' => 'key', 'code' => 0x04, 'pressed' => false],
                                ['type' => 'key', 'code' => 0x05, 'pressed' => true],
                                ['type' => 'android_nav', 'action' => 'back'],
                            ] as $msg) {
                                $conn->write(self::encodeMaskedWsClientFrame(json_encode($msg, JSON_THROW_ON_ERROR)));
                            }
                            $loop->addTimer(0.15, static function () use ($conn, &$disconnectSent): void {
                                $disconnectSent = true;
                                $conn->write(self::encodeMaskedWsClientFrame(json_encode(['type' => 'disconnect'], JSON_THROW_ON_ERROR)));
                            });
                        }
                        continue;
                    }
                    if ($frame['opcode'] === 0x1) {
                        $msg = json_decode($frame['payload'], true);
                        if (!is_array($msg) || ($msg['type'] ?? '') !== 'status') {
                            continue;
                        }
                        if (($msg['connected'] ?? false) === true && !$videoPushed) {
                            $connectedStatus = $msg;
                            $videoPushed = true;
                            $loop->addTimer(0.05, static function () use ($udpServer, $videoPayload): void {
                                $tokens = $udpServer->activeSessionTokens();
                                $encoded = new EncodedFrame(MediaTrack::Video, 1, 1000, true, 'h264', $videoPayload, 1280, 720);
                                foreach (MediaPacketCodec::fragment($encoded, 1170) as $frag) {
                                    foreach ($tokens as $tok) {
                                        $udpServer->sendDatagram($tok, $frag);
                                    }
                                }
                            });
                        } elseif ($disconnectSent && ($msg['connected'] ?? true) === false) {
                            $disconnectedStatus = $msg;
                            $loop->stop();
                        }
                    }
                }
            });

            $conn->write(
                "GET /ws?token=e2e-token HTTP/1.1\r\n"
                . "Host: 127.0.0.1:{$info['port']}\r\n"
                . "Origin: http://127.0.0.1:{$info['port']}\r\n"
                . "Upgrade: websocket\r\n"
                . "Connection: Upgrade\r\n"
                . "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                . "Sec-WebSocket-Version: 13\r\n\r\n"
            );
        });

        $loop->run();
        $bridge->close();
        $udpServer->close();
        $this->removeDir($stateDir);

        self::assertIsArray($connectedStatus);
        self::assertTrue($connectedStatus['connected']);
        self::assertArrayHasKey('keyframes', $connectedStatus);
        self::assertGreaterThanOrEqual(0, $connectedStatus['keyframes']);
        self::assertIsArray($postVideoStatus);
        self::assertSame(1, $postVideoStatus['keyframes'] ?? null);
        self::assertSame('virtual-memory', $connectedStatus['hid_driver']);
        self::assertIsString($receivedBinary);
        self::assertSame(1, ord($receivedBinary[0]));
        self::assertSame(1, ord($receivedBinary[1]));
        self::assertSame($videoPayload, substr($receivedBinary, 18));

        $events = $injector->injectedEvents();
        $kinds = array_map(static fn ($e): InputEventKind => $e->kind, $events);
        self::assertContains(InputEventKind::PointerMoveRel, $kinds);
        self::assertContains(InputEventKind::PointerMoveAbs, $kinds);
        self::assertContains(InputEventKind::PointerButton, $kinds);
        self::assertContains(InputEventKind::KeyDown, $kinds);
        self::assertContains(InputEventKind::KeyUp, $kinds);
        $releasedHeldKey = array_filter(
            $events,
            static fn ($e): bool => $e->kind === InputEventKind::KeyUp && $e->code === 0x05 && !$e->pressed
        );
        self::assertNotEmpty($releasedHeldKey, 'Expected held key 0x05 to be released on disconnect.');
        $backDown = array_filter(
            $events,
            static fn ($e): bool => $e->kind === InputEventKind::KeyDown && $e->code === 0x29 && $e->pressed
        );
        self::assertNotEmpty($backDown, 'Expected android_nav back to emit KeyDown 0x29.');
        self::assertIsArray($disconnectedStatus);
        self::assertFalse($disconnectedStatus['connected']);
    }

    public function testCliViewCommandStartsCleanlyWithoutUndefinedLoopWarning(): void
    {
        $stateDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-cli-view-' . bin2hex(random_bytes(4));
        mkdir($stateDir, 0700, true);
        $stderrFile = $stateDir . DIRECTORY_SEPARATOR . 'stderr.log';
        $bin = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'bin' . DIRECTORY_SEPARATOR . 'rigmesh';
        $pipes = [];
        $proc = null;
        $readyLine = null;
        $stderr = '';

        try {
            $proc = proc_open(
                [PHP_BINARY, $bin, '--state-dir', $stateDir, 'view', '--port', '0'],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['file', $stderrFile, 'w']],
                $pipes,
                dirname(__DIR__),
                null,
                ['bypass_shell' => true],
            );
            self::assertIsResource($proc);
            fclose($pipes[0]);

            while (($line = fgets($pipes[1])) !== false) {
                if (str_contains($line, 'rigmesh.viewer.ready.v1')) {
                    $readyLine = trim($line);
                    break;
                }
            }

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

        self::assertNotNull($readyLine, "Expected rigmesh.viewer.ready.v1 JSON. stderr={$stderr}");
        $decoded = json_decode($readyLine, true);
        self::assertIsArray($decoded);
        self::assertSame('rigmesh.viewer.ready.v1', $decoded['schema'] ?? null);
        self::assertStringStartsWith('http://127.0.0.1:', (string) ($decoded['url'] ?? ''));
        self::assertStringNotContainsString('Undefined variable', $stderr);
        self::assertStringNotContainsString('Fatal error', $stderr);
        self::assertStringNotContainsString('PHP Warning', $stderr);
    }

    public function testViewerWebBridgeSurfacesRemoteMissingFfmpegWarning(): void
    {
        $stateDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-viewer-nofm-' . bin2hex(random_bytes(4));
        mkdir($stateDir, 0700, true);
        $loop = LoopFactory::create();

        try {
            $viewerState = new PersistentNodeState($stateDir);
            $viewerId = $viewerState->loadOrCreateIdentity();
            $hostId = DeviceIdentity::generate();

            $allScopes = [
                CapabilityScope::Observe,
                CapabilityScope::Compute,
                CapabilityScope::StreamView,
                CapabilityScope::InputPointer,
            ];
            $hostTrust = new TrustStore();
            $hostTrust->trust($viewerId->publicKey, 'viewer-pc', $allScopes);
            $viewerTrust = new TrustStore();
            $viewerTrust->trust($hostId->publicKey, 'remote-pc', $allScopes);
            $viewerState->saveTrustStore($viewerTrust);

            $policy = new SharePolicy(
                networkEnabled: true,
                enabledScopes: $allScopes,
                wanEnabled: true,
                allowGuestSharing: true,
                maxConcurrentGuests: 2,
                maxWanBitrateKbps: 12_000,
            );
            $streamServer = new StreamServer(new SyntheticCaptureEncoder(), $policy, $hostTrust, OsEnvironment::Windows);

            $udpServer = new UdpTransportServer(
                identity: $hostId,
                trustStore: $hostTrust,
                handler: static function (Frame $frame, string $remotePeerId) use ($streamServer): Frame {
                    $op = (string) ($frame->header['op'] ?? '');
                    if ($op === 'stream_status') {
                        $reply = $streamServer->handleFrame($frame, $remotePeerId, NetworkScope::WanDirect);

                        return new Frame([
                            ...$reply->header,
                            'capture_source' => 'synthetic',
                            'ffmpeg_available' => false,
                            'stream_video_mode' => 'synthetic',
                        ], $reply->payload);
                    }
                    if (str_starts_with($op, 'stream_')) {
                        return $streamServer->handleFrame($frame, $remotePeerId, NetworkScope::WanDirect);
                    }

                    return new Frame(['ok' => false, 'error' => 'unsupported']);
                },
                loop: $loop,
                enableStunResponder: false,
            );
            $udpAddr = $udpServer->listen('127.0.0.1:0');
            [, $udpPort] = StunCodec::splitHostPort($udpAddr);
            $viewerState->savePeerEndpoint($hostId->peerId, "127.0.0.1:{$udpPort}");

            $bridge = new ViewerWebBridge($viewerId, $viewerTrust, $viewerState, $loop, OsEnvironment::LinuxNative);
            $result = null;
            $loop->addTimer(4.0, static function () use ($loop): void {
                $loop->stop();
            });
            $bridge->connect('remote-pc')->then(static function (array $status) use (&$result, $loop): void {
                $result = $status;
                $loop->stop();
            });
            $loop->run();
            $bridge->close();
            $udpServer->close();

            self::assertIsArray($result);
            self::assertTrue($result['connected'] ?? false);
            self::assertSame('synthetic', $result['video_mode'] ?? null);
            self::assertStringContainsString('ffmpeg', strtolower((string) ($result['video_warning'] ?? '')));
        } finally {
            $this->removeDir($stateDir);
        }
    }

    public function testReconnectWithNewProfileSupersedesPreviousSessionAndRespectsFastDisconnect(): void
    {
        $stateDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-viewer-reconn-' . bin2hex(random_bytes(4));
        mkdir($stateDir, 0700, true);
        try {
            $loop = LoopFactory::create();
            $viewerState = new PersistentNodeState($stateDir);
            $viewerId = DeviceIdentity::generate();
            $hostId = DeviceIdentity::generate();

            $allScopes = [
                CapabilityScope::Observe,
                CapabilityScope::StreamView,
                CapabilityScope::InputPointer,
                CapabilityScope::InputKeyboard,
            ];
            $hostTrust = new TrustStore();
            $hostTrust->trust($viewerId->publicKey, 'viewer-pc', $allScopes);
            $viewerTrust = new TrustStore();
            $viewerTrust->trust($hostId->publicKey, 'host-pc', $allScopes);
            $viewerState->saveTrustStore($viewerTrust);

            $policy = new SharePolicy(
                networkEnabled: true,
                enabledScopes: $allScopes,
                wanEnabled: true,
                allowGuestSharing: true,
                maxWanBitrateKbps: 25_000,
            );
            $streamServer = new StreamServer(new SyntheticCaptureEncoder(), $policy, $hostTrust, OsEnvironment::Windows);
            $udpServer = new UdpTransportServer(
                identity: $hostId,
                trustStore: $hostTrust,
                handler: static function (Frame $frame, string $remotePeerId) use ($streamServer): Frame {
                    $op = (string) ($frame->header['op'] ?? '');
                    if (str_starts_with($op, 'stream_')) {
                        return $streamServer->handleFrame($frame, $remotePeerId, NetworkScope::WanDirect);
                    }

                    return new Frame(['ok' => true]);
                },
                loop: $loop,
                enableStunResponder: false,
            );
            $udpAddr = $udpServer->listen('127.0.0.1:0');
            [, $udpPort] = StunCodec::splitHostPort($udpAddr);
            $viewerState->savePeerEndpoint($hostId->peerId, "127.0.0.1:{$udpPort}");

            $bridge = new ViewerWebBridge($viewerId, $viewerTrust, $viewerState, $loop, OsEnvironment::LinuxNative, sessionToken: 'reconn-tok');
            $finalStatus = null;

            $loop->addTimer(4.0, static fn () => $loop->stop());

            $bridge->updateStreamProfile(1280, 720, 30, 4000);
            $bridge->connect('host-pc')->then(static function () use ($bridge, &$finalStatus, $loop): void {
                // Fire two overlapping reconnects with different profiles; latest (1920x1080@60) must win.
                $bridge->updateStreamProfile(1600, 900, 30, 8000);
                $bridge->connect('host-pc');
                $bridge->updateStreamProfile(1920, 1080, 60, 12000);
                $bridge->connect('host-pc')->then(static function (array $status) use (&$finalStatus, $loop): void {
                    $finalStatus = $status;
                    $loop->stop();
                });
            });

            $loop->run();
            $bridge->close();
            $udpServer->close();

            self::assertIsArray($finalStatus);
            self::assertTrue($finalStatus['connected'] ?? false);
            self::assertSame('', $finalStatus['error'] ?? null);
            self::assertSame(1920, $finalStatus['width'] ?? null);
            self::assertSame(1080, $finalStatus['height'] ?? null);
        } finally {
            $this->removeDir($stateDir);
        }
    }

    public function testCoalesceControlMessagesPreservesCausalOrder(): void
    {
        $messages = [
            ['type' => 'mouse_abs', 'x' => 100, 'y' => 100],
            ['type' => 'mouse_abs', 'x' => 200, 'y' => 250],
            ['type' => 'mouse_abs', 'x' => 500, 'y' => 600],
            ['type' => 'mouse_btn', 'code' => 0, 'pressed' => true],
            ['type' => 'mouse_rel', 'dx' => 10, 'dy' => -5],
            ['type' => 'mouse_rel', 'dx' => 15, 'dy' => 20],
            ['type' => 'key', 'code' => 0x04, 'pressed' => true],
            ['type' => 'mouse_rel', 'dx' => 5, 'dy' => 5],
        ];

        $out = ViewerWebBridge::coalesceControlMessages($messages);
        self::assertCount(5, $out);
        self::assertSame(['type' => 'mouse_abs', 'x' => 500, 'y' => 600], $out[0]);
        self::assertSame(['type' => 'mouse_btn', 'code' => 0, 'pressed' => true], $out[1]);
        self::assertSame(['type' => 'mouse_rel', 'dx' => 25, 'dy' => 15], $out[2]);
        self::assertSame(['type' => 'key', 'code' => 0x04, 'pressed' => true], $out[3]);
        self::assertSame(['type' => 'mouse_rel', 'dx' => 5, 'dy' => 5], $out[4]);
    }

    public function testIsPrivateLanHostClassification(): void
    {
        self::assertTrue(ViewerWebBridge::isPrivateLanHost('127.0.0.1'));
        self::assertTrue(ViewerWebBridge::isPrivateLanHost('localhost'));
        self::assertTrue(ViewerWebBridge::isPrivateLanHost('::1'));
        self::assertTrue(ViewerWebBridge::isPrivateLanHost('192.0.2.1') === false);
        self::assertTrue(ViewerWebBridge::isPrivateLanHost('10.1.2.3'));
        self::assertTrue(ViewerWebBridge::isPrivateLanHost('172.16.0.10'));
        self::assertTrue(ViewerWebBridge::isPrivateLanHost('172.31.255.254'));
        self::assertFalse(ViewerWebBridge::isPrivateLanHost('172.32.0.1'));
        self::assertTrue(ViewerWebBridge::isPrivateLanHost('192.168.1.42'));
        self::assertTrue(ViewerWebBridge::isPrivateLanHost('[fe80::1]'));
        self::assertTrue(ViewerWebBridge::isPrivateLanHost('fd00::1234'));
        self::assertFalse(ViewerWebBridge::isPrivateLanHost('203.0.113.5'));
        self::assertFalse(ViewerWebBridge::isPrivateLanHost('example.com'));
    }

    public function testDecodeBinaryControlMessageAndCoalescing(): void
    {
        $abs1 = ViewerWebBridge::decodeBinaryControlMessage(pack('Cnn', 0x10, 1000, 2000));
        $abs2 = ViewerWebBridge::decodeBinaryControlMessage(pack('Cnn', 0x10, 4000, 5000));
        $rel1 = ViewerWebBridge::decodeBinaryControlMessage(pack('Cnn', 0x11, 65531, 10)); // -5, +10
        $rel2 = ViewerWebBridge::decodeBinaryControlMessage(pack('Cnn', 0x11, 12, 65526)); // +12, -10
        $btn = ViewerWebBridge::decodeBinaryControlMessage(pack('CCC', 0x12, 1, 1));
        $wheel = ViewerWebBridge::decodeBinaryControlMessage(pack('CCC', 0x13, 255, 1)); // -1, +1
        $key = ViewerWebBridge::decodeBinaryControlMessage(pack('CCC', 0x14, 0x04, 1));

        self::assertSame(['type' => 'mouse_abs', 'x' => 1000, 'y' => 2000], $abs1);
        self::assertSame(['type' => 'mouse_rel', 'dx' => -5, 'dy' => 10], $rel1);
        self::assertSame(['type' => 'mouse_rel', 'dx' => 12, 'dy' => -10], $rel2);
        self::assertSame(['type' => 'mouse_btn', 'code' => 1, 'pressed' => true], $btn);
        self::assertSame(['type' => 'mouse_wheel', 'wx' => -1, 'wy' => 1], $wheel);
        self::assertSame(['type' => 'key', 'code' => 0x04, 'pressed' => true], $key);
        self::assertNull(ViewerWebBridge::decodeBinaryControlMessage("\x10\x01"));
        self::assertNull(ViewerWebBridge::decodeBinaryControlMessage("\x99\x00\x00"));

        $mixed = ViewerWebBridge::coalesceControlMessages([
            $abs1,
            $abs2,
            $btn,
            $rel1,
            $rel2,
            $key,
        ]);
        self::assertCount(4, $mixed);
        self::assertSame($abs2, $mixed[0]);
        self::assertSame($btn, $mixed[1]);
        self::assertSame(['type' => 'mouse_rel', 'dx' => 7, 'dy' => 0], $mixed[2]);
        self::assertSame($key, $mixed[3]);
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

    public function testPackAudioMessageHeaderAndPayload(): void
    {
        $payload = str_repeat("\x5A", 488);
        $frame = new EncodedFrame(
            track: MediaTrack::Audio,
            frameId: 77,
            ptsUs: 123_456,
            isKeyframe: true,
            codec: 'ima-adpcm',
            payload: $payload,
            width: 0,
            height: 0,
        );
        $packed = ViewerWebBridge::packAudioMessage($frame);
        self::assertSame(14 + 488, strlen($packed));
        self::assertSame(0x02, ord($packed[0]));
        self::assertSame(0x00, ord($packed[1]));
        $hdr = unpack('Nid/Jpts', $packed, 2);
        self::assertSame(77, $hdr['id']);
        self::assertSame(123_456, $hdr['pts']);
        self::assertSame($payload, substr($packed, 14));
    }
}
