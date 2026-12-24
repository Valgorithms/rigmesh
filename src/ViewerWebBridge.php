<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh;

use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\EventLoop\TimerInterface;
use React\Promise\Deferred;
use React\Promise\PromiseInterface;
use React\Socket\ConnectionInterface;
use React\Socket\SocketServer;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Peripherals\Model\HidEvent;
use Valgorithms\Rigmesh\Peripherals\Model\InputEventKind;
use Valgorithms\Rigmesh\Peripherals\PeripheralClient;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Stream\Model\EncodedFrame;
use Valgorithms\Rigmesh\Stream\Model\MediaTrack;
use Valgorithms\Rigmesh\Stream\Model\ReceiverFeedback;
use Valgorithms\Rigmesh\Stream\Model\StreamProfile;
use Valgorithms\Rigmesh\Stream\Model\VideoCodec;
use Valgorithms\Rigmesh\Stream\StreamClient;
use Valgorithms\Rigmesh\Stream\StreamPresets;
use Valgorithms\Rigmesh\Transport\Wan\StunCodec;
use Valgorithms\Rigmesh\Transport\Wan\UdpTransportClient;

use function React\Promise\resolve;

/**
 * Loopback-only (127.0.0.1) authenticated HTTP + RFC 6455 WebSocket bridge enabling
 * any PC browser with WebCodecs H.264 decoding to view and control remote PC or Android Rigmesh hosts.
 */
final class ViewerWebBridge
{
    public const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
    public const MAX_CLIENT_WS_FRAME_BYTES = 65_536;

    private readonly LoopInterface $loop;
    private readonly string $sessionToken;
    private readonly string $htmlTemplate;

    private ?SocketServer $server = null;
    private int $boundPort = 0;

    /** @var array<int, array{conn: ConnectionInterface, buf: string, congested: bool}> */
    private array $wsClients = [];

    private ?UdpTransportClient $udpClient = null;
    private ?StreamClient $streamClient = null;
    private ?PeripheralClient $peripheralClient = null;
    private ?string $sessionId = null;
    private ?TimerInterface $feedbackTimer = null;

    private int $connectGeneration = 0;
    private bool $connected = false;
    private bool $drawRemoteCursor = true;
    private string $activePreset = StreamPresets::ID_SMOOTH_DEFAULT;
    private string $filterMode = StreamPresets::FILTER_LINEAR;
    private bool $integerScale = false;
    private string $targetLabel = '';
    private string $targetEndpoint = '';
    private string $remoteOsEnv = 'unknown';
    private string $hidDriver = 'none';
    private bool $hidLive = false;
    private float $rttMs = 0.0;
    private int $videoWidth = 1280;
    private int $videoHeight = 720;
    private int $totalFrames = 0;
    private int $keyframeCount = 0;
    private int $lastFrameId = 0;
    private int $fpsWindowFrames = 0;
    private float $fpsWindowStart = 0.0;
    private float $currentFps = 0.0;
    private int $bytesWindow = 0;
    private int $inputSeq = 1;
    private int $lastInstantIdrRequestNs = 0;
    private string $lastError = '';
    private ?string $lastKeyframeMessage = null;
    private string $remoteVideoMode = 'unknown';
    private string $videoWarning = '';

    /** @var (callable(string, bool): void)|null */
    private $binaryBroadcastHook = null;

    /** @var (callable(array<string, mixed>): void)|null */
    private $statusBroadcastHook = null;

    public function __construct(
        private readonly DeviceIdentity $identity,
        private readonly TrustStore $trustStore,
        private readonly PersistentNodeState $state,
        ?LoopInterface $loop = null,
        private readonly OsEnvironment $osEnv = OsEnvironment::Unknown,
        private int $defaultWidth = 1280,
        private int $defaultHeight = 720,
        private int $defaultFps = 30,
        private int $defaultBitrateKbps = 4000,
        ?string $sessionToken = null,
    ) {
        $this->loop = $loop ?? Loop::get();
        $this->sessionToken = ($sessionToken !== null && trim($sessionToken) !== '')
            ? trim($sessionToken)
            : bin2hex(random_bytes(16));
        $this->videoWidth = max(160, $defaultWidth);
        $this->videoHeight = max(120, $defaultHeight);

        $uiPath = __DIR__ . DIRECTORY_SEPARATOR . 'ViewerUi.html';
        $html = is_file($uiPath) ? file_get_contents($uiPath) : false;
        if (!is_string($html) || $html === '') {
            throw new RuntimeException('Viewer UI asset missing: ' . $uiPath);
        }
        $this->htmlTemplate = $html;
    }

    /**
     * @param (callable(string, bool): void)|null $hook
     */
    public function setBinaryBroadcastHook(?callable $hook): void
    {
        $this->binaryBroadcastHook = $hook;
    }

    /**
     * @param (callable(array<string, mixed>): void)|null $hook
     */
    public function setStatusBroadcastHook(?callable $hook): void
    {
        $this->statusBroadcastHook = $hook;
    }

    public function isConnected(): bool
    {
        return $this->connected;
    }

    public function lastKeyframeMessage(): ?string
    {
        return $this->lastKeyframeMessage;
    }

    public function updateStreamProfile(int $width, int $height, int $fps, int $bitrateKbps): void
    {
        $this->defaultWidth = max(StreamPresets::MIN_WIDTH, min(StreamPresets::MAX_WIDTH, $width));
        $this->defaultHeight = max(StreamPresets::MIN_HEIGHT, min(StreamPresets::MAX_HEIGHT, $height));
        $this->defaultFps = max(StreamPresets::MIN_FPS, min(StreamPresets::MAX_FPS, $fps));
        $this->defaultBitrateKbps = max(StreamPresets::MIN_BITRATE_KBPS, min(StreamPresets::MAX_BITRATE_KBPS, $bitrateKbps));
    }

    /**
     * Apply a named StreamPresets entry and return its resolved metadata, or null if unknown.
     *
     * @return array<string, mixed>|null
     */
    public function applyPreset(string $presetId, ?int $width = null, ?int $height = null): ?array
    {
        $preset = StreamPresets::find($presetId, $width, $height);
        if ($preset === null) {
            return null;
        }
        $this->activePreset = $preset['id'];
        $this->filterMode = StreamPresets::normalizeFilter((string) $preset['filter']);
        $this->integerScale = (bool) $preset['integer_scale'];
        $this->updateStreamProfile(
            $width ?? $this->defaultWidth,
            $height ?? $this->defaultHeight,
            (int) $preset['fps'],
            (int) $preset['bitrate_kbps'],
        );

        return $preset;
    }

    public function setRenderOptions(?string $presetId = null, ?string $filterMode = null, ?bool $integerScale = null): void
    {
        if ($presetId !== null) {
            $this->activePreset = StreamPresets::normalizePresetId($presetId);
        }
        if ($filterMode !== null) {
            $this->filterMode = StreamPresets::normalizeFilter($filterMode);
        }
        if ($integerScale !== null) {
            $this->integerScale = $integerScale;
        }
    }

    /**
     * Bind the loopback-only HTTP/WebSocket bridge on 127.0.0.1.
     *
     * @return array{host: string, port: int, token: string, url: string}
     */
    public function start(int $port = 0): array
    {
        if ($this->server !== null) {
            return $this->endpointInfo();
        }
        $bindPort = max(0, min(65535, $port));
        $server = new SocketServer("127.0.0.1:{$bindPort}", [], $this->loop);
        $rawAddr = (string) $server->getAddress();
        [, $actualPort] = StunCodec::splitHostPort((string) preg_replace('#^tcp://#i', '', $rawAddr));
        $this->server = $server;
        $this->boundPort = $actualPort;

        $server->on('connection', function (ConnectionInterface $conn): void {
            $this->handleNewConnection($conn);
        });

        return $this->endpointInfo();
    }

    /**
     * @return array{host: string, port: int, token: string, url: string}
     */
    public function endpointInfo(): array
    {
        return [
            'host' => '127.0.0.1',
            'port' => $this->boundPort,
            'token' => $this->sessionToken,
            'url' => "http://127.0.0.1:{$this->boundPort}/?token={$this->sessionToken}",
        ];
    }

    /**
     * @return list<array{peer_id: string, label: string, endpoint: string}>
     */
    public function listPeers(): array
    {
        $trust = $this->state->loadTrustStore();
        $endpoints = $this->state->loadPeerEndpoints();
        $out = [];
        foreach ($trust->all() as $peer) {
            if ($peer->revoked || $peer->isExpired()) {
                continue;
            }
            $ep = $endpoints[$peer->peerId] ?? '';
            if ($ep === '') {
                continue;
            }
            $out[] = [
                'peer_id' => $peer->peerId,
                'label' => $peer->label,
                'endpoint' => $ep,
            ];
        }

        return $out;
    }

    /**
     * @return array{endpoint: string, label: string, peer_id: ?string}
     */
    public function resolveTarget(string $target): array
    {
        $trimmed = trim($target);
        if ($trimmed === '') {
            throw new RuntimeException('Target peer or host:port is required.');
        }

        $peers = $this->listPeers();
        foreach ($peers as $peer) {
            if ($peer['peer_id'] === $trimmed) {
                return [
                    'endpoint' => $peer['endpoint'],
                    'label' => $peer['label'],
                    'peer_id' => $peer['peer_id'],
                ];
            }
        }
        $lower = strtolower($trimmed);
        foreach ($peers as $peer) {
            if (strtolower($peer['label']) === $lower) {
                return [
                    'endpoint' => $peer['endpoint'],
                    'label' => $peer['label'],
                    'peer_id' => $peer['peer_id'],
                ];
            }
        }

        $normalized = StunCodec::normalizeEndpoint($trimmed);
        [, $port] = StunCodec::splitHostPort($normalized);
        if ($port < 1 || $port > 65535) {
            throw new RuntimeException("Invalid endpoint port: {$port}");
        }

        return [
            'endpoint' => $normalized,
            'label' => $normalized,
            'peer_id' => null,
        ];
    }

    /**
     * @return PromiseInterface<array<string, mixed>>
     */
    public function connect(string $target): PromiseInterface
    {
        try {
            $resolved = $this->resolveTarget($target);
        } catch (Throwable $e) {
            $this->lastError = PrivacySanitizer::sanitizeString($e->getMessage());
            $this->broadcastStatus();

            return resolve($this->statusPayload());
        }

        $gen = ++$this->connectGeneration;

        return $this->disconnectInternal(broadcast: false)->then(function () use ($resolved, $gen): PromiseInterface {
            if ($gen !== $this->connectGeneration) {
                return resolve($this->statusPayload());
            }

            $this->state->syncTrustStoreInto($this->trustStore);
            [$host] = StunCodec::splitHostPort($resolved['endpoint']);
            $bindUri = self::isLoopbackHost($host) ? '127.0.0.1:0' : '0.0.0.0:0';

            $udp = new UdpTransportClient(
                peerEndpoint: $resolved['endpoint'],
                identity: $this->identity,
                trustStore: $this->trustStore,
                timeoutSeconds: 3.5,
                loop: $this->loop,
                bindUri: $bindUri,
                osEnv: $this->osEnv,
            );
            $stream = new StreamClient($udp);
            $peripherals = new PeripheralClient($udp);

            $this->udpClient = $udp;
            $this->streamClient = $stream;
            $this->peripheralClient = $peripherals;
            $this->targetEndpoint = $resolved['endpoint'];
            $this->targetLabel = $resolved['label'];
            $this->lastError = '';
            $this->remoteOsEnv = 'unknown';
            $this->hidDriver = 'none';
            $this->hidLive = false;
            $this->totalFrames = 0;
            $this->keyframeCount = 0;
            $this->lastFrameId = 0;
            $this->fpsWindowFrames = 0;
            $this->fpsWindowStart = microtime(true);
            $this->currentFps = 0.0;
            $this->bytesWindow = 0;
            $this->lastKeyframeMessage = null;
            $this->remoteVideoMode = 'unknown';
            $this->videoWarning = '';

            $profile = new StreamProfile(
                width: max(160, $this->defaultWidth),
                height: max(120, $this->defaultHeight),
                fps: max(15, min(120, $this->defaultFps)),
                bitrateKbps: max(500, $this->defaultBitrateKbps),
                videoCodec: VideoCodec::H264,
            );

            $stream->onFrame(function (EncodedFrame $frame) use ($gen): void {
                if ($gen !== $this->connectGeneration) {
                    return;
                }
                if ($frame->track === MediaTrack::Video) {
                    $this->handleIncomingVideoFrame($frame);
                } elseif ($frame->track === MediaTrack::Audio) {
                    $this->handleIncomingAudioFrame($frame);
                }
            });
            $stream->onIdrNeeded(function () use ($gen, $stream): void {
                if ($gen !== $this->connectGeneration || !$this->connected || $this->sessionId === null) {
                    return;
                }
                $nowNs = hrtime(true);
                if (($nowNs - $this->lastInstantIdrRequestNs) < 350_000_000) {
                    return;
                }
                $this->lastInstantIdrRequestNs = $nowNs;
                $stream->reassembler()->consumeIdrRecoveryFlag();
                $stream->requestIdr($this->sessionId)->then(static fn () => null, static fn () => null);
            });

            return $udp->probeRttMs(1.0)
                ->then(
                    function (float $rtt) use ($gen, $udp): float {
                        if ($gen !== $this->connectGeneration) {
                            $udp->close();

                            return 0.0;
                        }
                        $this->rttMs = round($rtt, 2);

                        return $this->rttMs;
                    },
                    function () use ($gen, $udp): float {
                        if ($gen !== $this->connectGeneration) {
                            $udp->close();

                            return 0.0;
                        }
                        $this->rttMs = 0.0;

                        return 0.0;
                    }
                )
                ->then(function () use ($gen, $udp, $stream, $profile, $host): PromiseInterface {
                    if ($gen !== $this->connectGeneration) {
                        $udp->close();

                        return resolve(null);
                    }

                    return $stream->openSession(
                        'desktop',
                        $profile,
                        preferSkipCrc: true,
                        maxFragmentPayload: self::isPrivateLanHost($host) ? 1400 : 1170,
                        drawMouse: $this->drawRemoteCursor,
                    );
                })
                ->then(function ($desc) use ($gen, $udp, $peripherals): PromiseInterface {
                    if ($gen !== $this->connectGeneration) {
                        $udp->close();

                        return resolve(null);
                    }
                    if ($desc === null || $this->streamClient === null) {
                        return resolve(null);
                    }
                    $this->sessionId = $desc->sessionId;
                    $this->videoWidth = max(160, $desc->profile->width);
                    $this->videoHeight = max(120, $desc->profile->height);
                    $this->remoteOsEnv = $desc->osEnv->value;
                    $this->connected = true;

                    return $this->acquireBestPeripheralLease($peripherals);
                })
                ->then(function () use ($gen, $udp, $stream): PromiseInterface {
                    if ($gen !== $this->connectGeneration) {
                        $udp->close();

                        return resolve(null);
                    }
                    if ($this->streamClient === null) {
                        return resolve(null);
                    }

                    return $stream->status()->then(
                        function (array $st) use ($gen): null {
                            if ($gen !== $this->connectGeneration) {
                                return null;
                            }
                            $captureSource = strtolower(trim((string) ($st['capture_source'] ?? '')));
                            $ffmpegAvail = $st['ffmpeg_available'] ?? null;
                            $streamLastError = trim((string) ($st['stream_last_error'] ?? ''));
                            if ($ffmpegAvail === false || $captureSource === 'synthetic') {
                                $this->remoteVideoMode = 'synthetic';
                                $this->videoWarning = "Remote host '{$this->targetLabel}' is missing ffmpeg for desktop video capture. Run install-windows.ps1 on that PC (or install ffmpeg on PATH) and restart Rigmesh.";
                            } else {
                                if (isset($st['stream_video_mode']) && is_string($st['stream_video_mode']) && trim($st['stream_video_mode']) !== '') {
                                    $this->remoteVideoMode = trim($st['stream_video_mode']);
                                }
                                $this->videoWarning = $streamLastError !== ''
                                    ? "Remote host '{$this->targetLabel}' capture warning: {$streamLastError}"
                                    : '';
                            }

                            return null;
                        },
                        static fn (): null => null
                    );
                })
                ->then(function () use ($gen, $udp): array {
                    if ($gen !== $this->connectGeneration) {
                        $udp->close();

                        return $this->statusPayload();
                    }
                    $this->startFeedbackTimer();
                    $this->broadcastStatus();

                    return $this->statusPayload();
                })
                ->then(null, function (Throwable $e) use ($gen, $udp): array {
                    if ($gen !== $this->connectGeneration) {
                        $udp->close();

                        return $this->statusPayload();
                    }
                    $this->lastError = PrivacySanitizer::sanitizeString($e->getMessage());
                    $this->cleanupTransportOnly();
                    $this->broadcastStatus();

                    return $this->statusPayload();
                });
        });
    }

    /**
     * @return PromiseInterface<void>
     */
    public function disconnect(): PromiseInterface
    {
        $this->connectGeneration++;

        return $this->disconnectInternal(broadcast: true);
    }

    /**
     * @return PromiseInterface<void>
     */
    private function disconnectInternal(bool $broadcast): PromiseInterface
    {
        if ($this->feedbackTimer !== null) {
            $this->loop->cancelTimer($this->feedbackTimer);
            $this->feedbackTimer = null;
        }

        $peripherals = $this->peripheralClient;
        $stream = $this->streamClient;
        $sessionId = $this->sessionId;
        $udp = $this->udpClient;

        $this->connected = false;
        $this->peripheralClient = null;
        $this->streamClient = null;
        $this->sessionId = null;
        $this->udpClient = null;
        $this->hidDriver = 'none';
        $this->hidLive = false;
        $this->totalFrames = 0;
        $this->keyframeCount = 0;
        $this->lastFrameId = 0;
        $this->lastKeyframeMessage = null;
        $this->currentFps = 0.0;
        $this->remoteVideoMode = 'unknown';
        $this->videoWarning = '';

        if ($udp === null) {
            if ($broadcast) {
                $this->broadcastStatus();
            }

            return resolve(null);
        }

        $tasks = [];
        if ($peripherals !== null) {
            $tasks[] = $peripherals->releaseAll()->then(static fn () => null, static fn () => null);
        }
        if ($stream !== null && $sessionId !== null && $sessionId !== '') {
            $tasks[] = $stream->closeSession($sessionId)->then(static fn () => null, static fn () => null);
        }

        if ($tasks === []) {
            $udp->close();
            if ($broadcast) {
                $this->broadcastStatus();
            }

            return resolve(null);
        }

        $deferred = new Deferred();
        $done = false;
        $remaining = count($tasks);
        $capTimer = null;

        $finish = function () use (&$done, &$capTimer, $udp, $broadcast, $deferred): void {
            if ($done) {
                return;
            }
            $done = true;
            if ($capTimer !== null) {
                $this->loop->cancelTimer($capTimer);
                $capTimer = null;
            }
            $udp->close();
            if ($broadcast) {
                $this->broadcastStatus();
            }
            $deferred->resolve(null);
        };

        $capTimer = $this->loop->addTimer(0.6, $finish);
        foreach ($tasks as $task) {
            $task->then(
                static function () use (&$remaining, $finish): void {
                    $remaining--;
                    if ($remaining <= 0) {
                        $finish();
                    }
                },
                static function () use (&$remaining, $finish): void {
                    $remaining--;
                    if ($remaining <= 0) {
                        $finish();
                    }
                },
            );
        }

        return $deferred->promise();
    }

    public function close(): void
    {
        if ($this->feedbackTimer !== null) {
            $this->loop->cancelTimer($this->feedbackTimer);
            $this->feedbackTimer = null;
        }
        $this->cleanupTransportOnly();

        foreach ($this->wsClients as $id => $entry) {
            unset($this->wsClients[$id]);
            try {
                $entry['conn']->close();
            } catch (Throwable) {
            }
        }
        if ($this->server !== null) {
            $this->server->close();
            $this->server = null;
        }
    }

    /**
     * @return array<string, mixed>
     */
    public function statusPayload(): array
    {
        $dropped = $this->streamClient?->reassembler()->droppedVideoFrames() ?? 0;

        return [
            'type' => 'status',
            'connected' => $this->connected,
            'target_label' => $this->targetLabel,
            'target_endpoint' => $this->targetEndpoint,
            'os_env' => $this->remoteOsEnv,
            'hid_driver' => $this->hidDriver,
            'hid_live' => $this->hidLive,
            'video_mode' => $this->remoteVideoMode,
            'video_warning' => $this->videoWarning,
            'draw_mouse' => $this->drawRemoteCursor,
            'preset' => $this->activePreset,
            'filter' => $this->filterMode,
            'integer_scale' => $this->integerScale,
            'rtt_ms' => $this->rttMs,
            'width' => $this->videoWidth,
            'height' => $this->videoHeight,
            'fps' => round($this->currentFps, 1),
            'frames' => $this->totalFrames,
            'keyframes' => $this->keyframeCount,
            'dropped' => $dropped,
            'error' => $this->lastError,
            'peers' => $this->listPeers(),
        ];
    }

    public static function isLoopbackHost(string $host): bool
    {
        $h = strtolower(trim($host, " \t\n\r\0\x0B[]"));

        return $h === '127.0.0.1' || $h === 'localhost' || $h === '::1';
    }

    public static function isPrivateLanHost(string $host): bool
    {
        $h = strtolower(trim($host, " \t\n\r\0\x0B[]"));
        if ($h === '') {
            return false;
        }
        if ($h === 'localhost' || $h === '::1') {
            return true;
        }
        $packed = @inet_pton($h);
        if (!is_string($packed)) {
            return false;
        }
        if (strlen($packed) === 16) {
            if ($packed === str_repeat("\x00", 15) . "\x01") {
                return true;
            }
            $b0 = ord($packed[0]);
            $b1 = ord($packed[1]);
            // fc00::/7 (ULA) or fe80::/10 (link-local)
            if (($b0 & 0xFE) === 0xFC || ($b0 === 0xFE && ($b1 & 0xC0) === 0x80)) {
                return true;
            }
            // IPv4-mapped IPv6 ::ffff:a.b.c.d
            if (substr($packed, 0, 12) === str_repeat("\x00", 10) . "\xff\xff") {
                $packed = substr($packed, 12, 4);
            } else {
                return false;
            }
        }
        if (strlen($packed) !== 4) {
            return false;
        }
        $o0 = ord($packed[0]);
        $o1 = ord($packed[1]);

        return $o0 === 127
            || $o0 === 10
            || ($o0 === 172 && $o1 >= 16 && $o1 <= 31)
            || ($o0 === 192 && $o1 === 168);
    }

    public static function encodeWsFrame(string $payload, int $opcode = 0x1): string
    {
        $len = strlen($payload);
        $header = chr(0x80 | ($opcode & 0x0F));
        if ($len <= 125) {
            $header .= chr($len);
        } elseif ($len <= 65535) {
            $header .= chr(126) . pack('n', $len);
        } else {
            $header .= chr(127) . pack('J', $len);
        }

        return $header . $payload;
    }

    /**
     * Decode zero or more complete RFC 6455 frames from the front of $buffer, leaving partial bytes intact.
     *
     * @return list<array{opcode: int, payload: string}>
     */
    public static function decodeWsFrames(string &$buffer): array
    {
        $frames = [];
        while (true) {
            $bufLen = strlen($buffer);
            if ($bufLen < 2) {
                break;
            }
            $b0 = ord($buffer[0]);
            $b1 = ord($buffer[1]);
            $opcode = $b0 & 0x0F;
            $masked = ($b1 & 0x80) !== 0;
            $len = $b1 & 0x7F;
            $offset = 2;

            if ($len === 126) {
                if ($bufLen < 4) {
                    break;
                }
                /** @var array{len: int} $u */
                $u = unpack('nlen', substr($buffer, 2, 2));
                $len = (int) $u['len'];
                $offset = 4;
            } elseif ($len === 127) {
                if ($bufLen < 10) {
                    break;
                }
                /** @var array{len: int} $u */
                $u = unpack('Jlen', substr($buffer, 2, 8));
                $len = (int) $u['len'];
                $offset = 10;
            }

            if ($len < 0 || $len > self::MAX_CLIENT_WS_FRAME_BYTES) {
                throw new RuntimeException('WebSocket client frame exceeds maximum allowed size.');
            }

            $maskKey = '';
            if ($masked) {
                if ($bufLen < $offset + 4) {
                    break;
                }
                $maskKey = substr($buffer, $offset, 4);
                $offset += 4;
            }
            if ($bufLen < $offset + $len) {
                break;
            }

            $payload = substr($buffer, $offset, $len);
            if ($masked && $len > 0) {
                $payload ^= substr(str_repeat($maskKey, (int) (($len + 3) / 4)), 0, $len);
            }

            $buffer = substr($buffer, $offset + $len);
            $frames[] = ['opcode' => $opcode, 'payload' => $payload];
        }

        return $frames;
    }

    /**
     * Coalesce consecutive pointer movement control messages within a single WebSocket read batch
     * (latest-wins for mouse_abs, summed clamped dx/dy for mouse_rel) without reordering across
     * discrete events (clicks, wheel, keys, connect/disconnect, release_all, android_nav).
     *
     * @param list<array<string, mixed>> $messages
     * @return list<array<string, mixed>>
     */
    public static function coalesceControlMessages(array $messages): array
    {
        /** @var list<array<string, mixed>> $out */
        $out = [];
        foreach ($messages as $msg) {
            $type = (string) ($msg['type'] ?? '');
            $lastIdx = count($out) - 1;
            if ($lastIdx >= 0) {
                $prevType = (string) ($out[$lastIdx]['type'] ?? '');
                if ($type === 'mouse_abs' && $prevType === 'mouse_abs') {
                    $out[$lastIdx] = $msg;
                    continue;
                }
                if ($type === 'mouse_rel' && $prevType === 'mouse_rel') {
                    $out[$lastIdx] = [
                        'type' => 'mouse_rel',
                        'dx' => max(-2000, min(2000, (int) ($out[$lastIdx]['dx'] ?? 0) + (int) ($msg['dx'] ?? 0))),
                        'dy' => max(-2000, min(2000, (int) ($out[$lastIdx]['dy'] ?? 0) + (int) ($msg['dy'] ?? 0))),
                    ];
                    continue;
                }
            }
            $out[] = $msg;
        }

        return $out;
    }

    /**
     * Decode compact binary WebSocket input control messages (0x10..0x14):
     * - 0x10 (5B): mouse_abs [u16 x, u16 y]
     * - 0x11 (5B): mouse_rel [i16 dx, i16 dy]
     * - 0x12 (3B): mouse_btn [u8 code, u8 pressed]
     * - 0x13 (3B): mouse_wheel [i8 wx, i8 wy]
     * - 0x14 (3B): key [u8 code, u8 pressed]
     *
     * @return array<string, mixed>|null
     */
    public static function decodeBinaryControlMessage(string $payload): ?array
    {
        $len = strlen($payload);
        if ($len < 3) {
            return null;
        }
        $type = ord($payload[0]);
        if ($type === 0x10 && $len === 5) {
            /** @var array{x: int, y: int} $u */
            $u = unpack('nx/ny', $payload, 1);

            return ['type' => 'mouse_abs', 'x' => $u['x'], 'y' => $u['y']];
        }
        if ($type === 0x11 && $len === 5) {
            /** @var array{dx: int, dy: int} $u */
            $u = unpack('ndx/ndy', $payload, 1);
            $dx = $u['dx'] >= 0x8000 ? $u['dx'] - 0x10000 : $u['dx'];
            $dy = $u['dy'] >= 0x8000 ? $u['dy'] - 0x10000 : $u['dy'];

            return ['type' => 'mouse_rel', 'dx' => $dx, 'dy' => $dy];
        }
        if ($type === 0x12 && $len === 3) {
            return ['type' => 'mouse_btn', 'code' => ord($payload[1]), 'pressed' => ord($payload[2]) !== 0];
        }
        if ($type === 0x13 && $len === 3) {
            $wx = ord($payload[1]);
            $wy = ord($payload[2]);

            return [
                'type' => 'mouse_wheel',
                'wx' => $wx >= 0x80 ? $wx - 0x100 : $wx,
                'wy' => $wy >= 0x80 ? $wy - 0x100 : $wy,
            ];
        }
        if ($type === 0x14 && $len === 3) {
            return ['type' => 'key', 'code' => ord($payload[1]), 'pressed' => ord($payload[2]) !== 0];
        }

        return null;
    }

    public static function packVideoMessage(EncodedFrame $frame, int $fallbackWidth, int $fallbackHeight): string
    {
        $w = $frame->width > 0 ? $frame->width : max(160, $fallbackWidth);
        $h = $frame->height > 0 ? $frame->height : max(120, $fallbackHeight);

        return chr(0x01)
            . chr($frame->isKeyframe ? 1 : 0)
            . pack('N', $w)
            . pack('N', $h)
            . pack('J', max(0, $frame->ptsUs))
            . $frame->payload;
    }

    public static function packAudioMessage(EncodedFrame $frame): string
    {
        return chr(0x02)
            . chr(0x00)
            . pack('NJ', max(0, $frame->frameId), max(0, $frame->ptsUs))
            . $frame->payload;
    }

    private function handleNewConnection(ConnectionInterface $conn): void
    {
        LiveVideoStreamer::enableTcpNoDelay($conn);
        $reqBuf = '';
        $upgraded = false;
        $connId = spl_object_id($conn);

        $conn->on('data', function (string $chunk) use ($conn, $connId, &$reqBuf, &$upgraded): void {
            if ($upgraded) {
                if (!isset($this->wsClients[$connId])) {
                    return;
                }
                $this->wsClients[$connId]['buf'] .= $chunk;
                try {
                    $frames = self::decodeWsFrames($this->wsClients[$connId]['buf']);
                } catch (Throwable) {
                    $this->dropWsClient($connId);

                    return;
                }
                $this->processWsFrameBatch($connId, $frames);

                return;
            }

            $reqBuf .= $chunk;
            if (strlen($reqBuf) > 16_384) {
                $this->sendHttpResponse($conn, 431, 'Request Header Fields Too Large', 'text/plain', 'Header too large.');

                return;
            }
            $headerEnd = strpos($reqBuf, "\r\n\r\n");
            if ($headerEnd === false) {
                return;
            }

            $rawHeader = substr($reqBuf, 0, $headerEnd);
            $trailing = substr($reqBuf, $headerEnd + 4);
            $lines = explode("\r\n", $rawHeader);
            $requestLine = array_shift($lines) ?? '';
            $parts = explode(' ', $requestLine);
            $method = strtoupper($parts[0] ?? '');
            $rawTarget = $parts[1] ?? '/';

            $headers = [];
            foreach ($lines as $line) {
                $colon = strpos($line, ':');
                if ($colon === false) {
                    continue;
                }
                $k = strtolower(trim(substr($line, 0, $colon)));
                $v = trim(substr($line, $colon + 1));
                $headers[$k] = $v;
            }

            $parsedUrl = parse_url($rawTarget);
            $path = is_array($parsedUrl) ? (string) ($parsedUrl['path'] ?? '/') : '/';
            $query = [];
            if (is_array($parsedUrl) && isset($parsedUrl['query'])) {
                parse_str((string) $parsedUrl['query'], $query);
            }
            $providedToken = is_string($query['token'] ?? null) ? $query['token'] : '';
            if (!hash_equals($this->sessionToken, $providedToken)) {
                $this->sendHttpResponse($conn, 403, 'Forbidden', 'text/plain', 'Invalid or missing viewer token.');

                return;
            }

            if ($method !== 'GET') {
                $this->sendHttpResponse($conn, 405, 'Method Not Allowed', 'text/plain', 'Only GET is supported.');

                return;
            }

            if ($path === '/') {
                $csp = "default-src 'self' 'unsafe-inline'; connect-src ws://127.0.0.1:{$this->boundPort} ws://localhost:{$this->boundPort}";
                $extraHeaders = [
                    'X-Content-Type-Options' => 'nosniff',
                    'Cache-Control' => 'no-store',
                    'Content-Security-Policy' => $csp,
                ];
                $this->sendHttpResponse($conn, 200, 'OK', 'text/html; charset=utf-8', $this->htmlTemplate, $extraHeaders);

                return;
            }

            if ($path === '/api/peers') {
                $body = json_encode(['peers' => $this->listPeers()], JSON_UNESCAPED_SLASHES) ?: '{"peers":[]}';
                $this->sendHttpResponse($conn, 200, 'OK', 'application/json', $body, ['Cache-Control' => 'no-store']);

                return;
            }

            if ($path === '/api/presets') {
                $body = json_encode([
                    'schema' => StreamPresets::SCHEMA,
                    'presets' => StreamPresets::all(),
                ], JSON_UNESCAPED_SLASHES) ?: '{"presets":{}}';
                $this->sendHttpResponse($conn, 200, 'OK', 'application/json', $body, ['Cache-Control' => 'no-store']);

                return;
            }

            if ($path === '/ws') {
                $origin = $headers['origin'] ?? '';
                if ($origin !== '') {
                    $normOrigin = strtolower(rtrim($origin, '/'));
                    $allowedA = "http://127.0.0.1:{$this->boundPort}";
                    $allowedB = "http://localhost:{$this->boundPort}";
                    if ($normOrigin !== $allowedA && $normOrigin !== $allowedB) {
                        $this->sendHttpResponse($conn, 403, 'Forbidden', 'text/plain', 'Cross-origin WebSocket rejected.');

                        return;
                    }
                }
                $wsKey = $headers['sec-websocket-key'] ?? '';
                if ($wsKey === '') {
                    $this->sendHttpResponse($conn, 400, 'Bad Request', 'text/plain', 'Missing Sec-WebSocket-Key.');

                    return;
                }
                $accept = base64_encode(sha1($wsKey . self::WS_GUID, true));
                $upgradeReply = "HTTP/1.1 101 Switching Protocols\r\n"
                    . "Upgrade: websocket\r\n"
                    . "Connection: Upgrade\r\n"
                    . "Sec-WebSocket-Accept: {$accept}\r\n"
                    . "\r\n";
                $conn->write($upgradeReply);
                $upgraded = true;
                $this->wsClients[$connId] = ['conn' => $conn, 'buf' => $trailing, 'congested' => false];
                $conn->on('drain', function () use ($connId): void {
                    if (isset($this->wsClients[$connId])) {
                        $this->wsClients[$connId]['congested'] = false;
                    }
                });

                $this->sendWsJson($conn, $this->statusPayload());
                if ($this->connected && $this->lastKeyframeMessage !== null) {
                    $conn->write(self::encodeWsFrame($this->lastKeyframeMessage, 0x2));
                }

                if ($trailing !== '') {
                    try {
                        $frames = self::decodeWsFrames($this->wsClients[$connId]['buf']);
                        foreach ($frames as $frame) {
                            $this->handleWsFrame($connId, $frame['opcode'], $frame['payload']);
                        }
                    } catch (Throwable) {
                        $this->dropWsClient($connId);
                    }
                }

                return;
            }

            $this->sendHttpResponse($conn, 404, 'Not Found', 'text/plain', 'Not found.');
        });

        $conn->on('close', function () use ($connId): void {
            unset($this->wsClients[$connId]);
        });
        $conn->on('error', function () use ($connId): void {
            unset($this->wsClients[$connId]);
        });
    }

    /**
     * @param array<string, string> $extraHeaders
     */
    private function sendHttpResponse(
        ConnectionInterface $conn,
        int $code,
        string $reason,
        string $contentType,
        string $body,
        array $extraHeaders = [],
    ): void {
        $resp = "HTTP/1.1 {$code} {$reason}\r\n"
            . "Content-Type: {$contentType}\r\n"
            . 'Content-Length: ' . strlen($body) . "\r\n"
            . "Connection: close\r\n";
        foreach ($extraHeaders as $k => $v) {
            $resp .= "{$k}: {$v}\r\n";
        }
        $resp .= "\r\n" . $body;
        $conn->end($resp);
    }

    /**
     * @param list<array{opcode: int, payload: string}> $frames
     */
    private function processWsFrameBatch(int $connId, array $frames): void
    {
        /** @var list<array<string, mixed>> $textBatch */
        $textBatch = [];
        $flushText = function () use (&$textBatch): void {
            if ($textBatch === []) {
                return;
            }
            foreach (self::coalesceControlMessages($textBatch) as $msg) {
                $this->handleControlMessage($msg);
            }
            $textBatch = [];
        };

        foreach ($frames as $frame) {
            $entry = $this->wsClients[$connId] ?? null;
            if ($entry === null) {
                $textBatch = [];

                return;
            }
            $opcode = $frame['opcode'];
            $payload = $frame['payload'];
            if ($opcode === 0x8) {
                $flushText();
                $this->dropWsClient($connId);

                return;
            }
            if ($opcode === 0x9) {
                $entry['conn']->write(self::encodeWsFrame($payload, 0xA));
                continue;
            }
            if ($opcode === 0x2) {
                $decoded = self::decodeBinaryControlMessage($payload);
                if ($decoded !== null) {
                    $textBatch[] = $decoded;
                }
                continue;
            }
            if ($opcode !== 0x1 || $payload === '') {
                continue;
            }
            try {
                /** @var mixed $msg */
                $msg = json_decode($payload, true, 16, JSON_THROW_ON_ERROR);
            } catch (Throwable) {
                continue;
            }
            if (is_array($msg)) {
                $textBatch[] = $msg;
            }
        }

        $flushText();
    }

    private function handleWsFrame(int $connId, int $opcode, string $payload): void
    {
        $this->processWsFrameBatch($connId, [['opcode' => $opcode, 'payload' => $payload]]);
    }

    /**
     * @param array<string, mixed> $msg
     */
    public function handleControlMessage(array $msg): void
    {
        $type = (string) ($msg['type'] ?? '');
        if ($type === 'connect') {
            if (array_key_exists('draw_mouse', $msg)) {
                $this->drawRemoteCursor = (bool) $msg['draw_mouse'];
            }
            if (isset($msg['preset']) && is_string($msg['preset']) && trim($msg['preset']) !== '') {
                $this->applyPreset($msg['preset']);
            }
            if (isset($msg['filter']) && is_string($msg['filter'])) {
                $this->filterMode = StreamPresets::normalizeFilter($msg['filter']);
            }
            if (array_key_exists('integer_scale', $msg)) {
                $this->integerScale = (bool) $msg['integer_scale'];
            }
            if (
                isset($msg['width'])
                || isset($msg['height'])
                || isset($msg['fps'])
                || isset($msg['bitrate'])
            ) {
                $this->updateStreamProfile(
                    (int) ($msg['width'] ?? $this->defaultWidth),
                    (int) ($msg['height'] ?? $this->defaultHeight),
                    (int) ($msg['fps'] ?? $this->defaultFps),
                    (int) ($msg['bitrate'] ?? $this->defaultBitrateKbps),
                );
            }
            $target = (string) ($msg['target'] ?? '');
            $this->connect($target);

            return;
        }
        if ($type === 'disconnect') {
            $this->disconnect();

            return;
        }
        if ($type === 'request_idr') {
            if ($this->streamClient !== null && $this->sessionId !== null) {
                $this->streamClient->requestIdr($this->sessionId)->then(static fn () => null, static fn () => null);
            }

            return;
        }
        if ($type === 'release_all') {
            $this->sendHidEvent(new HidEvent(
                seq: $this->inputSeq++,
                timestampUs: $this->nowUs(),
                kind: InputEventKind::ReleaseAll,
            ));

            return;
        }
        if ($type === 'mouse_rel') {
            $dx = max(-2000, min(2000, (int) ($msg['dx'] ?? 0)));
            $dy = max(-2000, min(2000, (int) ($msg['dy'] ?? 0)));
            if ($dx !== 0 || $dy !== 0) {
                $this->sendHidEvent(new HidEvent(
                    seq: $this->inputSeq++,
                    timestampUs: $this->nowUs(),
                    kind: InputEventKind::PointerMoveRel,
                    dx: $dx,
                    dy: $dy,
                ));
            }

            return;
        }
        if ($type === 'mouse_abs') {
            $x = max(0, min(65535, (int) ($msg['x'] ?? 0)));
            $y = max(0, min(65535, (int) ($msg['y'] ?? 0)));
            $this->sendHidEvent(new HidEvent(
                seq: $this->inputSeq++,
                timestampUs: $this->nowUs(),
                kind: InputEventKind::PointerMoveAbs,
                dx: $x,
                dy: $y,
            ));

            return;
        }
        if ($type === 'mouse_btn') {
            $code = max(0, min(2, (int) ($msg['code'] ?? 0)));
            $pressed = (bool) ($msg['pressed'] ?? false);
            $this->sendHidEvent(new HidEvent(
                seq: $this->inputSeq++,
                timestampUs: $this->nowUs(),
                kind: InputEventKind::PointerButton,
                code: $code,
                pressed: $pressed,
            ));

            return;
        }
        if ($type === 'mouse_wheel') {
            $wx = max(-10, min(10, (int) ($msg['wx'] ?? 0)));
            $wy = max(-10, min(10, (int) ($msg['wy'] ?? 0)));
            if ($wx !== 0 || $wy !== 0) {
                $this->sendHidEvent(new HidEvent(
                    seq: $this->inputSeq++,
                    timestampUs: $this->nowUs(),
                    kind: InputEventKind::PointerWheel,
                    wheelX: $wx,
                    wheelY: $wy,
                ));
            }

            return;
        }
        if ($type === 'key') {
            $code = (int) ($msg['code'] ?? 0);
            if ($code > 0 && $code <= 255) {
                $pressed = (bool) ($msg['pressed'] ?? false);
                $this->sendHidEvent(new HidEvent(
                    seq: $this->inputSeq++,
                    timestampUs: $this->nowUs(),
                    kind: $pressed ? InputEventKind::KeyDown : InputEventKind::KeyUp,
                    code: $code,
                    pressed: $pressed,
                ));
            }

            return;
        }
        if ($type === 'android_nav') {
            $action = strtolower((string) ($msg['action'] ?? ''));
            $hidCode = match ($action) {
                'back' => 0x29,
                'home' => 0x4A,
                'recents' => 0x65,
                default => 0,
            };
            if ($hidCode > 0) {
                $this->sendHidEvent(new HidEvent(
                    seq: $this->inputSeq++,
                    timestampUs: $this->nowUs(),
                    kind: InputEventKind::KeyDown,
                    code: $hidCode,
                    pressed: true,
                ));
                $this->sendHidEvent(new HidEvent(
                    seq: $this->inputSeq++,
                    timestampUs: $this->nowUs(),
                    kind: InputEventKind::KeyUp,
                    code: $hidCode,
                    pressed: false,
                ));
            }
        }
    }

    private function sendHidEvent(HidEvent $event): void
    {
        if (!$this->connected || $this->peripheralClient === null) {
            return;
        }
        $this->peripheralClient->sendEvent($event, preferDatagram: true)
            ->then(static fn () => null, static fn () => null);
    }

    /**
     * @return PromiseInterface<null>
     */
    private function acquireBestPeripheralLease(PeripheralClient $peripherals): PromiseInterface
    {
        $candidates = [
            [CapabilityScope::InputPointer, CapabilityScope::InputKeyboard, CapabilityScope::InputGamepad],
            [CapabilityScope::InputPointer, CapabilityScope::InputKeyboard],
            [CapabilityScope::InputPointer],
        ];

        $attempt = function (int $idx) use (&$attempt, $candidates, $peripherals): PromiseInterface {
            if ($idx >= count($candidates)) {
                $this->hidDriver = 'observe-only';
                $this->hidLive = false;

                return resolve(null);
            }

            return $peripherals->acquireLease($candidates[$idx])
                ->then(
                    fn (): PromiseInterface => $peripherals->status()->then(
                        function (array $st): null {
                            $driver = (string) ($st['driver'] ?? 'unknown');
                            $this->hidDriver = $driver;
                            if (isset($st['os_env']) && is_string($st['os_env']) && $st['os_env'] !== '') {
                                $this->remoteOsEnv = $st['os_env'];
                            }
                            $this->hidLive = ($driver === 'native-hid-bridge' || $driver === 'android-accessibility' || ($st['live_input'] ?? false) === true);

                            return null;
                        },
                        function (): null {
                            $this->hidDriver = 'leased';
                            $this->hidLive = false;

                            return null;
                        }
                    ),
                    fn (): PromiseInterface => $attempt($idx + 1)
                );
        };

        return $attempt(0);
    }

    private function handleIncomingVideoFrame(EncodedFrame $frame): void
    {
        if ($frame->width > 0) {
            $this->videoWidth = $frame->width;
        }
        if ($frame->height > 0) {
            $this->videoHeight = $frame->height;
        }
        $this->totalFrames++;
        $this->lastFrameId = $frame->frameId;
        $this->fpsWindowFrames++;
        $this->bytesWindow += strlen($frame->payload);

        $now = microtime(true);
        $elapsed = $now - $this->fpsWindowStart;
        if ($elapsed >= 1.0) {
            $this->currentFps = $this->fpsWindowFrames / max(0.001, $elapsed);
            $this->fpsWindowFrames = 0;
            $this->fpsWindowStart = $now;
        }

        $packed = self::packVideoMessage($frame, $this->videoWidth, $this->videoHeight);
        if ($frame->isKeyframe) {
            $this->keyframeCount++;
            $this->lastKeyframeMessage = $packed;
        }
        if ($this->binaryBroadcastHook !== null) {
            ($this->binaryBroadcastHook)($packed, $frame->isKeyframe);
        }
        if ($this->wsClients !== []) {
            $wire = self::encodeWsFrame($packed, 0x2);
            foreach ($this->wsClients as $id => $entry) {
                if (!$frame->isKeyframe && ($entry['congested'] ?? false) === true) {
                    continue;
                }
                if ($entry['conn']->write($wire) === false) {
                    $this->wsClients[$id]['congested'] = true;
                }
            }
        }
    }

    private function handleIncomingAudioFrame(EncodedFrame $frame): void
    {
        if ($this->wsClients === [] || $frame->payload === '') {
            return;
        }
        $packed = self::packAudioMessage($frame);
        $wire = self::encodeWsFrame($packed, 0x2);
        foreach ($this->wsClients as $id => $entry) {
            if (($entry['congested'] ?? false) === true) {
                continue;
            }
            if ($entry['conn']->write($wire) === false) {
                $this->wsClients[$id]['congested'] = true;
            }
        }
    }

    private function startFeedbackTimer(): void
    {
        if ($this->feedbackTimer !== null) {
            $this->loop->cancelTimer($this->feedbackTimer);
        }
        $this->feedbackTimer = $this->loop->addPeriodicTimer(2.0, function (): void {
            if (!$this->connected || $this->streamClient === null || $this->sessionId === null) {
                return;
            }
            $needsIdr = $this->streamClient->reassembler()->consumeIdrRecoveryFlag();
            $mbps = ($this->bytesWindow * 8.0) / 2_000_000.0;
            $this->bytesWindow = 0;
            $feedback = new ReceiverFeedback(
                sessionId: $this->sessionId,
                lastReceivedFrameId: $this->lastFrameId,
                rttMs: $this->rttMs,
                jitterMs: 0.0,
                packetLossPercent: $needsIdr ? 5.0 : 0.0,
                estimatedReceiveMbps: round($mbps, 2),
                requestIdr: $needsIdr,
            );
            $this->streamClient->sendFeedback($feedback)->then(static fn () => null, static fn () => null);
            $this->udpClient?->probeRttMs(0.8)->then(
                function (float $rtt): void {
                    $this->rttMs = round($rtt, 2);
                },
                static fn () => null,
            );
            $this->broadcastStatus();
        });
    }

    private function cleanupTransportOnly(): void
    {
        $this->connected = false;
        $this->streamClient = null;
        $this->peripheralClient = null;
        $this->sessionId = null;
        $this->totalFrames = 0;
        $this->keyframeCount = 0;
        $this->lastFrameId = 0;
        $this->lastKeyframeMessage = null;
        $this->hidDriver = 'none';
        $this->hidLive = false;
        $this->remoteVideoMode = 'unknown';
        $this->videoWarning = '';
        if ($this->udpClient !== null) {
            $this->udpClient->close();
            $this->udpClient = null;
        }
    }

    private function broadcastStatus(): void
    {
        $payload = null;
        if ($this->statusBroadcastHook !== null) {
            $payload = $this->statusPayload();
            ($this->statusBroadcastHook)($payload);
        }
        if ($this->wsClients === []) {
            return;
        }
        $json = json_encode($payload ?? $this->statusPayload(), JSON_UNESCAPED_SLASHES) ?: '{}';
        $wire = self::encodeWsFrame($json, 0x1);
        foreach ($this->wsClients as $entry) {
            $entry['conn']->write($wire);
        }
    }

    private function sendWsJson(ConnectionInterface $conn, array $payload): void
    {
        $json = json_encode($payload, JSON_UNESCAPED_SLASHES) ?: '{}';
        $conn->write(self::encodeWsFrame($json, 0x1));
    }

    private function dropWsClient(int $connId): void
    {
        $entry = $this->wsClients[$connId] ?? null;
        unset($this->wsClients[$connId]);
        if ($entry !== null) {
            try {
                $entry['conn']->close();
            } catch (Throwable) {
            }
        }
    }

    private function nowUs(): int
    {
        return (int) (hrtime(true) / 1000);
    }
}
