<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh;

use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\EventLoop\TimerInterface;
use React\Promise\PromiseInterface;
use React\Socket\ConnectionInterface;
use React\Socket\SocketServer;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Stream\StreamPresets;
use Valgorithms\Rigmesh\Transport\Wan\StunCodec;

use function React\Promise\resolve;

/**
 * Loopback-only (127.0.0.1) authenticated HTTP + RFC 6455 WebSocket bridge powering
 * the Rigmesh Desktop Control Center. Composes ViewerWebBridge so users can manage
 * their host node, pair devices, probe/delegate workloads, update the mesh, and view
 * or control remote PC/Android screens from a single desktop window.
 */
final class DesktopAppBridge
{
    public const int MAX_LOG_ENTRIES = 80;

    private readonly LoopInterface $loop;
    private readonly string $sessionToken;
    private readonly string $htmlTemplate;

    /** @var array<string, callable> */
    private readonly array $callbacks;

    private ?SocketServer $server = null;
    private int $boundPort = 0;

    /** @var array<int, array{conn: ConnectionInterface, buf: string, congested: bool}> */
    private array $wsClients = [];

    /** @var list<array{ts: string, level: string, message: string}> */
    private array $logs = [];

    private ?TimerInterface $stateTimer = null;
    private bool $lastPairingOpen = false;
    private int $lastActiveIncomingStreams = 0;
    private bool $doctorBusy = false;

    /**
     * @param array<string, callable> $callbacks
     */
    public function __construct(
        private readonly DeviceIdentity $identity,
        private readonly TrustStore $trustStore,
        private readonly PersistentNodeState $state,
        private readonly ViewerWebBridge $viewer,
        ?LoopInterface $loop = null,
        private readonly string $appVersion = '0.17.0',
        private readonly string $localLabel = 'rigmesh-node',
        private readonly OsEnvironment $osEnv = OsEnvironment::Unknown,
        array $callbacks = [],
        ?string $sessionToken = null,
        ?string $htmlTemplateOverride = null,
        private readonly string $repoHead = '',
    ) {
        $this->loop = $loop ?? Loop::get();
        $this->callbacks = $callbacks;
        $this->sessionToken = ($sessionToken !== null && trim($sessionToken) !== '')
            ? trim($sessionToken)
            : bin2hex(random_bytes(16));

        if ($htmlTemplateOverride !== null) {
            $this->htmlTemplate = $htmlTemplateOverride;
        } else {
            $uiPath = __DIR__ . DIRECTORY_SEPARATOR . 'DesktopUi.html';
            $html = is_file($uiPath) ? file_get_contents($uiPath) : false;
            if (!is_string($html) || $html === '') {
                throw new RuntimeException('Desktop UI asset missing: ' . $uiPath);
            }
            $this->htmlTemplate = $html;
        }

        $this->viewer->setBinaryBroadcastHook(function (string $packed, bool $isKeyframe = false): void {
            $this->broadcastBinary($packed, $isKeyframe);
        });
        $this->viewer->setStatusBroadcastHook(function (array $status): void {
            $this->broadcastJson([...$status, 'type' => 'viewer_status']);
        });
    }

    /**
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

        $this->stateTimer = $this->loop->addPeriodicTimer(1.0, function (): void {
            if ($this->wsClients === []) {
                return;
            }
            $host = $this->readHostStatus();
            $pairingOpen = (bool) (($host['pairing']['open'] ?? false) === true);
            $incoming = (int) ($host['active_stream_sessions'] ?? 0);
            if ($pairingOpen || $this->lastPairingOpen || $incoming !== $this->lastActiveIncomingStreams) {
                $this->lastPairingOpen = $pairingOpen;
                $this->lastActiveIncomingStreams = $incoming;
                $this->broadcastDesktopStatus();
            }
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

    public function close(): void
    {
        if ($this->stateTimer !== null) {
            $this->loop->cancelTimer($this->stateTimer);
            $this->stateTimer = null;
        }
        $this->viewer->setBinaryBroadcastHook(null);
        $this->viewer->setStatusBroadcastHook(null);
        $this->viewer->close();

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

    public function pushLog(string $level, string $message): void
    {
        $cleanLevel = in_array($level, ['info', 'warn', 'error'], true) ? $level : 'info';
        $cleanMsg = PrivacySanitizer::sanitizeString(trim($message));
        if ($cleanMsg === '') {
            return;
        }
        $entry = [
            'ts' => gmdate('H:i:s'),
            'level' => $cleanLevel,
            'message' => $cleanMsg,
        ];
        $this->logs[] = $entry;
        if (count($this->logs) > self::MAX_LOG_ENTRIES) {
            $this->logs = array_slice($this->logs, -self::MAX_LOG_ENTRIES);
        }
        $this->broadcastJson(['type' => 'log_entry', 'entry' => $entry]);
    }

    /**
     * @return array<string, mixed>
     */
    public function desktopStatusPayload(): array
    {
        $host = $this->readHostStatus();
        $prefs = $this->state->loadDesktopPrefs();
        $peers = $this->buildPeerList();
        $verifiedFeatures = $this->state->loadVerifiedFeatures();
        $lastUpdate = $this->readLastUpdateFile();

        return [
            'type' => 'desktop_status',
            'app_version' => $this->appVersion,
            'pid' => getmypid(),
            'local' => [
                'peer_id' => $this->identity->peerId,
                'label' => $this->localLabel,
                'os_env' => $this->osEnv->value,
                'verified_features' => $verifiedFeatures,
                'host' => $host,
            ],
            'prefs' => $prefs,
            'peers' => $peers,
            'last_update' => $lastUpdate,
            'logs' => $this->logs,
            'viewer_connected' => $this->viewer->isConnected(),
        ];
    }

    public function broadcastDesktopStatus(): void
    {
        if ($this->wsClients === []) {
            return;
        }
        $this->broadcastJson($this->desktopStatusPayload());
    }

    /**
     * @param array<string, mixed> $extra
     */
    public function broadcastNotice(string $type, array $extra = []): void
    {
        $this->broadcastJson([...$extra, 'type' => $type]);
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
                    $frames = ViewerWebBridge::decodeWsFrames($this->wsClients[$connId]['buf']);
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
                $this->sendHttpResponse($conn, 403, 'Forbidden', 'text/plain', 'Invalid or missing desktop token.');

                return;
            }

            if ($method !== 'GET') {
                $this->sendHttpResponse($conn, 405, 'Method Not Allowed', 'text/plain', 'Only GET is supported.');

                return;
            }

            if ($path === '/') {
                $csp = "default-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src ws://127.0.0.1:{$this->boundPort} ws://localhost:{$this->boundPort} http://127.0.0.1:{$this->boundPort} http://localhost:{$this->boundPort}";
                $extraHeaders = [
                    'X-Content-Type-Options' => 'nosniff',
                    'Cache-Control' => 'no-store',
                    'Content-Security-Policy' => $csp,
                ];
                $this->sendHttpResponse($conn, 200, 'OK', 'text/html; charset=utf-8', $this->htmlTemplate, $extraHeaders);

                return;
            }

            if ($path === '/api/ping') {
                $body = json_encode([
                    'ok' => true,
                    'schema' => 'rigmesh.desktop.ping.v1',
                    'version' => $this->appVersion,
                    'head' => $this->repoHead,
                    'pid' => getmypid(),
                    'url' => $this->endpointInfo()['url'],
                ], JSON_UNESCAPED_SLASHES) ?: '{"ok":true}';
                $this->sendHttpResponse($conn, 200, 'OK', 'application/json', $body, ['Cache-Control' => 'no-store']);

                return;
            }

            if ($path === '/api/state') {
                $body = json_encode($this->desktopStatusPayload(), JSON_UNESCAPED_SLASHES) ?: '{}';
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

            if ($path === '/api/audio') {
                $audioState = $this->invokeSync('audio_state', [], [
                    'ok' => true,
                    'available' => false,
                    'inputs' => [],
                    'buses' => [],
                    'devices' => [],
                    'matrix' => [],
                ]);
                $body = json_encode($audioState, JSON_UNESCAPED_SLASHES) ?: '{"ok":false}';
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
                $accept = base64_encode(sha1($wsKey . ViewerWebBridge::WS_GUID, true));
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

                $this->sendWsJson($conn, $this->desktopStatusPayload());
                $this->sendWsJson($conn, [...$this->viewer->statusPayload(), 'type' => 'viewer_status']);
                $cachedKeyframe = $this->viewer->lastKeyframeMessage();
                if ($this->viewer->isConnected() && $cachedKeyframe !== null) {
                    $conn->write(ViewerWebBridge::encodeWsFrame($cachedKeyframe, 0x2));
                }

                if ($trailing !== '') {
                    try {
                        $frames = ViewerWebBridge::decodeWsFrames($this->wsClients[$connId]['buf']);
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
     * @param list<array{opcode: int, payload: string}> $frames
     */
    private function processWsFrameBatch(int $connId, array $frames): void
    {
        /** @var list<array<string, mixed>> $textBatch */
        $textBatch = [];
        $flushText = function () use ($connId, &$textBatch): void {
            if ($textBatch === []) {
                return;
            }
            $entry = $this->wsClients[$connId] ?? null;
            if ($entry === null) {
                $textBatch = [];

                return;
            }
            foreach (ViewerWebBridge::coalesceControlMessages($textBatch) as $msg) {
                $this->handleWsMessage($connId, $entry['conn'], $msg);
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
                $entry['conn']->write(ViewerWebBridge::encodeWsFrame($payload, 0xA));
                continue;
            }
            if ($opcode === 0x2) {
                $decoded = ViewerWebBridge::decodeBinaryControlMessage($payload);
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
    private function handleWsMessage(int $connId, ConnectionInterface $conn, array $msg): void
    {
        $type = (string) ($msg['type'] ?? '');

        // Forward remote screen/control events to the composed ViewerWebBridge.
        if (in_array($type, [
            'connect',
            'disconnect',
            'request_idr',
            'release_all',
            'mouse_rel',
            'mouse_abs',
            'mouse_btn',
            'mouse_wheel',
            'key',
            'android_nav',
        ], true)) {
            if ($type === 'connect') {
                $target = (string) ($msg['target'] ?? '');
                try {
                    $resolved = $this->viewer->resolveTarget($target);
                    $resolvedPeerId = is_string($resolved['peer_id']) && $resolved['peer_id'] !== '' ? $resolved['peer_id'] : null;
                    if ($resolvedPeerId === null && $resolved['endpoint'] !== '') {
                        foreach ($this->state->loadPeerEndpoints() as $pid => $ep) {
                            if ($ep === $resolved['endpoint']) {
                                $resolvedPeerId = $pid;
                                break;
                            }
                        }
                    }
                    if ($resolvedPeerId !== null) {
                        $this->state->saveDesktopPrefs(['last_connected_peer_id' => $resolvedPeerId]);
                    }
                } catch (Throwable) {
                    // Let ViewerWebBridge emit the connection validation error.
                }
            }
            $this->viewer->handleControlMessage($msg);

            return;
        }

        if ($type === 'save_prefs') {
            $toSave = [];
            if (array_key_exists('lan_discovery_mode', $msg)) {
                $toSave['lan_discovery_mode'] = LanPairingService::normalizeDiscoveryMode((string) $msg['lan_discovery_mode']);
            }
            if (array_key_exists('auto_refresh_lan_endpoints', $msg)) {
                $toSave['auto_refresh_lan_endpoints'] = (bool) $msg['auto_refresh_lan_endpoints'];
            }
            if (array_key_exists('auto_reconnect', $msg)) {
                $toSave['auto_reconnect'] = (bool) $msg['auto_reconnect'];
            }
            if (array_key_exists('auto_reconnect_peer_id', $msg)) {
                $toSave['auto_reconnect_peer_id'] = substr(trim((string) $msg['auto_reconnect_peer_id']), 0, 64);
            }
            if (array_key_exists('unattended_control', $msg)) {
                $toSave['unattended_control'] = (bool) $msg['unattended_control'];
            }
            if (array_key_exists('last_connected_peer_id', $msg)) {
                $toSave['last_connected_peer_id'] = substr(trim((string) $msg['last_connected_peer_id']), 0, 64);
            }
            if (array_key_exists('ai_autonomy_tier', $msg)) {
                $toSave['ai_autonomy_tier'] = \Valgorithms\Rigmesh\Agent\AgentPolicy::normalizeTier((string) $msg['ai_autonomy_tier']);
            }
            if (array_key_exists('agent_allow_clipboard', $msg)) {
                $toSave['agent_allow_clipboard'] = (bool) $msg['agent_allow_clipboard'];
            }
            if (array_key_exists('agent_file_root', $msg)) {
                $toSave['agent_file_root'] = substr(trim((string) $msg['agent_file_root']), 0, 260);
            }
            if (array_key_exists('agent_exec_allowlist', $msg) && is_array($msg['agent_exec_allowlist'])) {
                $toSave['agent_exec_allowlist'] = \Valgorithms\Rigmesh\Agent\AgentPolicy::normalizeExecAllowlist($msg['agent_exec_allowlist']);
            }

            if ($toSave !== []) {
                $this->state->saveDesktopPrefs($toSave);
            }
            if (array_key_exists('lan_discovery_mode', $toSave)) {
                $this->invokeSync('set_discovery_mode', [$toSave['lan_discovery_mode']], ['ok' => true]);
                $this->pushLog('info', 'LAN discovery policy set to ' . $toSave['lan_discovery_mode'] . '.');
            }
            if (array_key_exists('ai_autonomy_tier', $toSave)) {
                $this->pushLog('info', 'AI autonomy tier set to ' . $toSave['ai_autonomy_tier'] . '.');
            }
            if (array_key_exists('agent_allow_clipboard', $toSave)) {
                $this->pushLog('info', 'AI clipboard access ' . ($toSave['agent_allow_clipboard'] ? 'enabled.' : 'disabled.'));
            }
            if (($toSave['unattended_control'] ?? false) === true) {
                $result = $this->invokeSync('toggle_live_hid', [true], ['ok' => false, 'error' => 'Not supported in this mode.']);
                if (($result['ok'] ?? false) === true) {
                    $effectiveLive = (bool) ($result['live'] ?? false);
                    $this->state->saveDesktopPrefs([
                        'live_hid' => $effectiveLive,
                        'unattended_control' => $effectiveLive,
                    ]);
                    $this->pushLog('info', $effectiveLive
                        ? 'Unattended remote control enabled (Live OS input active; Emergency Stop still overrides).'
                        : 'Unattended remote control unavailable because Live OS input did not activate.');
                } else {
                    $this->state->saveDesktopPrefs(['unattended_control' => false]);
                    $this->pushLog('warn', 'Could not enable unattended remote control: ' . (string) ($result['error'] ?? 'unknown error'));
                }
            }
            $this->sendWsJson($conn, [
                'type' => 'prefs_saved',
                'ok' => true,
                'prefs' => $this->state->loadDesktopPrefs(),
            ]);
            $this->broadcastDesktopStatus();

            return;
        }

        if ($type === 'get_agent_audit') {
            $limit = max(1, min(200, (int) ($msg['limit'] ?? 50)));
            $res = $this->invokeSync('agent_audit_tail', [$limit], ['ok' => true, 'entries' => []]);
            $this->sendWsJson($conn, [...$res, 'type' => 'agent_audit_result']);

            return;
        }

        if ($type === 'verify_agent_audit') {
            $res = $this->invokeSync('agent_audit_verify', [], ['ok' => false, 'verified' => false, 'error' => 'Audit verifier unavailable.']);
            $this->sendWsJson($conn, [...$res, 'type' => 'agent_audit_verified']);

            return;
        }

        if ($type === 'update_viewer_prefs') {
            $width = max(StreamPresets::MIN_WIDTH, min(StreamPresets::MAX_WIDTH, (int) ($msg['width'] ?? 1280)));
            $height = max(StreamPresets::MIN_HEIGHT, min(StreamPresets::MAX_HEIGHT, (int) ($msg['height'] ?? 720)));
            $fps = max(StreamPresets::MIN_FPS, min(StreamPresets::MAX_FPS, (int) ($msg['fps'] ?? 30)));
            $bitrate = max(StreamPresets::MIN_BITRATE_KBPS, min(StreamPresets::MAX_BITRATE_KBPS, (int) ($msg['bitrate'] ?? 4000)));
            $presetId = isset($msg['preset']) && is_string($msg['preset'])
                ? StreamPresets::normalizePresetId($msg['preset'])
                : null;
            $filter = isset($msg['filter']) && is_string($msg['filter'])
                ? StreamPresets::normalizeFilter($msg['filter'])
                : null;
            $integerScale = array_key_exists('integer_scale', $msg) ? (bool) $msg['integer_scale'] : null;

            if ($presetId !== null) {
                $presetMeta = StreamPresets::find($presetId);
                if ($presetMeta !== null && !isset($msg['fps'])) {
                    $fps = (int) $presetMeta['fps'];
                }
                if ($presetMeta !== null && !isset($msg['bitrate'])) {
                    $bitrate = (int) $presetMeta['bitrate_kbps'];
                }
                if ($presetMeta !== null && $filter === null) {
                    $filter = (string) $presetMeta['filter'];
                }
                if ($presetMeta !== null && $integerScale === null) {
                    $integerScale = (bool) $presetMeta['integer_scale'];
                }
            }

            $this->viewer->updateStreamProfile($width, $height, $fps, $bitrate);
            $this->viewer->setRenderOptions($presetId, $filter, $integerScale);
            $toSave = [
                'default_width' => $width,
                'default_height' => $height,
                'default_fps' => $fps,
                'default_bitrate_kbps' => $bitrate,
            ];
            if ($presetId !== null) {
                $toSave['default_preset'] = $presetId;
            }
            if ($filter !== null) {
                $toSave['default_filter'] = $filter;
            }
            if ($integerScale !== null) {
                $toSave['integer_scale'] = $integerScale;
            }
            $this->state->saveDesktopPrefs($toSave);
            $this->broadcastDesktopStatus();

            return;
        }

        if ($type === 'get_state') {
            $this->sendWsJson($conn, $this->desktopStatusPayload());
            $this->sendWsJson($conn, [...$this->viewer->statusPayload(), 'type' => 'viewer_status']);

            return;
        }

        if ($type === 'toggle_live_hid') {
            $live = (bool) ($msg['live'] ?? false);
            $result = $this->invokeSync('toggle_live_hid', [$live], ['ok' => false, 'error' => 'Not supported in this mode.']);
            if (($result['ok'] ?? false) === true) {
                $effectiveLive = (bool) ($result['live'] ?? false);
                $prefUpdate = ['live_hid' => $effectiveLive];
                if (!$effectiveLive) {
                    $prefUpdate['unattended_control'] = false;
                }
                $this->state->saveDesktopPrefs($prefUpdate);
                $this->pushLog('info', 'Host input mode set to ' . ($effectiveLive ? 'LIVE OS input' : 'Safe Dry-Run') . '.');
            } else {
                $this->pushLog('warn', 'Failed to switch input mode: ' . (string) ($result['error'] ?? 'unknown error'));
            }
            $this->broadcastDesktopStatus();

            return;
        }

        if ($type === 'set_emergency_stop') {
            $stopped = (bool) ($msg['stopped'] ?? false);
            $this->invokeSync('set_emergency_stop', [$stopped], ['ok' => false]);
            $this->pushLog($stopped ? 'warn' : 'info', $stopped ? 'Emergency Stop activated — all incoming control halted.' : 'Emergency Stop cleared — hosting resumed.');
            $this->broadcastDesktopStatus();

            return;
        }

        if ($type === 'open_pairing') {
            $ttl = max(30, min(900, (int) ($msg['ttl'] ?? 300)));
            $res = $this->invokeSync('open_pairing_window', [$ttl], ['ok' => false, 'error' => 'Host listener is offline.']);
            if (($res['ok'] ?? false) === true) {
                $this->pushLog('info', 'LAN pairing window opened for ' . $ttl . 's.');
            } else {
                $this->pushLog('error', 'Could not open pairing window: ' . (string) ($res['error'] ?? 'error'));
            }
            $this->sendWsJson($conn, [...$res, 'type' => 'pairing_result']);
            $this->broadcastDesktopStatus();

            return;
        }

        if ($type === 'close_pairing') {
            $this->invokeSync('close_pairing_window', [], ['ok' => true]);
            $this->pushLog('info', 'LAN pairing window closed.');
            $this->broadcastDesktopStatus();

            return;
        }

        if ($type === 'lan_discover') {
            $res = $this->invokeSync('lan_discover', [], ['ok' => true, 'peers' => []]);
            $updatedCount = (int) ($res['endpoints_updated'] ?? 0);
            if ($updatedCount > 0) {
                $this->pushLog('info', 'Refreshed ' . $updatedCount . ' paired endpoint(s) from LAN scan.');
                $this->broadcastDesktopStatus();
                $this->broadcastJson([...$this->viewer->statusPayload(), 'type' => 'viewer_status']);
            }
            $this->sendWsJson($conn, [...$res, 'type' => 'discover_result']);

            return;
        }

        if ($type === 'lan_pair_join') {
            $host = trim((string) ($msg['host'] ?? ''));
            $pin = trim((string) ($msg['pin'] ?? ''));
            $discPort = max(1, min(65535, (int) ($msg['discovery_port'] ?? LanPairingService::DEFAULT_DISCOVERY_PORT)));
            $expectedPeerId = isset($msg['expected_peer_id']) && trim((string) $msg['expected_peer_id']) !== ''
                ? trim((string) $msg['expected_peer_id'])
                : null;
            $res = $this->invokeSync('lan_pair_join', [$host, $pin, $discPort, $expectedPeerId], ['ok' => false, 'error' => 'LAN pairing unavailable.']);
            if (($res['ok'] ?? false) === true) {
                $this->state->syncTrustStoreInto($this->trustStore);
                $this->invokeSync('update_peer_notice', [], []);
                $this->pushLog('info', 'Paired with ' . (string) ($res['label'] ?? 'peer') . '.');
            } else {
                $this->pushLog('error', 'LAN pairing failed: ' . (string) ($res['error'] ?? 'error'));
            }
            $this->sendWsJson($conn, [...$res, 'type' => 'pair_join_result']);
            $this->broadcastDesktopStatus();
            $this->broadcastJson([...$this->viewer->statusPayload(), 'type' => 'viewer_status']);

            return;
        }

        if ($type === 'create_android_invite') {
            $endpoint = trim((string) ($msg['endpoint'] ?? ''));
            $label = trim((string) ($msg['label'] ?? $this->localLabel));
            $res = $this->invokeSync('create_android_invite', [$endpoint, $label], ['ok' => false, 'error' => 'Invite generation unavailable.']);
            $this->sendWsJson($conn, [...$res, 'type' => 'invite_result']);

            return;
        }

        if ($type === 'accept_pairing_json') {
            $json = (string) ($msg['json'] ?? '');
            $label = isset($msg['label']) && trim((string) $msg['label']) !== '' ? trim((string) $msg['label']) : null;
            $endpoint = isset($msg['endpoint']) && trim((string) $msg['endpoint']) !== '' ? trim((string) $msg['endpoint']) : null;
            $res = $this->invokeSync('accept_pairing_json', [$json, $label, $endpoint], ['ok' => false, 'error' => 'Import unavailable.']);
            if (($res['ok'] ?? false) === true) {
                $this->state->syncTrustStoreInto($this->trustStore);
                $this->invokeSync('update_peer_notice', [], []);
                $this->pushLog('info', 'Imported trusted peer: ' . (string) ($res['label'] ?? 'peer') . '.');
            } else {
                $this->pushLog('error', 'Invite import failed: ' . (string) ($res['error'] ?? 'error'));
            }
            $this->sendWsJson($conn, [...$res, 'type' => 'pair_accept_result']);
            $this->broadcastDesktopStatus();
            $this->broadcastJson([...$this->viewer->statusPayload(), 'type' => 'viewer_status']);

            return;
        }

        if ($type === 'revoke_peer') {
            $peerId = trim((string) ($msg['peer_id'] ?? ''));
            $ok = $this->state->revokePeer($peerId);
            if ($ok) {
                $this->state->syncTrustStoreInto($this->trustStore);
                $this->invokeSync('update_peer_notice', [], []);
                $this->pushLog('warn', 'Revoked peer trust: ' . $peerId);
            }
            $this->sendWsJson($conn, ['type' => 'revoke_result', 'ok' => $ok, 'peer_id' => $peerId]);
            $this->broadcastDesktopStatus();
            $this->broadcastJson([...$this->viewer->statusPayload(), 'type' => 'viewer_status']);

            return;
        }

        if ($type === 'update_peer') {
            $peerId = trim((string) ($msg['peer_id'] ?? ''));
            $label = isset($msg['label']) ? trim((string) $msg['label']) : null;
            $endpoint = isset($msg['endpoint']) ? trim((string) $msg['endpoint']) : null;
            $ok = $this->state->updatePeer($peerId, $label, $endpoint);
            if ($ok) {
                $this->state->syncTrustStoreInto($this->trustStore);
                $this->invokeSync('update_peer_notice', [], []);
                $this->pushLog('info', 'Updated peer details for ' . $peerId);
            }
            $this->sendWsJson($conn, ['type' => 'update_peer_result', 'ok' => $ok, 'peer_id' => $peerId]);
            $this->broadcastDesktopStatus();
            $this->broadcastJson([...$this->viewer->statusPayload(), 'type' => 'viewer_status']);

            return;
        }

        if ($type === 'probe_mesh') {
            $this->invokeAsync('probe_mesh', [], ['ok' => true, 'reachable_count' => 0, 'peers' => []])
                ->then(
                    function (array $res) use ($connId): void {
                        $this->sendWsJsonToId($connId, [...$res, 'type' => 'probe_result']);
                    },
                    function (Throwable $e) use ($connId): void {
                        $this->sendWsJsonToId($connId, [
                            'type' => 'probe_result',
                            'ok' => false,
                            'error' => PrivacySanitizer::sanitizeString($e->getMessage()),
                            'peers' => [],
                        ]);
                    },
                );

            return;
        }

        if ($type === 'mesh_update') {
            $this->pushLog('info', 'Sending update check trigger to paired devices...');
            $this->invokeAsync('mesh_update', [], ['ok' => true, 'reachable_count' => 0, 'peers' => []])
                ->then(
                    function (array $res) use ($connId): void {
                        $this->pushLog('info', 'Mesh update nudge reached ' . (int) ($res['reachable_count'] ?? 0) . ' device(s).');
                        $this->sendWsJsonToId($connId, [...$res, 'type' => 'mesh_update_result']);
                    },
                    function (Throwable $e) use ($connId): void {
                        $err = PrivacySanitizer::sanitizeString($e->getMessage());
                        $this->pushLog('error', 'Mesh update failed: ' . $err);
                        $this->sendWsJsonToId($connId, ['type' => 'mesh_update_result', 'ok' => false, 'error' => $err, 'peers' => []]);
                    },
                );

            return;
        }

        if ($type === 'delegate_test') {
            $params = [
                'require_feature' => (string) ($msg['require_feature'] ?? ''),
                'require_any_feature' => (string) ($msg['require_any_feature'] ?? ''),
                'require_os' => (string) ($msg['require_os'] ?? ''),
                'require_kind' => (string) ($msg['require_kind'] ?? ''),
                'require_vendor' => (string) ($msg['require_vendor'] ?? ''),
                'payload' => (string) ($msg['payload'] ?? 'hello-rigmesh'),
                'allow_degraded' => (bool) ($msg['allow_degraded'] ?? false),
            ];
            $this->invokeAsync('delegate_test', [$params], ['ok' => false, 'error' => 'Delegation unavailable.'])
                ->then(
                    function (array $res) use ($connId): void {
                        $this->sendWsJsonToId($connId, [...$res, 'type' => 'delegate_result']);
                    },
                    function (Throwable $e) use ($connId): void {
                        $this->sendWsJsonToId($connId, [
                            'type' => 'delegate_result',
                            'ok' => false,
                            'error' => PrivacySanitizer::sanitizeString($e->getMessage()),
                        ]);
                    },
                );

            return;
        }

        if ($type === 'verify_encoders') {
            $this->sendWsJson($conn, ['type' => 'toast', 'level' => 'info', 'message' => 'Benchmarking hardware encoders...']);
            $this->pushLog('info', 'Started hardware encoder verification benchmark...');
            $this->loop->addTimer(0.05, function () use ($connId): void {
                $res = $this->invokeSync('verify_encoders', [], ['ok' => false, 'error' => 'Encoder benchmark unavailable.']);
                if (($res['ok'] ?? false) === true) {
                    $count = is_array($res['verified_encoders'] ?? null) ? count($res['verified_encoders']) : 0;
                    $this->pushLog('info', "Encoder verification finished ({$count} verified).");
                } else {
                    $this->pushLog('error', 'Encoder verification failed: ' . (string) ($res['error'] ?? 'error'));
                }
                $this->sendWsJsonToId($connId, [...$res, 'type' => 'verify_encoders_result']);
                $this->broadcastDesktopStatus();
            });

            return;
        }

        if ($type === 'check_updates') {
            $force = (bool) ($msg['force'] ?? true);
            $res = $this->invokeSync('check_updates', [$force], ['ok' => false, 'status' => 'unavailable']);
            $this->sendWsJson($conn, [...$res, 'type' => 'update_check_result']);
            $this->broadcastDesktopStatus();

            return;
        }

        if ($type === 'doctor_run') {
            $onlyIds = null;
            if (array_key_exists('only', $msg) && $msg['only'] !== null) {
                $onlyIds = self::normalizeDoctorIdList($msg['only']);
                if ($onlyIds === false) {
                    $this->sendWsJsonToId($connId, [
                        'type' => 'doctor_result',
                        'ok' => false,
                        'error' => 'Invalid only check ID list.',
                    ]);

                    return;
                }
            }
            if ($this->doctorBusy) {
                $this->sendWsJsonToId($connId, [
                    'type' => 'doctor_result',
                    'ok' => false,
                    'error' => 'Diagnostics already running.',
                ]);

                return;
            }
            $this->doctorBusy = true;
            $this->pushLog('info', 'Running Rigmesh system diagnostics...');
            $this->loop->addTimer(0.01, function () use ($connId, $onlyIds): void {
                try {
                    $res = $this->invokeSync('doctor_run', [$onlyIds], ['ok' => false, 'error' => 'Diagnostics unavailable.']);
                    if (($res['ok'] ?? false) === true) {
                        $healthy = ($res['healthy'] ?? false) === true;
                        $failCount = (int) ($res['summary']['fail'] ?? 0);
                        $warnCount = (int) ($res['summary']['warn'] ?? 0);
                        $this->pushLog($healthy ? 'info' : 'warn', "Diagnostics finished (fail={$failCount}, warn={$warnCount}).");
                    } else {
                        $this->pushLog('error', 'Diagnostics failed: ' . (string) ($res['error'] ?? 'error'));
                    }
                    $this->sendWsJsonToId($connId, [...$res, 'type' => 'doctor_result']);
                    $this->broadcastDesktopStatus();
                } finally {
                    $this->doctorBusy = false;
                }
            });

            return;
        }

        if ($type === 'doctor_fix') {
            $checkIds = null;
            if (array_key_exists('check_ids', $msg) && $msg['check_ids'] !== null) {
                $checkIds = self::normalizeDoctorIdList($msg['check_ids']);
                if ($checkIds === false) {
                    $this->sendWsJsonToId($connId, [
                        'type' => 'doctor_fix_result',
                        'ok' => false,
                        'error' => 'Invalid check_ids list.',
                    ]);

                    return;
                }
            }
            $dryRun = (bool) ($msg['dry_run'] ?? false);
            if ($this->doctorBusy) {
                $this->sendWsJsonToId($connId, [
                    'type' => 'doctor_fix_result',
                    'ok' => false,
                    'error' => 'Diagnostics already running.',
                ]);

                return;
            }
            $this->doctorBusy = true;
            $this->pushLog('info', $dryRun ? 'Running safe diagnostics fix dry-run...' : 'Applying safe diagnostics fixes...');
            $this->loop->addTimer(0.01, function () use ($connId, $checkIds, $dryRun): void {
                try {
                    // Always hardcode allowElevated = false on the Desktop WS bridge.
                    $res = $this->invokeSync('doctor_fix', [$checkIds, $dryRun, false], ['ok' => false, 'error' => 'Diagnostics fix unavailable.']);
                    if (($res['ok'] ?? false) === true) {
                        $applied = (int) ($res['summary']['applied'] ?? 0);
                        $verified = (int) ($res['summary']['verified_fixed'] ?? 0);
                        $skipped = (int) ($res['summary']['skipped'] ?? 0);
                        $this->pushLog('info', ($dryRun ? 'Dry-run complete' : 'Safe fixes complete') . " (applied={$applied}, verified={$verified}, skipped={$skipped}).");
                    } else {
                        $this->pushLog('error', 'Diagnostics fix failed: ' . (string) ($res['error'] ?? 'error'));
                    }
                    $this->sendWsJsonToId($connId, [...$res, 'type' => 'doctor_fix_result']);
                    $this->broadcastDesktopStatus();
                } finally {
                    $this->doctorBusy = false;
                }
            });

            return;
        }

        if ($type === 'apply_local_update') {
            $this->pushLog('info', 'Applying Rigmesh update and restarting...');
            $this->broadcastNotice('restarting_for_update', ['message' => 'Applying Rigmesh update and restarting...']);
            $this->invokeSync('apply_local_update', [], ['ok' => true]);

            return;
        }

        if ($type === 'audio_devices') {
            $res = $this->invokeSync('audio_devices', [], ['ok' => true, 'available' => false, 'devices' => []]);
            $this->sendWsJson($conn, [...$res, 'type' => 'audio_devices_result']);

            return;
        }

        if ($type === 'audio_state') {
            $res = $this->invokeSync('audio_state', [], $this->audioStateFallback());
            $this->sendWsJson($conn, [...$res, 'type' => 'audio_state']);

            return;
        }

        if ($type === 'audio_meters') {
            $res = $this->invokeSync('audio_meters', [], ['ok' => true, 'available' => false, 'strips' => [], 'buses' => [], 'master_muted' => false]);
            $this->sendWsJson($conn, [...$res, 'type' => 'audio_meters']);

            return;
        }

        if (in_array($type, ['audio_strip_set', 'audio_bus_set', 'audio_route_set', 'audio_mix_minus'], true)) {
            $res = $this->invokeSync($type, [$msg], ['ok' => false, 'error' => 'Audio mixer unavailable.']);
            $this->broadcastAudioState($res);

            return;
        }

        if ($type === 'audio_scene_list') {
            $res = $this->invokeSync('audio_scene_list', [], ['ok' => true, 'scenes' => []]);
            $this->sendWsJson($conn, [...$res, 'type' => 'audio_scene_list']);

            return;
        }

        if ($type === 'audio_scene_save' || $type === 'audio_scene_load') {
            $res = $this->invokeSync($type, [$msg], ['ok' => false, 'error' => 'Audio scene storage unavailable.']);
            $this->sendWsJson($conn, [...$res, 'type' => 'audio_scene_result']);
            $this->broadcastAudioState($res);

            return;
        }

        if ($type === 'audio_record_start') {
            $res = $this->invokeSync('audio_record_start', [$msg], ['ok' => false, 'error' => 'Audio recorder unavailable.']);
            $this->sendWsJson($conn, [...$res, 'type' => 'audio_record_result']);
            $this->broadcastAudioState($res);

            return;
        }

        if ($type === 'audio_record_stop') {
            $res = $this->invokeSync('audio_record_stop', [], ['ok' => false, 'error' => 'Audio recorder unavailable.']);
            $this->sendWsJson($conn, [...$res, 'type' => 'audio_record_result']);
            $this->broadcastAudioState($res);

            return;
        }

        if ($type === 'audio_engine_toggle') {
            $res = $this->invokeSync('audio_engine_toggle', [$msg], ['ok' => false, 'error' => 'Audio engine control unavailable.']);
            $this->sendWsJson($conn, [...$res, 'type' => 'audio_engine_result']);
            if (($res['ok'] ?? false) === true) {
                $running = (bool) (($res['engine']['running'] ?? $res['engine_running'] ?? false) === true);
                $this->pushLog('info', 'Audio engine ' . ($running ? 'started (LIVE).' : 'stopped (IDLE).'));
            }
            $this->broadcastAudioState($res);

            return;
        }

        if ($type === 'audio_auto_bind') {
            $res = $this->invokeSync('audio_auto_bind', [$msg], ['ok' => false, 'error' => 'Audio auto-bind unavailable.']);
            $this->sendWsJson($conn, [...$res, 'type' => 'audio_auto_bind_result']);
            if (($res['ok'] ?? false) === true) {
                $uStrips = is_array($res['updated']['updated_strips'] ?? null) ? count($res['updated']['updated_strips']) : 0;
                $uBuses = is_array($res['updated']['updated_buses'] ?? null) ? count($res['updated']['updated_buses']) : 0;
                $this->pushLog('info', "Audio auto-bind updated {$uStrips} strip(s) and {$uBuses} bus(es).");
            }
            $this->broadcastAudioState($res);

            return;
        }

        if ($type === 'audio_panic_mute') {
            $res = $this->invokeSync('audio_panic_mute', [], ['ok' => false, 'error' => 'Audio mixer unavailable.']);
            $this->pushLog('warn', 'Audio PANIC MUTE activated — all strips, buses, and master output muted.');
            $this->broadcastAudioState($res);

            return;
        }

        if ($type === 'shutdown_app') {
            $this->pushLog('info', 'Shutting down Rigmesh Desktop...');
            $this->broadcastNotice('shutting_down', ['message' => 'Shutting down Rigmesh Desktop...']);
            $this->invokeSync('shutdown_app', [], []);
        }
    }

    /**
     * @return list<string>|false
     */
    private static function normalizeDoctorIdList(mixed $raw): array|false
    {
        if (!is_array($raw) || !array_is_list($raw) || count($raw) > 32) {
            return false;
        }
        $out = [];
        foreach ($raw as $item) {
            if (!is_string($item)) {
                return false;
            }
            $clean = trim($item);
            if ($clean === '' || strlen($clean) > 64 || !preg_match('/^[a-z0-9_.-]+$/i', $clean)) {
                return false;
            }
            $out[] = $clean;
        }

        return $out;
    }

    /**
     * @param list<mixed> $args
     * @param array<string, mixed> $fallback
     * @return array<string, mixed>
     */
    private function invokeSync(string $name, array $args, array $fallback): array
    {
        $cb = $this->callbacks[$name] ?? null;
        if (!is_callable($cb)) {
            return $fallback;
        }
        try {
            $out = $cb(...$args);

            return is_array($out) ? $out : $fallback;
        } catch (Throwable $e) {
            return [
                'ok' => false,
                'error' => PrivacySanitizer::sanitizeString($e->getMessage()),
            ];
        }
    }

    /**
     * @param list<mixed> $args
     * @param array<string, mixed> $fallback
     * @return PromiseInterface<array<string, mixed>>
     */
    private function invokeAsync(string $name, array $args, array $fallback): PromiseInterface
    {
        $cb = $this->callbacks[$name] ?? null;
        if (!is_callable($cb)) {
            return resolve($fallback);
        }
        try {
            $out = $cb(...$args);
            if ($out instanceof PromiseInterface) {
                return $out->then(
                    static fn ($r): array => is_array($r) ? $r : $fallback,
                );
            }

            return resolve(is_array($out) ? $out : $fallback);
        } catch (Throwable $e) {
            return resolve([
                'ok' => false,
                'error' => PrivacySanitizer::sanitizeString($e->getMessage()),
            ]);
        }
    }

    /**
     * @return array<string, mixed>
     */
    private function readHostStatus(): array
    {
        $fallback = [
            'listening' => false,
            'host_error' => null,
            'tcp_address' => null,
            'udp_address' => null,
            'lan_discovery_address' => null,
            'hid_mode' => 'virtual-simulated',
            'hid_live' => false,
            'has_native_hid' => false,
            'emergency_stopped' => false,
            'active_stream_sessions' => 0,
            'stream_video_mode' => 'synthetic',
            'ffmpeg_available' => false,
            'auto_update_interval_seconds' => 0,
            'pending_update' => null,
            'lan_discovery_mode' => LanPairingService::DISCOVERY_MODE_ALL,
            'pairing' => [
                'open' => false,
                'formatted_pin' => null,
                'remaining_seconds' => 0,
                'attempts_left' => 0,
                'expires_at_unix' => 0,
            ],
        ];
        $res = $this->invokeSync('get_host_status', [], $fallback);

        return [...$fallback, ...$res];
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function buildPeerList(): array
    {
        $disk = $this->state->loadTrustStore();
        $endpoints = $this->state->loadPeerEndpoints();
        $out = [];
        foreach ($disk->all() as $peer) {
            if ($peer->revoked) {
                continue;
            }
            $out[] = [
                'peer_id' => $peer->peerId,
                'label' => $peer->label,
                'endpoint' => $endpoints[$peer->peerId] ?? '',
                'scopes' => array_map(static fn ($s): string => $s->value, $peer->grantedScopes),
                'trust_tier' => $peer->trustTier->value,
                'expired' => $peer->isExpired(),
            ];
        }

        return $out;
    }

    /**
     * @return array<string, mixed>|null
     */
    private function readLastUpdateFile(): ?array
    {
        $candidates = [];
        $localAppData = getenv('LOCALAPPDATA');
        if (is_string($localAppData) && trim($localAppData) !== '') {
            $candidates[] = rtrim($localAppData, '/\\') . DIRECTORY_SEPARATOR . 'Rigmesh' . DIRECTORY_SEPARATOR . 'last-update.json';
        }
        $candidates[] = dirname($this->state->stateDir) . DIRECTORY_SEPARATOR . 'last-update.json';
        foreach ($candidates as $path) {
            if (!is_file($path)) {
                continue;
            }
            $raw = @file_get_contents($path);
            if (!is_string($raw) || trim($raw) === '') {
                continue;
            }
            $decoded = json_decode($raw, true);
            if (is_array($decoded)) {
                return $decoded;
            }
        }

        return null;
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
     * @param array<string, mixed> $payload
     */
    private function broadcastJson(array $payload): void
    {
        if ($this->wsClients === []) {
            return;
        }
        $json = json_encode($payload, JSON_UNESCAPED_SLASHES) ?: '{}';
        $wire = ViewerWebBridge::encodeWsFrame($json, 0x1);
        foreach ($this->wsClients as $entry) {
            $entry['conn']->write($wire);
        }
    }

    private function broadcastBinary(string $payload, bool $isKeyframe = false): void
    {
        if ($this->wsClients === []) {
            return;
        }
        $wire = ViewerWebBridge::encodeWsFrame($payload, 0x2);
        foreach ($this->wsClients as $id => $entry) {
            if (($entry['congested'] ?? false) === true && !$isKeyframe) {
                continue;
            }
            if ($entry['conn']->write($wire) === false) {
                $this->wsClients[$id]['congested'] = true;
            }
        }
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function sendWsJson(ConnectionInterface $conn, array $payload): void
    {
        $json = json_encode($payload, JSON_UNESCAPED_SLASHES) ?: '{}';
        $conn->write(ViewerWebBridge::encodeWsFrame($json, 0x1));
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function sendWsJsonToId(int $connId, array $payload): void
    {
        $entry = $this->wsClients[$connId] ?? null;
        if ($entry !== null) {
            $this->sendWsJson($entry['conn'], $payload);
        }
    }

    /**
     * @return array<string, mixed>
     */
    private function audioStateFallback(): array
    {
        return [
            'ok' => true,
            'available' => false,
            'inputs' => [],
            'buses' => [],
            'devices' => [],
            'matrix' => [],
        ];
    }

    /**
     * @param array<string, mixed> $res
     */
    private function broadcastAudioState(array $res): void
    {
        $hasInputs = array_key_exists('inputs', $res)
            || (isset($res['state']) && is_array($res['state']) && array_key_exists('inputs', $res['state']));
        $state = $hasInputs
            ? $res
            : $this->invokeSync('audio_state', [], $this->audioStateFallback());
        $this->broadcastJson([...$state, 'type' => 'audio_state']);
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
}
