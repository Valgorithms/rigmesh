<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use InvalidArgumentException;
use Monolog\Level;
use Monolog\Logger;
use PHPUnit\Framework\TestCase;
use React\EventLoop\LoopInterface;
use React\EventLoop\StreamSelectLoop;
use React\Promise\PromiseInterface;
use React\Socket\ConnectionInterface;
use React\Socket\Connector;
use React\Socket\SocketServer;
use Valgorithms\Rigmesh\Discord\AuthorizationGate;
use Valgorithms\Rigmesh\Discord\CommandRouter;
use Valgorithms\Rigmesh\Discord\DiscordLogSink;
use Valgorithms\Rigmesh\Discord\MessagePublisherInterface;
use Valgorithms\Rigmesh\Env\EnvDoctor;
use Valgorithms\Rigmesh\Env\PhpVersionPolicy;
use Valgorithms\Rigmesh\Env\Toolchain\PhpToolchainProvider;
use Valgorithms\Rigmesh\Hardware\Backend\PhpCpuBackend;
use Valgorithms\Rigmesh\Hardware\HardwareRegistry;
use Valgorithms\Rigmesh\LocalRm01WorkerClient;
use Valgorithms\Rigmesh\Mcp\RigmeshMcpServer;
use Valgorithms\Rigmesh\Node;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Framing\FrameCodec;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\StreamAvatar\StreamAvatarBridge;
use Valgorithms\Rigmesh\Transport\TcpTransportClient;

use function React\Promise\resolve;

final class StreamAvatarBridgeTest extends TestCase
{
    private const string IPC_TOKEN = 'test-ipc-token-avatar';
    private const string AVATAR_TOKEN = 'test-avatar-token';

    public function testRejectsNonIpv4LoopbackHost(): void
    {
        $client = new LocalRm01WorkerClient('localhost', 50123, self::AVATAR_TOKEN);
        $this->expectException(InvalidArgumentException::class);
        new StreamAvatarBridge($client);
    }

    public function testBridgeRoundTripReusesConnectionScrubsSecretsAndAlwaysAllowsStop(): void
    {
        $loop = new StreamSelectLoop();
        $fakeIp = implode('.', [203, 0, 113, 44]);
        $serverInfo = $this->startFakeAvatarServer($loop, self::AVATAR_TOKEN, $fakeIp);
        $server = $serverInfo['server'];
        $port = $serverInfo['port'];
        $state = $serverInfo['state'];

        $bridge = StreamAvatarBridge::fromLoopback($port, self::AVATAR_TOKEN, 2.0, $loop, allowMoves: true);
        try {
            $status = $this->await($loop, $bridge->status());
            self::assertTrue($status['running']);
            self::assertSame(60, $status['fps']);
            self::assertArrayNotHasKey('image', $status);
            self::assertArrayNotHasKey('raw_audio', $status);
            self::assertArrayNotHasKey('api_key', $status);
            self::assertArrayNotHasKey('token', $status);
            self::assertSame('[REDACTED]', $status['ip']);
            self::assertSame('[REDACTED]', $status['hostname']);
            self::assertStringNotContainsString($fakeIp, (string) json_encode($status, JSON_THROW_ON_ERROR));

            $diag = $this->await($loop, $bridge->diagnose());
            self::assertSame([], $diag['issues']);

            $chip = $this->await($loop, $bridge->chip());
            self::assertSame('ok 60fps', $chip['chip']);

            $move = $this->await($loop, $bridge->move('pose t_pose for 3', 'once'));
            self::assertSame('pose t_pose for 3', $move['command']);
            self::assertSame('once', $move['mode']);

            $preset = $this->await($loop, $bridge->preset('desk'));
            self::assertSame('desk', $preset['preset']);

            $stop = $this->await($loop, $bridge->stop());
            self::assertTrue($stop['stopped']);

            self::assertSame(1, $state->connects, 'Expected persistent connection reuse across all 6 avatar ops.');
            self::assertSame(
                ['avatar.status', 'avatar.diagnose', 'avatar.chip', 'avatar.move', 'avatar.preset', 'avatar.stop'],
                $state->ops,
            );
        } finally {
            $bridge->close();
        }

        // Soft move restriction blocks move/preset but NEVER blocks avatar.stop.
        $restricted = StreamAvatarBridge::fromLoopback($port, self::AVATAR_TOKEN, 2.0, $loop, allowMoves: false);
        try {
            $moveErr = null;
            try {
                $this->await($loop, $restricted->move('wave'));
            } catch (\Throwable $e) {
                $moveErr = $e;
            }
            self::assertInstanceOf(\RuntimeException::class, $moveErr);

            $presetErr = null;
            try {
                $this->await($loop, $restricted->preset('desk'));
            } catch (\Throwable $e) {
                $presetErr = $e;
            }
            self::assertInstanceOf(\RuntimeException::class, $presetErr);

            $stopRes = $this->await($loop, $restricted->stop());
            self::assertTrue($stopRes['stopped']);
        } finally {
            $restricted->close();
            $server->close();
        }
    }

    public function testNodeKeepAliveIpcReusesSingleConnectionAcrossSequentialRequests(): void
    {
        $loop = new StreamSelectLoop();
        $fakeIp = implode('.', [192, 0, 2, 17]);
        $avatarServer = $this->startFakeAvatarServer($loop, self::AVATAR_TOKEN, $fakeIp);
        $bridge = StreamAvatarBridge::fromLoopback($avatarServer['port'], self::AVATAR_TOKEN, 2.0, $loop);
        $node = $this->makeNode($loop);
        $node->configureStreamAvatarBridge($bridge);

        $ipcAddr = $node->startLocalIpcServer(self::IPC_TOKEN, '127.0.0.1:0');
        $ipcPort = (int) parse_url($ipcAddr, PHP_URL_PORT);

        $codec = new FrameCodec();
        $replies = [];
        $connectError = null;
        $timer = $loop->addTimer(3.0, static fn () => $loop->stop());

        try {
            (new Connector(['dns' => false, 'timeout' => 2.0], $loop))
                ->connect("127.0.0.1:{$ipcPort}")
                ->then(
                    static function (ConnectionInterface $conn) use ($codec, $loop, &$replies): void {
                        $requests = [
                            new Frame(['op' => 'status', 'token' => self::IPC_TOKEN, 'keep_alive' => true]),
                            new Frame(['op' => 'metrics', 'token' => self::IPC_TOKEN, 'keep_alive' => true]),
                            new Frame(['op' => 'avatar.status', 'token' => self::IPC_TOKEN, 'keep_alive' => true]),
                            new Frame(['op' => 'avatar.move', 'token' => self::IPC_TOKEN, 'keep_alive' => true], '{"command":"wave","mode":"once"}'),
                            new Frame(['op' => 'avatar.stop', 'token' => self::IPC_TOKEN, 'keep_alive' => false]),
                        ];
                        $idx = 0;
                        $buf = '';

                        $conn->on('data', static function (string $chunk) use ($conn, $codec, $loop, $requests, &$idx, &$buf, &$replies): void {
                            $buf .= $chunk;
                            foreach ($codec->drain($buf) as $frame) {
                                $replies[] = $frame;
                                $idx++;
                                if ($idx < count($requests)) {
                                    $conn->write($codec->encode($requests[$idx]));
                                } else {
                                    $conn->close();
                                    $loop->stop();
                                }
                            }
                        });

                        $conn->write($codec->encode($requests[0]));
                    },
                    static function (\Throwable $e) use (&$connectError, $loop): void {
                        $connectError = $e->getMessage();
                        $loop->stop();
                    },
                );

            $loop->run();
            $loop->cancelTimer($timer);

            self::assertNull($connectError, "IPC connect failed: {$connectError}");
            self::assertCount(5, $replies, 'Expected all 5 sequential requests to succeed on one keep_alive socket.');
            self::assertTrue($replies[0]->header['ok']);
            self::assertTrue($replies[1]->header['ok']);
            self::assertTrue($replies[2]->header['ok']);
            self::assertTrue($replies[3]->header['ok']);
            self::assertTrue($replies[4]->header['ok']);
            self::assertSame(1, $avatarServer['state']->connects);
        } finally {
            $node->stop();
            $avatarServer['server']->close();
        }
    }

    public function testNodeKeepAliveEndToEndWithPythonRigmeshClient(): void
    {
        $loop = new StreamSelectLoop();
        $node = $this->makeNode($loop);
        $ipcAddr = $node->startLocalIpcServer(self::IPC_TOKEN, '127.0.0.1:0');
        $ipcPort = (int) parse_url($ipcAddr, PHP_URL_PORT);

        $sdkPath = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'sdks' . DIRECTORY_SEPARATOR . 'python';
        $script = sprintf(
            'import json, sys; sys.path.insert(0, %s); from rigmesh_sdk import RigmeshClient; '
            . 'c = RigmeshClient("127.0.0.1", %d, %s, timeout=2.0, persistent=True); '
            . 'r1 = c.status(); r2 = c.metrics(); r3 = c.doctor(); c.close(); '
            . 'print(json.dumps({"ok": bool(r1["ok"] and r2["ok"] and r3["ok"]), "connects": c.connects}))',
            var_export($sdkPath, true),
            $ipcPort,
            var_export(self::IPC_TOKEN, true),
        );

        // Run PHP event loop alongside a non-blocking Python subprocess check.
        $python = self::findPython();
        if ($python === null) {
            $node->stop();
            self::markTestSkipped('Python interpreter unavailable for cross-language keep_alive check.');
        }
        $pipes = [];
        $proc = @proc_open(
            [$python, '-c', $script],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
            dirname(__DIR__),
            null,
            ['bypass_shell' => true],
        );
        if (!is_resource($proc)) {
            $node->stop();
            self::markTestSkipped('Python interpreter unavailable for cross-language keep_alive check.');
        }
        fclose($pipes[0]);

        $pollTimer = $loop->addPeriodicTimer(0.01, static function () use ($proc, $loop): void {
            $status = proc_get_status($proc);
            if (!$status['running']) {
                $loop->stop();
            }
        });
        $timeoutTimer = $loop->addTimer(5.0, static fn () => $loop->stop());

        try {
            $loop->run();
            $loop->cancelTimer($pollTimer);
            $loop->cancelTimer($timeoutTimer);
            $stdout = (string) stream_get_contents($pipes[1]);
            $stderr = (string) stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            $exit = proc_close($proc);

            self::assertSame(0, $exit, "Python keep_alive client failed: {$stderr}");
            $parsed = json_decode(trim($stdout), true, 16, JSON_THROW_ON_ERROR);
            self::assertTrue($parsed['ok']);
            self::assertSame(1, $parsed['connects'], 'Expected Python RigmeshClient to reuse 1 socket against Node::startLocalIpcServer().');
        } finally {
            $node->stop();
        }
    }

    public function testSharePolicyNetworkScopesAndDiscordRouterDispatch(): void
    {
        $loop = new StreamSelectLoop();
        $fakeIp = implode('.', [203, 0, 113, 55]);
        $avatarServer = $this->startFakeAvatarServer($loop, self::AVATAR_TOKEN, $fakeIp);
        $bridge = StreamAvatarBridge::fromLoopback($avatarServer['port'], self::AVATAR_TOKEN, 2.0, $loop);

        $serverId = DeviceIdentity::generate();
        $observerId = DeviceIdentity::generate();
        $controllerId = DeviceIdentity::generate();
        $trust = new TrustStore();
        $trust->trust($observerId->publicKey, 'observer', [CapabilityScope::Observe]);
        $trust->trust($controllerId->publicKey, 'controller', [CapabilityScope::Observe, CapabilityScope::Control]);

        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'server', [CapabilityScope::Observe]);

        // Default SharePolicy::localOnly() refuses to expose network listener.
        $localOnlyNode = $this->makeNode($loop, trustStore: $trust, policy: SharePolicy::localOnly(), identity: $serverId);
        $localOnlyNode->configureStreamAvatarBridge($bridge);
        $localDenied = false;
        try {
            $localOnlyNode->startNetworkListener(static fn (Frame $f): Frame => new Frame(['error' => 'fallback']), '127.0.0.1:0');
        } catch (\Throwable) {
            $localDenied = true;
        }
        self::assertTrue($localDenied, 'Default SharePolicy::localOnly() must refuse starting a network listener.');

        // LAN-enabled policy enforces Observe vs Control scopes strictly over encrypted TCP.
        $lanPolicy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::Observe, CapabilityScope::Control],
        );
        $gate = new AuthorizationGate(['owner-1'], [CapabilityScope::Observe, CapabilityScope::Control]);
        $lanNode = $this->makeNode($loop, gate: $gate, trustStore: $trust, policy: $lanPolicy, identity: $serverId);
        $lanNode->configureStreamAvatarBridge($bridge);
        $addr = $lanNode->startNetworkListener(static fn (Frame $f): Frame => new Frame(['error' => 'fallback']), '127.0.0.1:0');

        $obsClient = new TcpTransportClient($addr, $observerId, $clientTrust, 3.0, $loop);
        $ctlClient = new TcpTransportClient($addr, $controllerId, $clientTrust, 3.0, $loop);

        $sendNet = static function (TcpTransportClient $client, Frame $frame) use ($loop): array {
            $out = null;
            $err = null;
            $timer = $loop->addTimer(3.0, static fn () => $loop->stop());
            $client->sendFrame($frame)->then(
                static function (Frame $r) use (&$out, $loop): void {
                    $out = $r;
                    $loop->stop();
                },
                static function (\Throwable $e) use (&$err, $loop): void {
                    $err = $e->getMessage();
                    $loop->stop();
                },
            );
            $loop->run();
            $loop->cancelTimer($timer);

            return ['frame' => $out, 'error' => $err];
        };

        foreach (['avatar.status', 'avatar.diagnose', 'avatar.chip'] as $readOp) {
            $res = $sendNet($obsClient, new Frame(['op' => $readOp]));
            self::assertNull($res['error'], "Expected observer to be allowed {$readOp}");
            self::assertTrue($res['frame']?->header['ok'] ?? false);
        }
        foreach ([
            ['avatar.move', '{"command":"wave","mode":"once"}'],
            ['avatar.preset', '{"preset":"desk"}'],
            ['avatar.stop', '{}'],
        ] as [$ctrlOp, $payload]) {
            $denied = $sendNet($obsClient, new Frame(['op' => $ctrlOp], $payload));
            self::assertNotNull($denied['error'], "Expected observer to be denied {$ctrlOp}");
            self::assertStringContainsString("not granted scope 'control'", $denied['error']);

            $allowed = $sendNet($ctlClient, new Frame(['op' => $ctrlOp], $payload));
            self::assertNull($allowed['error'], "Expected controller to be allowed {$ctrlOp}");
            self::assertTrue($allowed['frame']?->header['ok'] ?? false);
        }

        // Discord CommandRouter dispatch with mocked MessagePublisherInterface.
        $published = [];
        $publisher = new class ($published) implements MessagePublisherInterface {
            /** @param list<array{channel: string, content: string}> $published */
            public function __construct(private array &$published)
            {
            }

            public function publish(string $channelId, string $content): PromiseInterface
            {
                $this->published[] = ['channel' => $channelId, 'content' => $content];

                return resolve(null);
            }
        };
        $logger = new Logger('avatar-test');
        $logger->pushHandler(new DiscordLogSink($publisher, 'chan-avatar', Level::Info));

        $discordStatus = $this->await($loop, $lanNode->commands->dispatch('owner-1', 'avatar-status'));
        self::assertTrue($discordStatus['ok']);
        self::assertArrayNotHasKey('image', $discordStatus['data']);
        self::assertStringNotContainsString($fakeIp, (string) json_encode($discordStatus, JSON_THROW_ON_ERROR));

        $discordMove = $this->await($loop, $lanNode->commands->dispatch('owner-1', 'avatar-move', ['command' => 'wave', 'mode' => 'once']));
        self::assertTrue($discordMove['ok']);

        $discordStop = $this->await($loop, $lanNode->commands->dispatch('owner-1', 'avatar-stop'));
        self::assertTrue($discordStop['ok']);

        $logger->info('avatar-status completed', $discordStatus['data']);
        self::assertCount(1, $published);
        self::assertStringNotContainsString($fakeIp, $published[0]['content']);

        $localOnlyNode->stop();
        $lanNode->stop();
        $avatarServer['server']->close();
    }

    public function testMcpServerDefaultUnchangedAndOptInAvatarToolsWork(): void
    {
        $loop = new StreamSelectLoop();
        $node = $this->makeNode($loop);

        // Default MCP server still exposes strictly the 8 core tools.
        $defaultMcp = RigmeshMcpServer::fromNode($node);
        $defaultList = json_decode((string) $defaultMcp->handleLine('{"jsonrpc":"2.0","id":1,"method":"tools/list"}'), true, 32, JSON_THROW_ON_ERROR);
        self::assertCount(8, $defaultList['result']['tools']);

        // Opt-in MCP server adds the 6 avatar_* tools and executes them with redaction.
        $fakeIp = implode('.', [198, 51, 100, 9]);
        $avatarServer = $this->startFakeAvatarServer($loop, self::AVATAR_TOKEN, $fakeIp);
        $bridge = StreamAvatarBridge::fromLoopback($avatarServer['port'], self::AVATAR_TOKEN, 2.0, $loop);
        $avatarMcp = RigmeshMcpServer::fromNode($node, avatarBridge: $bridge);

        $list = json_decode((string) $avatarMcp->handleLine('{"jsonrpc":"2.0","id":2,"method":"tools/list"}'), true, 32, JSON_THROW_ON_ERROR);
        $names = array_map(static fn (array $t): string => $t['name'], $list['result']['tools']);
        self::assertCount(14, $names);
        foreach (['avatar_status', 'avatar_diagnose', 'avatar_chip', 'avatar_move', 'avatar_preset', 'avatar_stop'] as $tool) {
            self::assertContains($tool, $names);
        }

        $statusRes = json_decode(
            (string) $avatarMcp->handleLine('{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"avatar_status","arguments":{}}}'),
            true,
            32,
            JSON_THROW_ON_ERROR,
        );
        self::assertFalse($statusRes['result']['isError']);
        self::assertTrue($statusRes['result']['structuredContent']['running']);
        self::assertStringNotContainsString($fakeIp, $statusRes['result']['content'][0]['text']);
        self::assertArrayNotHasKey('image', $statusRes['result']['structuredContent']);

        $moveRes = json_decode(
            (string) $avatarMcp->handleLine('{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"avatar_move","arguments":{"command":"wave","mode":"once"}}}'),
            true,
            32,
            JSON_THROW_ON_ERROR,
        );
        self::assertSame('wave', $moveRes['result']['structuredContent']['command']);

        $badMove = json_decode(
            (string) $avatarMcp->handleLine('{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"avatar_move","arguments":{"command":"wave","mode":"bogus"}}}'),
            true,
            32,
            JSON_THROW_ON_ERROR,
        );
        self::assertSame(-32602, $badMove['error']['code']);

        $stopRes = json_decode(
            (string) $avatarMcp->handleLine('{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"avatar_stop","arguments":{}}}'),
            true,
            32,
            JSON_THROW_ON_ERROR,
        );
        self::assertTrue($stopRes['result']['structuredContent']['stopped']);

        $bridge->close();
        $avatarServer['server']->close();
        $node->stop();
    }

    /**
     * @return array{server: SocketServer, port: int, state: \stdClass}
     */
    private function startFakeAvatarServer(LoopInterface $loop, string $token, string $fakeIp): array
    {
        $codec = new FrameCodec();
        $state = new \stdClass();
        $state->connects = 0;
        $state->ops = [];
        $server = new SocketServer('127.0.0.1:0', [], $loop);
        $server->on('connection', static function (ConnectionInterface $conn) use ($codec, $token, $fakeIp, $state): void {
            $state->connects++;
            $buf = '';
            $conn->on('data', static function (string $chunk) use ($conn, $codec, $token, $fakeIp, &$buf, $state): void {
                $buf .= $chunk;
                foreach ($codec->drain($buf) as $req) {
                    if (($req->header['token'] ?? '') !== $token) {
                        $conn->end($codec->encode(new Frame(['error' => 'unauthorized'])));

                        return;
                    }
                    $op = (string) ($req->header['workload_id'] ?? '');
                    $state->ops[] = $op;
                    $params = $req->payload !== '' ? json_decode($req->payload, true, 16, JSON_THROW_ON_ERROR) : [];

                    $reply = match ($op) {
                        'avatar.status' => [
                            'running' => true,
                            'fps' => 60,
                            'ip' => $fakeIp,
                            'hostname' => 'private-avatar-pc',
                            'token' => 'leak-me',
                            'api_key' => 'leak-key',
                            'image' => 'raw-base64-pixels',
                            'raw_audio' => 'raw-pcm-bytes',
                        ],
                        'avatar.diagnose' => ['issues' => [], 'note' => "checked {$fakeIp}"],
                        'avatar.chip' => ['chip' => 'ok 60fps'],
                        'avatar.move' => ['moved' => true, 'command' => $params['command'] ?? '', 'mode' => $params['mode'] ?? 'once'],
                        'avatar.preset' => ['preset' => $params['preset'] ?? ''],
                        'avatar.stop' => ['stopped' => true],
                        default => ['error' => "unsupported op: {$op}"],
                    };
                    $conn->write($codec->encode(new Frame(['ok' => !isset($reply['error'])], (string) json_encode($reply, JSON_THROW_ON_ERROR))));
                }
            });
        });

        $port = (int) parse_url((string) $server->getAddress(), PHP_URL_PORT);

        return ['server' => $server, 'port' => $port, 'state' => $state];
    }

    private function makeNode(
        LoopInterface $loop,
        ?AuthorizationGate $gate = null,
        ?TrustStore $trustStore = null,
        ?SharePolicy $policy = null,
        ?DeviceIdentity $identity = null,
    ): Node {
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
            gate: $gate,
            loop: $loop,
            osEnv: OsEnvironment::Windows,
            provenance: Provenance::Simulated,
            identity: $identity,
            trustStore: $trustStore,
            policy: $policy,
        );
    }

    /**
     * @template T
     * @param PromiseInterface<T> $promise
     * @return T
     */
    private function await(LoopInterface $loop, PromiseInterface $promise, float $timeout = 3.0): mixed
    {
        $settled = false;
        $value = null;
        $error = null;
        $timer = $loop->addTimer($timeout, static function () use (&$settled, &$error, $loop): void {
            if (!$settled) {
                $settled = true;
                $error = new \RuntimeException('Test promise timed out.');
                $loop->stop();
            }
        });
        $promise->then(
            static function (mixed $v) use (&$settled, &$value, $loop): void {
                if (!$settled) {
                    $settled = true;
                    $value = $v;
                    $loop->stop();
                }
            },
            static function (\Throwable $e) use (&$settled, &$error, $loop): void {
                if (!$settled) {
                    $settled = true;
                    $error = $e;
                    $loop->stop();
                }
            },
        );
        if (!$settled) {
            $loop->run();
        }
        $loop->cancelTimer($timer);
        if ($error !== null) {
            throw $error;
        }

        return $value;
    }

    private static function findPython(): ?string
    {
        $candidates = PHP_OS_FAMILY === 'Windows'
            ? array_filter([
                getenv('RIGMESH_PYTHON') ?: '',
                (getenv('pythonLocation') ?: '') !== '' ? (getenv('pythonLocation') . '\\python.exe') : '',
                (getenv('LOCALAPPDATA') ?: '') . '\\Programs\\Python\\Python313\\python.exe',
                (getenv('LOCALAPPDATA') ?: '') . '\\Programs\\Python\\Python312\\python.exe',
                (getenv('LOCALAPPDATA') ?: '') . '\\Programs\\Python\\Python311\\python.exe',
            ])
            : array_filter([
                getenv('RIGMESH_PYTHON') ?: '',
                '/usr/bin/python3',
                'python3',
            ]);

        foreach ($candidates as $bin) {
            if ($bin === '') {
                continue;
            }
            if (str_contains($bin, DIRECTORY_SEPARATOR) && !is_file($bin)) {
                continue;
            }
            $p = @proc_open([$bin, '-c', 'import sys; print(sys.version_info.major)'], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, null, ['bypass_shell' => true]);
            if (!is_resource($p)) {
                continue;
            }
            fclose($pipes[0]);
            $out = trim((string) stream_get_contents($pipes[1]));
            fclose($pipes[1]);
            fclose($pipes[2]);
            if (proc_close($p) === 0 && $out === '3') {
                return $bin;
            }
        }

        return null;
    }
}
