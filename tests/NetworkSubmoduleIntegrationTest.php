<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use React\Socket\ConnectionInterface;
use React\Socket\Connector;
use React\Socket\SocketServer;
use Valgorithms\Rigmesh\Discord\AuthorizationGate;
use Valgorithms\Rigmesh\Env\EnvDoctor;
use Valgorithms\Rigmesh\Env\Updater\AutoUpdater;
use Valgorithms\Rigmesh\Env\Updater\ReleaseFetcherInterface;
use Valgorithms\Rigmesh\Protocol\Dto\ReleaseInfo;
use Valgorithms\Rigmesh\Hardware\Backend\PhpCpuBackend;
use Valgorithms\Rigmesh\Hardware\HardwareRegistry;
use Valgorithms\Rigmesh\NativeBinaryUpdater;
use Valgorithms\Rigmesh\Network\Failover\PathCandidate;
use Valgorithms\Rigmesh\Network\Vpn\InMemoryTunAdapter;
use Valgorithms\Rigmesh\Network\Vpn\IpPacketInspector;
use Valgorithms\Rigmesh\Node;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkPathKind;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkRouteKind;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Enum\ProxyProtocol;
use Valgorithms\Rigmesh\Protocol\Enum\TrafficProfile;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Framing\FrameCodec;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Tunnel\TunnelClient;

final class NetworkSubmoduleIntegrationTest extends TestCase
{
    private function makeNode(
        StreamSelectLoop $loop,
        SharePolicy $policy,
        ?AuthorizationGate $gate = null,
    ): Node {
        $doctor = new EnvDoctor(
            providers: [],
            osEnv: OsEnvironment::Unknown,
            provenance: Provenance::Simulated,
        );
        $hardware = new HardwareRegistry([new PhpCpuBackend(OsEnvironment::Unknown, Provenance::Simulated)]);

        return new Node(
            doctor: $doctor,
            hardware: $hardware,
            gate: $gate,
            loop: $loop,
            osEnv: OsEnvironment::Unknown,
            provenance: Provenance::Simulated,
            policy: $policy,
        );
    }

    public function testNodeWiresNetworkShareServerClientIpcDiscordAndPanicKill(): void
    {
        $loop = new StreamSelectLoop();

        // Local mock service behind the exit/host node.
        $echo = new SocketServer('127.0.0.1:0', [], $loop);
        $echoPort = (int) parse_url((string) $echo->getAddress(), PHP_URL_PORT);
        $echo->on('connection', static function (ConnectionInterface $conn): void {
            $conn->on('data', static function (string $d) use ($conn): void {
                $conn->write('NODE-NET:' . $d);
            });
        });

        $hostPolicy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [
                CapabilityScope::NetObserve,
                CapabilityScope::NetTunnelLoopback,
                CapabilityScope::NetLanForward,
                CapabilityScope::NetVpnExit,
            ],
            allowedTunnelPorts: [$echoPort],
            allowedLanTargets: ["127.0.0.1:{$echoPort}"],
            allowInternetProxy: true,
            allowedProxyPorts: [80, 443],
            allowVpnExit: true,
        );

        $hostGate = new AuthorizationGate(['owner-1'], [CapabilityScope::Observe, CapabilityScope::NetObserve]);
        $hostNode = $this->makeNode($loop, $hostPolicy, $hostGate);
        $clientNode = $this->makeNode($loop, SharePolicy::localOnly());

        $hostNode->trustStore->trust($clientNode->identity->publicKey, 'client-laptop', [
            CapabilityScope::NetObserve,
            CapabilityScope::NetTunnelLoopback,
            CapabilityScope::NetLanForward,
            CapabilityScope::NetVpnExit,
        ]);
        $clientNode->trustStore->trust($hostNode->identity->publicKey, 'host-pc', [
            CapabilityScope::NetObserve,
        ]);

        $addrs = $hostNode->startNetworkShareServer(enableTls: true, defaultProfile: TrafficProfile::PublicWifi);
        self::assertNotSame('', $addrs['tcp_address']);
        self::assertNotNull($addrs['tls_address']);

        $hostNode->networkShareServer()?->registerRoute(
            'dev-echo',
            'Local Dev Echo 192.168.1.50',
            NetworkRouteKind::Loopback,
            '127.0.0.1',
            $echoPort,
        );

        $clientNode->networkShareClient()->registerPeer($hostNode->identity->peerId, [
            new PathCandidate(NetworkPathKind::TlsTcp, (string) $addrs['tls_address'], priority: 100),
            new PathCandidate(NetworkPathKind::DirectLanTcp, $addrs['tcp_address'], priority: 90),
        ]);

        // Exercise Discord `net-status` command router integration on hostNode.
        $discordResult = null;
        $hostNode->commands->dispatch('owner-1', 'net-status')->then(static function (array $r) use (&$discordResult): void {
            $discordResult = $r;
        });
        self::assertIsArray($discordResult);
        self::assertTrue((bool) ($discordResult['ok'] ?? false));
        self::assertTrue((bool) ($discordResult['data']['server']['listening_tls'] ?? false));
        self::assertCount(1, $discordResult['data']['server']['routes'] ?? []);
        self::assertStringNotContainsString(
            '192.168.1.50',
            (string) ($discordResult['data']['server']['routes'][0]['display_name'] ?? ''),
        );

        // Exercise local IPC ops on clientNode (`net-status`, `net-routes`, `net-tunnel-open`, `net-proxy-start`, invalid arg rejection).
        $ipcToken = bin2hex(random_bytes(16));
        $ipcAddr = $clientNode->startLocalIpcServer($ipcToken);
        $hostIpcToken = bin2hex(random_bytes(16));
        $hostIpcAddr = $hostNode->startLocalIpcServer($hostIpcToken);
        $codec = new FrameCodec();
        $connector = new Connector(['dns' => false, 'timeout' => 3.0], $loop);

        $sendIpc = static function (string $addr, string $token, array $header) use ($connector, $codec, $loop): array {
            $header['token'] = $token;
            $raw = '';
            $timer = $loop->addTimer(3.0, static fn () => $loop->stop());
            $connector->connect($addr)->then(
                static function (ConnectionInterface $conn) use ($codec, $header, &$raw, $loop): void {
                    $conn->on('data', static function (string $chunk) use (&$raw, $codec, $conn, $loop): void {
                        $raw .= $chunk;
                        $frames = $codec->drain($raw);
                        if ($frames !== []) {
                            $raw = $codec->encode($frames[0]);
                            $conn->close();
                            $loop->stop();
                        }
                    });
                    $conn->write($codec->encode(new Frame($header)));
                },
            );
            $loop->run();
            $loop->cancelTimer($timer);

            return $codec->decodeSingle($raw)->header;
        };

        // Host net-routes returns registered sanitized routes.
        $routesResp = $sendIpc($hostIpcAddr, $hostIpcToken, ['op' => 'net-routes']);
        self::assertTrue((bool) ($routesResp['ok'] ?? false));
        self::assertCount(1, $routesResp['routes']);
        self::assertSame('dev-echo', $routesResp['routes'][0]['route_id']);

        // Invalid enum values are rejected explicitly rather than silently defaulted.
        $badKind = $sendIpc($ipcAddr, $ipcToken, [
            'op' => 'net-tunnel-open',
            'peer_id' => $hostNode->identity->peerId,
            'kind' => 'bogus_kind',
        ]);
        self::assertArrayHasKey('error', $badKind);

        $badProto = $sendIpc($ipcAddr, $ipcToken, [
            'op' => 'net-proxy-start',
            'protocol' => 'bogus_proto',
        ]);
        self::assertArrayHasKey('error', $badProto);

        $openResp = $sendIpc($ipcAddr, $ipcToken, [
            'op' => 'net-tunnel-open',
            'peer_id' => $hostNode->identity->peerId,
            'kind' => 'loopback',
            'route_id' => 'dev-echo',
            'profile' => 'public_wifi',
        ]);
        self::assertTrue((bool) ($openResp['ok'] ?? false));
        $fwdPort = (int) ($openResp['tunnel']['local_port'] ?? 0);
        self::assertGreaterThan(0, $fwdPort);

        // Send traffic through the Node-managed TLS+AEAD multiplexed forward.
        $echoed = '';
        $timer = $loop->addTimer(5.0, static fn () => $loop->stop());
        $connector->connect('127.0.0.1:' . $fwdPort)->then(
            static function (ConnectionInterface $conn) use (&$echoed, $loop): void {
                $conn->on('data', static function (string $c) use (&$echoed, $conn, $loop): void {
                    $echoed .= $c;
                    if ($echoed === 'NODE-NET:ping-over-tls') {
                        $conn->close();
                        $loop->stop();
                    }
                });
                $conn->write('ping-over-tls');
            },
        );
        $loop->run();
        $loop->cancelTimer($timer);
        self::assertSame('NODE-NET:ping-over-tls', $echoed);

        // Verify SharePolicy::NetLanForward fails closed when lan_target_matched is omitted.
        $peer = $hostNode->trustStore->get($clientNode->identity->peerId);
        self::assertNotNull($peer);
        self::assertFalse($hostPolicy->authorize($peer, CapabilityScope::NetLanForward)->allowed);

        // Start & stop a SOCKS5 proxy via IPC.
        $proxyResp = $sendIpc($ipcAddr, $ipcToken, [
            'op' => 'net-proxy-start',
            'protocol' => ProxyProtocol::Socks5->value,
        ]);
        self::assertTrue((bool) ($proxyResp['ok'] ?? false));
        $proxyId = (string) ($proxyResp['tunnel']['tunnel_id'] ?? '');
        self::assertNotSame('', $proxyId);

        $statusResp = $sendIpc($ipcAddr, $ipcToken, ['op' => 'net-status']);
        self::assertTrue((bool) ($statusResp['ok'] ?? false));
        self::assertCount(2, $statusResp['client']['tunnels']);

        $stopProxyResp = $sendIpc($ipcAddr, $ipcToken, ['op' => 'net-proxy-stop', 'tunnel_id' => $proxyId]);
        self::assertTrue((bool) ($stopProxyResp['closed'] ?? false));

        // Phase 2: Register peripheral route preset via host IPC.
        $periphResp = $sendIpc($hostIpcAddr, $hostIpcToken, [
            'op' => 'net-peripheral-register',
            'route_id' => 'desk-ipp',
            'preset' => 'ipp_printer',
            'target_host' => '192.168.1.50',
        ]);
        self::assertTrue((bool) ($periphResp['ok'] ?? false));
        self::assertSame(631, $periphResp['route']['port']);

        // Phase 2: End-to-end L3 VPN exit tunnel with InMemoryTunAdapter + SSRF drop.
        $hostTun = new InMemoryTunAdapter();
        $hostTun->open('rigmesh-host0', 1420);
        $hostNode->attachVpnTunAdapter($hostTun);

        $cliTun = new InMemoryTunAdapter();
        $cliTun->open('rigmesh-cli0', 1420);
        $clientNode->attachClientVpnTunAdapter($cliTun);

        $makeV4Tcp = static function (string $src, string $dst, int $sp, int $dp, string $payload): string {
            $len = 40 + strlen($payload);

            return pack('CCnnnCCn', 0x45, 0, $len, 1, 0, 64, IpPacketInspector::PROTO_TCP, 0)
                . inet_pton($src)
                . inet_pton($dst)
                . pack('nnNNCCnnn', $sp, $dp, 1, 0, 0x50, 0x02, 65535, 0, 0)
                . $payload;
        };

        $ssrfPkt = $makeV4Tcp('10.8.0.2', '169.254.169.254', 52000, 80, 'blocked');
        $pubPkt = $makeV4Tcp('10.8.0.2', '93.184.216.34', 52001, 443, 'vpn-ok');

        $vpnStarted = null;
        $vpnTimer = $loop->addTimer(5.0, static fn () => $loop->stop());
        $clientNode->networkShareClient()->startVpnTunnel($cliTun, $hostNode->identity->peerId, TrafficProfile::PublicWifi)->then(
            static function ($desc) use (&$vpnStarted, $cliTun, $hostTun, $ssrfPkt, $pubPkt, $loop): void {
                $vpnStarted = $desc;
                $cliTun->injectOutboundPacket($ssrfPkt);
                $cliTun->injectOutboundPacket($pubPkt);
                $loop->addTimer(0.15, static function () use ($hostTun, $loop): void {
                    foreach ($hostTun->drainWrittenPackets() as $p) {
                        $hostTun->injectOutboundPacket($p);
                    }
                    $loop->addTimer(0.15, static fn () => $loop->stop());
                });
            },
            static fn () => $loop->stop(),
        );
        $loop->run();
        $loop->cancelTimer($vpnTimer);

        self::assertNotNull($vpnStarted);
        self::assertSame(NetworkRouteKind::VpnExit, $vpnStarted->kind);
        self::assertSame([$pubPkt], $cliTun->drainWrittenPackets());
        $netStatus = $hostNode->networkShareServer()?->status();
        self::assertSame(1, $netStatus['vpn_dropped_packets'] ?? null);
        self::assertSame(['ssrf_blocked:tcp:80' => 1], $netStatus['vpn_drop_breakdown'] ?? null);

        // Legacy TunnelServer also accepts CapabilityScope::NetTunnelLoopback without CapabilityScope::Control!
        $legacyTunnelAddr = $hostNode->startTunnelServer([$echoPort]);
        $legacyClient = new TunnelClient($clientNode->identity, $clientNode->trustStore, $loop);
        $legacyFwd = $legacyClient->openForward($legacyTunnelAddr, 0, $echoPort);
        $legacyLocalPort = $legacyFwd['local_port'];

        $legacyEchoed = '';
        $timerLegacy = $loop->addTimer(5.0, static fn () => $loop->stop());
        $connector->connect('127.0.0.1:' . $legacyLocalPort)->then(
            static function (ConnectionInterface $conn) use (&$legacyEchoed, $loop): void {
                $conn->on('data', static function (string $c) use (&$legacyEchoed, $conn, $loop): void {
                    $legacyEchoed .= $c;
                    if ($legacyEchoed === 'NODE-NET:scoped-loopback') {
                        $conn->close();
                        $loop->stop();
                    }
                });
                $conn->write('scoped-loopback');
            },
        );
        $loop->run();
        $loop->cancelTimer($timerLegacy);
        self::assertSame('NODE-NET:scoped-loopback', $legacyEchoed);
        $legacyClient->closeAll();

        // Panic kill tears down host network streams and sets emergency stop.
        $panic = $hostNode->panicKill();
        self::assertTrue($panic['emergency_stopped']);
        self::assertSame(0, $hostNode->networkShareServer()?->activePeers());

        $clientNode->stop();
        $hostNode->stop();
        $echo->close();
    }

    public function testCliServeNetworkHelpAndInvalidProfileGuard(): void
    {
        $bin = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'bin' . DIRECTORY_SEPARATOR . 'rigmesh';

        $runCli = static function (array $args) use ($bin): array {
            $pipes = [];
            $proc = proc_open(
                [PHP_BINARY, $bin, ...$args],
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

            return ['code' => proc_close($proc), 'stdout' => $stdout, 'stderr' => $stderr];
        };

        $help = $runCli(['serve-network', '--help']);
        self::assertSame(0, $help['code']);
        self::assertStringContainsString('--tls-listen', $help['stdout']);
        self::assertStringContainsString('--grant-peer', $help['stdout']);
        self::assertStringContainsString('--allow-proxy', $help['stdout']);
        self::assertStringContainsString('--allow-vpn', $help['stdout']);
        self::assertStringContainsString('--tun-bridge=<path|auto>', $help['stdout']);
        self::assertStringContainsString('--bt-listen', $help['stdout']);
        self::assertStringContainsString('--bt-bridge=<path|auto>', $help['stdout']);
        self::assertStringContainsString('--bt-pan', $help['stdout']);
        self::assertStringContainsString('bluetooth', $help['stdout']);

        $badProfile = $runCli(['serve-network', '--profile=bogus']);
        self::assertNotSame(0, $badProfile['code']);
        self::assertStringContainsString('Invalid --profile', $badProfile['stderr']);

        $badBtChannel = $runCli(['serve-network', '--bt-channel=99']);
        self::assertNotSame(0, $badBtChannel['code']);
        self::assertStringContainsString('Invalid --bt-channel', $badBtChannel['stderr']);

        $badBtUuid = $runCli(['serve-network', '--bt-uuid=not-a-uuid']);
        self::assertNotSame(0, $badBtUuid['code']);
        self::assertStringContainsString('Invalid --bt-uuid', $badBtUuid['stderr']);
    }

    public function testNativeBinaryUpdaterHandlesTunBridgeTargetAndDefaults(): void
    {
        $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-tun-bin-upd-' . bin2hex(random_bytes(4));
        mkdir($tmpDir, 0750, true);
        $target = $tmpDir . DIRECTORY_SEPARATOR . 'rigmesh_tun_bridge';

        $fetcher = new class implements ReleaseFetcherInterface {
            public string $tag = 'v0.5.1';
            public string $version = '0.5.1';
            public string $payload = 'good-tun-v0.5.1';
            public ?string $shaOverride = null;

            public function fetchLatest(string $repository, bool $allowPrerelease = false, ?string $assetPattern = null): ?ReleaseInfo
            {
                $prefix = str_contains((string) $assetPattern, 'bt-bridge') ? 'rigmesh-bt-bridge' : 'rigmesh-tun-bridge';
                $asset = str_contains((string) $assetPattern, 'windows')
                    ? "{$prefix}-{$this->tag}-windows-x86_64.exe"
                    : "{$prefix}-{$this->tag}-linux-x86_64";

                return new ReleaseInfo(
                    repository: $repository,
                    tagName: $this->tag,
                    version: $this->version,
                    assetName: $asset,
                    assetUrl: 'https://example.invalid/' . $asset,
                    sha256: $this->shaOverride ?? hash('sha256', $this->payload),
                );
            }

            public function downloadToFile(string $url, string $destinationPath): void
            {
                file_put_contents($destinationPath, $this->payload);
            }
        };

        $linuxUpdater = new NativeBinaryUpdater(
            new AutoUpdater($fetcher),
            $tmpDir,
            OsEnvironment::LinuxNative,
        );
        $winUpdater = new NativeBinaryUpdater(
            new AutoUpdater($fetcher),
            $tmpDir,
            OsEnvironment::Windows,
        );

        $targets = [[
            'id' => 'tun_bridge',
            'repository' => 'Valgorithms/rigmesh-network',
            'pattern' => '/rigmesh-tun-bridge-.*-linux-x86_64$/',
            'target_path' => $target,
            'type' => 'tun_bridge',
            'health_check' => static fn (string $path): bool => str_starts_with((string) file_get_contents($path), 'good-tun-'),
        ]];

        try {
            // Verify default targets include tun_bridge and bt_bridge on both Linux and Windows dry-run.
            $linuxDry = $linuxUpdater->sync(dryRun: true);
            self::assertArrayHasKey('tun_bridge', $linuxDry['results']);
            self::assertSame('Valgorithms/rigmesh-network', $linuxDry['results']['tun_bridge']['repository']);
            self::assertSame('update_available', $linuxDry['results']['tun_bridge']['status']);
            self::assertArrayHasKey('bt_bridge', $linuxDry['results']);
            self::assertSame('Valgorithms/rigmesh-network', $linuxDry['results']['bt_bridge']['repository']);
            self::assertSame('update_available', $linuxDry['results']['bt_bridge']['status']);
            self::assertStringStartsWith('rigmesh-bt-bridge-', (string) $linuxDry['results']['bt_bridge']['asset_name']);

            $winDry = $winUpdater->sync(dryRun: true);
            self::assertArrayHasKey('tun_bridge', $winDry['results']);
            self::assertSame('Valgorithms/rigmesh-network', $winDry['results']['tun_bridge']['repository']);
            self::assertStringEndsWith('-windows-x86_64.exe', (string) $winDry['results']['tun_bridge']['asset_name']);
            self::assertArrayHasKey('bt_bridge', $winDry['results']);
            self::assertSame('Valgorithms/rigmesh-network', $winDry['results']['bt_bridge']['repository']);
            self::assertStringStartsWith('rigmesh-bt-bridge-', (string) $winDry['results']['bt_bridge']['asset_name']);
            self::assertStringEndsWith('-windows-x86_64.exe', (string) $winDry['results']['bt_bridge']['asset_name']);

            // Fresh install, idempotent skip, tamper rejection, and health-check rollback.
            $r1 = $linuxUpdater->sync(targetsOverride: $targets);
            self::assertSame(1, $r1['updated_count']);
            self::assertSame('updated', $r1['results']['tun_bridge']['status']);
            self::assertSame('good-tun-v0.5.1', file_get_contents($target));
            self::assertSame('0.5.1', trim((string) file_get_contents($target . '.version')));
            if (PHP_OS_FAMILY !== 'Windows') {
                self::assertSame(0755, fileperms($target) & 0777);
            }

            $r2 = $linuxUpdater->sync(targetsOverride: $targets);
            self::assertSame(0, $r2['updated_count']);
            self::assertSame('up_to_date', $r2['results']['tun_bridge']['status']);

            $fetcher->tag = 'v0.5.2';
            $fetcher->version = '0.5.2';
            $fetcher->payload = 'good-tun-tampered';
            $fetcher->shaOverride = str_repeat('0', 64);
            $r3 = $linuxUpdater->sync(targetsOverride: $targets);
            self::assertSame(0, $r3['updated_count']);
            self::assertSame('error', $r3['results']['tun_bridge']['status']);
            self::assertSame('good-tun-v0.5.1', file_get_contents($target));

            $fetcher->shaOverride = null;
            $fetcher->payload = 'bad-tun-v0.5.2';
            $r4 = $linuxUpdater->sync(targetsOverride: $targets);
            self::assertSame(0, $r4['updated_count']);
            self::assertSame('rolled_back', $r4['results']['tun_bridge']['status']);
            self::assertTrue($r4['results']['tun_bridge']['rolled_back']);
            self::assertSame('good-tun-v0.5.1', file_get_contents($target));
            self::assertSame('0.5.1', trim((string) file_get_contents($target . '.version')));
        } finally {
            foreach (glob($tmpDir . DIRECTORY_SEPARATOR . '*') ?: [] as $f) {
                @unlink($f);
            }
            @rmdir($tmpDir);
        }
    }
}
