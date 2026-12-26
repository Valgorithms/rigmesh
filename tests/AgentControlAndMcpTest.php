<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use React\Socket\Connector;
use Valgorithms\Rigmesh\Agent\AgentAuditLogger;
use Valgorithms\Rigmesh\Agent\AgentPolicy;
use Valgorithms\Rigmesh\Agent\AgentRpcHandler;
use Valgorithms\Rigmesh\Agent\DesktopAgentRuntime;
use Valgorithms\Rigmesh\Agent\MeshAgentClient;
use Valgorithms\Rigmesh\Audio\Dsp\AudioMixerEngine;
use Valgorithms\Rigmesh\Audio\AudioServer;
use Valgorithms\Rigmesh\Audio\Driver\VirtualAudioDriver;
use Valgorithms\Rigmesh\Env\EnvDoctor;
use Valgorithms\Rigmesh\Env\PhpVersionPolicy;
use Valgorithms\Rigmesh\Env\Toolchain\PhpToolchainProvider;
use Valgorithms\Rigmesh\Hardware\Backend\PhpCpuBackend;
use Valgorithms\Rigmesh\Hardware\HardwareRegistry;
use Valgorithms\Rigmesh\Mcp\HttpMcpServer;
use Valgorithms\Rigmesh\Mcp\RigmeshMcpServer;
use Valgorithms\Rigmesh\Node;
use Valgorithms\Rigmesh\Peripherals\Driver\VirtualInputInjector;
use Valgorithms\Rigmesh\PersistentNodeState;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\PeerTrustTier;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Transport\TcpTransportServer;

final class AgentControlAndMcpTest extends TestCase
{
    private string $tempDir;

    protected function setUp(): void
    {
        $this->tempDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh_agent_test_' . bin2hex(random_bytes(4));
        mkdir($this->tempDir, 0700, true);
    }

    protected function tearDown(): void
    {
        $this->removeDir($this->tempDir);
    }

    public function testAgentPolicyAutonomyTiersScopesClipboardAndEstop(): void
    {
        $id = DeviceIdentity::generate();
        $store = new TrustStore();
        $fullPeer = $store->trust($id->publicKey, 'controller', CapabilityScope::cases());

        // Default tier 'off': blocks normal ops, allows E-Stop=true.
        self::assertFalse(AgentPolicy::authorize($fullPeer, 'agent_info', 'off', false)['allowed']);
        self::assertFalse(AgentPolicy::authorize($fullPeer, 'agent_estop', 'off', false, false, ['stopped' => false])['allowed']);
        self::assertTrue(AgentPolicy::authorize($fullPeer, 'agent_estop', 'off', false, false, ['stopped' => true])['allowed']);

        // Observe tier: allows read-only, denies operator & full.
        self::assertTrue(AgentPolicy::authorize($fullPeer, 'agent_screenshot', 'observe', false)['allowed']);
        self::assertTrue(AgentPolicy::authorize($fullPeer, 'agent_file_read', 'observe', false)['allowed']);
        self::assertFalse(AgentPolicy::authorize($fullPeer, 'agent_click', 'observe', false)['allowed']);
        self::assertFalse(AgentPolicy::authorize($fullPeer, 'agent_file_write', 'observe', false)['allowed']);
        self::assertFalse(AgentPolicy::authorize($fullPeer, 'agent_exec', 'observe', false, false, ['command' => 'git'], true)['allowed']);

        // Clipboard requires opt-in flag even at operator tier.
        self::assertFalse(AgentPolicy::authorize($fullPeer, 'agent_clipboard_get', 'operator', false, false)['allowed']);
        self::assertTrue(AgentPolicy::authorize($fullPeer, 'agent_clipboard_get', 'operator', false, true)['allowed']);

        // Operator tier: allowlisted exec allowed; shell or non-allowlisted denied until full.
        self::assertTrue(AgentPolicy::authorize($fullPeer, 'agent_click', 'operator', false)['allowed']);
        self::assertTrue(AgentPolicy::authorize($fullPeer, 'agent_exec', 'operator', false, false, ['command' => 'git'], true)['allowed']);
        self::assertFalse(AgentPolicy::authorize($fullPeer, 'agent_exec', 'operator', false, false, ['command' => 'customtool'], false)['allowed']);
        self::assertFalse(AgentPolicy::authorize($fullPeer, 'agent_exec', 'operator', false, false, ['command' => 'echo hi', 'shell' => true], true)['allowed']);

        // Full tier permits non-allowlisted and shell execution.
        self::assertTrue(AgentPolicy::authorize($fullPeer, 'agent_exec', 'full', false, false, ['command' => 'customtool'], false)['allowed']);
        self::assertTrue(AgentPolicy::authorize($fullPeer, 'agent_exec', 'full', false, false, ['command' => 'echo hi', 'shell' => true], true)['allowed']);

        // Emergency stop blocks everything except triggering estop=true.
        self::assertFalse(AgentPolicy::authorize($fullPeer, 'agent_info', 'full', true)['allowed']);
        self::assertFalse(AgentPolicy::authorize($fullPeer, 'agent_estop', 'full', true, false, ['stopped' => false])['allowed']);
        self::assertTrue(AgentPolicy::authorize($fullPeer, 'agent_estop', 'full', true, false, ['stopped' => true])['allowed']);

        // Legacy paired OwnerDevice with default LAN scopes can run agent_file_write / agent_exec.
        $legacyId = DeviceIdentity::generate();
        $legacyScopes = [
            CapabilityScope::Observe,
            CapabilityScope::Compute,
            CapabilityScope::StreamView,
            CapabilityScope::InputPointer,
            CapabilityScope::InputKeyboard,
        ];
        $legacyOwner = $store->trust($legacyId->publicKey, 'legacy-owner', $legacyScopes, PeerTrustTier::OwnerDevice);
        self::assertTrue(AgentPolicy::authorize($legacyOwner, 'agent_file_write', 'operator', false)['allowed']);
        self::assertTrue(AgentPolicy::authorize($legacyOwner, 'agent_exec', 'operator', false, false, ['command' => 'git'], true)['allowed']);
        self::assertFalse(AgentPolicy::authorize($legacyOwner, 'agent_clipboard_get', 'operator', false, false)['allowed']);
        self::assertTrue(AgentPolicy::authorize($legacyOwner, 'agent_clipboard_get', 'operator', false, true)['allowed']);

        // Guest peer with the same LAN scopes is denied relaxed mapping.
        $guestId = DeviceIdentity::generate();
        $guestPeer = $store->trust($guestId->publicKey, 'guest', $legacyScopes, PeerTrustTier::TimeBoxedGuest);
        self::assertFalse(AgentPolicy::authorize($guestPeer, 'agent_file_write', 'operator', false)['allowed']);
        self::assertFalse(AgentPolicy::authorize($guestPeer, 'agent_exec', 'operator', false, false, ['command' => 'git'], true)['allowed']);

        // Missing scope denied.
        $obsId = DeviceIdentity::generate();
        $obsPeer = $store->trust($obsId->publicKey, 'observer', [CapabilityScope::Observe]);
        self::assertTrue(AgentPolicy::authorize($obsPeer, 'agent_info', 'full', false)['allowed']);
        self::assertFalse(AgentPolicy::authorize($obsPeer, 'agent_click', 'full', false)['allowed']);
        self::assertFalse(AgentPolicy::authorize($obsPeer, 'agent_file_write', 'full', false)['allowed']);

        // Revoked peer denied even for estop.
        $store->revoke($obsId->peerId);
        $revokedPeer = $store->get($obsId->peerId);
        self::assertNotNull($revokedPeer);
        self::assertFalse(AgentPolicy::authorize($revokedPeer, 'agent_estop', 'full', false, false, ['stopped' => true])['allowed']);
    }

    public function testAuditLoggerHashChainRedactionAndTamperDetection(): void
    {
        $logger = new AgentAuditLogger($this->tempDir);
        $logger->record('peer_abc', 'agent_type_text', 'operator', true, 'ok', ['text' => 'SUPER_SECRET_PASSWORD']);
        $logger->record('peer_abc', 'agent_clipboard_set', 'operator', true, 'ok', ['text' => 'PRIVATE_CLIPBOARD_DATA']);
        $logger->record('peer_abc', 'agent_file_write', 'operator', true, 'ok', ['path' => 'notes/a.txt', 'content' => 'SECRET_FILE_BODY']);

        $raw = (string) file_get_contents($logger->filePath());
        self::assertStringNotContainsString('SUPER_SECRET_PASSWORD', $raw);
        self::assertStringNotContainsString('PRIVATE_CLIPBOARD_DATA', $raw);
        self::assertStringNotContainsString('SECRET_FILE_BODY', $raw);
        self::assertStringContainsString('text_bytes', $raw);
        self::assertStringContainsString('content_bytes', $raw);

        $verified = $logger->verify();
        self::assertTrue($verified['verified']);
        self::assertTrue($verified['chain_checked']);
        self::assertSame(3, $verified['entry_count']);

        $mcpVerified = RigmeshMcpServer::verifyAuditFile($logger->filePath());
        self::assertTrue($mcpVerified['verified']);

        // Shuffled top-level and args_summary keys (matching JVM org.json.JSONObject wire order) still verify.
        $origEntries = array_map(
            static fn (string $l): array => json_decode($l, true),
            file($logger->filePath(), FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [],
        );
        $shuffled = [];
        foreach ($origEntries as $entry) {
            $keys = array_keys($entry);
            $rev = array_reverse($keys);
            $copy = [];
            foreach ($rev as $k) {
                $v = $entry[$k];
                if ($k === 'args_summary' && is_array($v) && $v !== [] && !array_is_list($v)) {
                    $vKeys = array_reverse(array_keys($v));
                    $vRev = [];
                    foreach ($vKeys as $vk) {
                        $vRev[$vk] = $v[$vk];
                    }
                    $v = $vRev;
                }
                $copy[$k] = $v;
            }
            $shuffled[] = $copy;
        }
        self::assertTrue(RigmeshMcpServer::verifyAuditEntries($shuffled)['verified']);

        // Injecting an unexpected extra key fails verification even with valid original hash.
        $withExtra = $shuffled;
        $withExtra[0]['injected'] = 'evil';
        self::assertFalse(RigmeshMcpServer::verifyAuditEntries($withExtra)['verified']);

        // Tamper with the log and confirm verification catches it.
        $lines = file($logger->filePath(), FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        self::assertIsArray($lines);
        $first = json_decode($lines[0], true);
        $first['reason'] = 'tampered';
        $lines[0] = (string) json_encode($first, JSON_UNESCAPED_SLASHES);
        file_put_contents($logger->filePath(), implode("\n", $lines) . "\n");

        $bad = $logger->verify();
        self::assertFalse($bad['verified']);
    }

    public function testDesktopAgentRuntimeOpsJailExecAndAudio(): void
    {
        $peerId = DeviceIdentity::generate();
        $trust = new TrustStore();
        $trust->trust($peerId->publicKey, 'tester', CapabilityScope::cases());
        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: CapabilityScope::cases(),
            maxWanBitrateKbps: 50_000,
            wanEnabled: true,
        );
        $injector = new VirtualInputInjector();
        $audioDriver = new VirtualAudioDriver($peerId->peerId, OsEnvironment::LinuxNative);
        $audioMixer = AudioMixerEngine::createDefaultStudio($peerId->peerId);
        $audioServer = new AudioServer($audioDriver, $audioMixer, $policy, $trust, null, null, $peerId->peerId, OsEnvironment::LinuxNative);

        $tinyJpeg = self::makeTinyJpeg(640, 360);
        $mockRunner = static function (array $cmd, ?string $stdin) use ($tinyJpeg): array {
            $bin = $cmd[0] ?? '';
            return match ($bin) {
                'ffmpeg', 'grim', 'import', 'scrot' => ['exit_code' => 0, 'stdout' => $tinyJpeg, 'stderr' => '', 'timed_out' => false],
                'wl-paste' => ['exit_code' => 0, 'stdout' => 'mock-clip', 'stderr' => '', 'timed_out' => false],
                'wl-copy' => ['exit_code' => 0, 'stdout' => '', 'stderr' => '', 'timed_out' => false],
                'wmctrl' => str_contains(implode(' ', $cmd), '-lp')
                    ? ['exit_code' => 0, 'stdout' => "0x0100 0 123 host Terminal\n", 'stderr' => '', 'timed_out' => false]
                    : ['exit_code' => 0, 'stdout' => '', 'stderr' => '', 'timed_out' => false],
                'xdg-open' => ['exit_code' => 0, 'stdout' => '', 'stderr' => '', 'timed_out' => false],
                'git' => ['exit_code' => 0, 'stdout' => 'git version 2.45', 'stderr' => '', 'timed_out' => false],
                'sh' => ['exit_code' => 0, 'stdout' => 'shell-ok', 'stderr' => '', 'timed_out' => false],
                default => ['exit_code' => 0, 'stdout' => "ran:{$bin}:" . ($stdin ?? ''), 'stderr' => '', 'timed_out' => false],
            };
        };

        $runtime = new DesktopAgentRuntime(
            stateDir: $this->tempDir,
            osEnv: OsEnvironment::LinuxNative,
            peerId: $peerId->peerId,
            label: 'test-pc',
            policy: $policy,
            injector: $injector,
            audioServer: $audioServer,
            commandRunner: $mockRunner,
        );

        // Coordinate & key mapping.
        self::assertSame(['x' => 32768, 'y' => 65535], DesktopAgentRuntime::toAbs65535(0.5, 1.0, 0, 0, true));
        self::assertSame(['x' => 0, 'y' => 0], DesktopAgentRuntime::toAbs65535(0, 0, 1920, 1080));
        self::assertSame(['x' => 65535, 'y' => 32798], DesktopAgentRuntime::toAbs65535(1919, 540, 1920, 1080));
        self::assertSame(['x' => 65535, 'y' => 65535], DesktopAgentRuntime::toAbs65535(1919, 1079, 1920, 1080));
        self::assertSame(0xE0, DesktopAgentRuntime::keyNameToHidUsage('ctrl'));
        self::assertSame(['usage' => 0x04, 'shift' => true], DesktopAgentRuntime::asciiCharToHid('A'));

        self::assertTrue($runtime->click(0.5, 0.5, 'left', true, 0, 0, true)['ok']);
        self::assertTrue($runtime->move(10, 20, 100, 100)['ok']);
        self::assertTrue($runtime->drag(0.1, 0.1, 0.9, 0.9, 'left', 4, 0, 0, true)['ok']);
        self::assertTrue($runtime->scroll(0, -120)['ok']);
        self::assertSame(3, $runtime->typeText('Hi!')['typed_chars']);
        self::assertSame(2, $runtime->hotkey(['ctrl', 'c'])['key_count']);
        self::assertNotEmpty($injector->injectedEvents());

        // Screenshot + SOF dimensions.
        $shot = $runtime->captureScreenshot(1280, 75);
        self::assertTrue($shot['ok']);
        self::assertSame(640, $shot['width']);
        self::assertSame(360, $shot['height']);

        // Clipboard & windows & URL validation.
        self::assertSame('mock-clip', $runtime->clipboardGet()['text']);
        self::assertTrue($runtime->clipboardSet('hello')['ok']);
        self::assertSame(1, $runtime->listWindows()['count']);
        self::assertTrue($runtime->focusWindow('Terminal')['ok']);
        self::assertTrue($runtime->openUrl('https://example.com')['ok']);
        $this->expectException(InvalidArgumentException::class);
        $runtime->openUrl('file:///etc/passwd');
    }

    public function testFileJailAndExecPolicy(): void
    {
        $policy = new SharePolicy(networkEnabled: true, enabledScopes: CapabilityScope::cases(), maxWanBitrateKbps: 50_000, wanEnabled: true);
        $runtime = new DesktopAgentRuntime(
            stateDir: $this->tempDir,
            osEnv: OsEnvironment::LinuxNative,
            peerId: 'peer_local',
            label: 'test-pc',
            policy: $policy,
            injector: new VirtualInputInjector(),
            commandRunner: static fn (array $cmd): array => ['exit_code' => 0, 'stdout' => 'ok:' . implode(' ', $cmd), 'stderr' => '', 'timed_out' => false],
        );

        // Write, list, read, delete inside jail.
        $w = $runtime->fileWrite('sub/hello.txt', 'rigmesh-data');
        self::assertTrue($w['ok']);
        $list = $runtime->fileList('sub');
        self::assertSame('hello.txt', $list['entries'][0]['name']);
        $read = $runtime->fileRead('sub/hello.txt');
        self::assertSame('rigmesh-data', $read['content']);
        self::assertTrue($runtime->fileDelete('sub/hello.txt')['deleted']);

        // Reject traversal and absolute paths.
        foreach (['../escape.txt', '/etc/passwd', 'C:\\Windows\\win.ini'] as $badPath) {
            try {
                $runtime->fileWrite($badPath, 'bad');
                self::fail("Expected rejection for {$badPath}");
            } catch (InvalidArgumentException) {
                self::assertTrue(true);
            }
        }

        // Reject symlink escaping jail.
        $outside = $this->tempDir . DIRECTORY_SEPARATOR . 'outside.txt';
        file_put_contents($outside, 'secret');
        $workspace = $runtime->workspaceRootPath();
        @mkdir($workspace, 0700, true);
        if (@symlink($outside, $workspace . DIRECTORY_SEPARATOR . 'sym.txt')) {
            try {
                $runtime->fileRead('sym.txt');
                self::fail('Expected symlink rejection');
            } catch (InvalidArgumentException) {
                self::assertTrue(true);
            }
        }

        // Exec policy.
        self::assertTrue($runtime->execCommand('git', ['status'], null, 5.0, false, [], false)['ok']);
        self::assertFalse($runtime->execCommand('notallowed', [], null, 5.0, false, [], false)['ok']);
        self::assertFalse($runtime->execCommand('echo hi', [], null, 5.0, true, [], false)['ok']);
        self::assertTrue($runtime->execCommand('echo hi', [], null, 5.0, true, [], true)['ok']);
    }

    public function testLiveRm01TcpMcpIntegrationWithImageBlockAndEstop(): void
    {
        $loop = new StreamSelectLoop();
        $hostDir = $this->tempDir . DIRECTORY_SEPARATOR . 'host';
        $ctrlDir = $this->tempDir . DIRECTORY_SEPARATOR . 'ctrl';
        mkdir($hostDir, 0700, true);
        mkdir($ctrlDir, 0700, true);

        $hostState = new PersistentNodeState($hostDir);
        $hostId = $hostState->loadOrCreateIdentity();
        $ctrlState = new PersistentNodeState($ctrlDir);
        $ctrlId = $ctrlState->loadOrCreateIdentity();

        $hostTrust = new TrustStore();
        $hostTrust->trust($ctrlId->publicKey, 'controller', CapabilityScope::cases());
        $hostState->saveTrustStore($hostTrust);
        $hostState->saveDesktopPrefs(['ai_autonomy_tier' => 'operator', 'agent_allow_clipboard' => false]);

        $hostPolicy = new SharePolicy(networkEnabled: true, enabledScopes: CapabilityScope::cases(), maxWanBitrateKbps: 50_000, wanEnabled: true);
        $tinyJpeg = self::makeTinyJpeg(320, 180);
        $injector = new VirtualInputInjector();
        $hostRuntime = new DesktopAgentRuntime(
            stateDir: $hostDir,
            osEnv: OsEnvironment::LinuxNative,
            peerId: $hostId->peerId,
            label: 'desktop-host',
            policy: $hostPolicy,
            injector: $injector,
            commandRunner: static fn (): array => ['exit_code' => 0, 'stdout' => $tinyJpeg, 'stderr' => '', 'timed_out' => false],
        );
        $hostAudit = new AgentAuditLogger($hostDir);
        $hostHandler = new AgentRpcHandler($hostRuntime, $hostAudit, $hostState, $hostTrust);

        $server = new TcpTransportServer(
            identity: $hostId,
            trustStore: $hostTrust,
            handler: static fn (Frame $frame, string $remotePeerId): Frame => $hostHandler->handleFrame($frame, $remotePeerId),
            loop: $loop,
        );
        $listenAddr = $server->listen('127.0.0.1:0');
        $endpoint = (string) preg_replace('#^tcp://#', '', $listenAddr);

        // Configure controller state trusting host.
        $ctrlTrust = new TrustStore();
        $ctrlTrust->trust($hostId->publicKey, 'aurora-mock', CapabilityScope::cases());
        $ctrlState->saveTrustStore($ctrlTrust);
        $ctrlState->savePeerEndpoint($hostId->peerId, $endpoint);
        $ctrlState->saveDesktopPrefs(['ai_autonomy_tier' => 'observe']);

        $meshClient = new MeshAgentClient(
            identity: $ctrlId,
            trustStore: $ctrlTrust,
            state: $ctrlState,
            localHandler: null,
            timeoutSeconds: 3.0,
            loop: $loop,
        );

        $doctor = new EnvDoctor([
            new PhpToolchainProvider(
                policy: new PhpVersionPolicy('8.6.1'),
                versionOverride: '8.6.1',
                loadedExtensionsOverride: ['curl', 'mbstring', 'openssl', 'sockets', 'sodium', 'zip'],
            ),
        ], OsEnvironment::LinuxNative, Provenance::Simulated);
        $node = new Node(
            doctor: $doctor,
            hardware: new HardwareRegistry([new PhpCpuBackend(OsEnvironment::LinuxNative, Provenance::Simulated)]),
            loop: $loop,
            osEnv: OsEnvironment::LinuxNative,
            provenance: Provenance::Simulated,
            trustStore: $ctrlTrust,
        );

        // Baseline server still exposes strictly 8 tools.
        $baseline = RigmeshMcpServer::fromNode($node);
        $baseList = json_decode((string) $baseline->handleLine('{"jsonrpc":"2.0","id":1,"method":"tools/list"}'), true);
        self::assertCount(8, $baseList['result']['tools']);

        // Agent-enabled MCP server exposes 8 + 30 = 38 tools.
        $mcp = RigmeshMcpServer::fromNode($node, null, $ctrlState, null, null, null, $meshClient);
        $agentList = json_decode((string) $mcp->handleLine('{"jsonrpc":"2.0","id":2,"method":"tools/list"}'), true);
        self::assertCount(38, $agentList['result']['tools']);

        try {
            // Probe mesh over encrypted RM01 TCP.
            $probe = $this->callMcpTool($mcp, 'rigmesh_mesh_probe', ['timeout_seconds' => 2.0]);
            self::assertSame(1, $probe['structuredContent']['reachable_count']);

            // Screenshot returns native MCP image content block.
            $shot = $this->callMcpTool($mcp, 'device_screenshot', ['target' => 'aurora-mock', 'max_width' => 640]);
            self::assertTrue($shot['structuredContent']['ok']);
            self::assertCount(2, $shot['content']);
            self::assertSame('image', $shot['content'][1]['type']);
            self::assertSame('image/jpeg', $shot['content'][1]['mimeType']);
            self::assertSame($tinyJpeg, base64_decode($shot['content'][1]['data'], true));

            // Write + read jailed file + click over encrypted RM01 TCP.
            self::assertTrue($this->callMcpTool($mcp, 'device_file_write', ['target' => 'aurora-mock', 'path' => 'task.txt', 'content' => 'done'])['structuredContent']['ok']);
            self::assertSame('done', $this->callMcpTool($mcp, 'device_file_read', ['target' => 'aurora-mock', 'path' => 'task.txt'])['structuredContent']['content']);
            self::assertTrue($this->callMcpTool($mcp, 'device_click', ['target' => 'aurora-mock', 'x' => 0.25, 'y' => 0.75, 'normalized' => true])['structuredContent']['ok']);
            self::assertNotEmpty($injector->injectedEvents());

            // E-Stop works even if host tier is lowered to 'off'.
            $hostState->saveDesktopPrefs(['ai_autonomy_tier' => 'off']);
            $estop = $this->callMcpTool($mcp, 'rigmesh_estop', ['target' => 'aurora-mock', 'stopped' => true]);
            self::assertTrue($estop['structuredContent']['emergency_stopped']);
            $t0 = hrtime(true);
            $afterStop = $this->callMcpTool($mcp, 'device_info', ['target' => 'aurora-mock']);
            $elapsedMs = (hrtime(true) - $t0) / 1_000_000.0;
            self::assertFalse($afterStop['structuredContent']['ok']);
            self::assertSame('tcp', $afterStop['structuredContent']['transport'] ?? null);
            self::assertStringContainsString('Emergency stop is active on this device.', (string) ($afterStop['structuredContent']['error'] ?? ''));
            self::assertLessThan(1500.0, $elapsedMs);

            // Audit trail hash chain verifies cleanly even while estop is active? No, estop blocks audit ops remotely; verify locally via logger.
            self::assertTrue($hostAudit->verify()['verified']);
        } finally {
            $server->close();
        }
    }

    public function testDoctorPolicyHandlerAndMcpValidation(): void
    {
        self::assertSame(AgentPolicy::TIER_OBSERVE, AgentPolicy::requiredTierForOp('agent_doctor'));
        self::assertSame(CapabilityScope::Observe, AgentPolicy::requiredScopeForOp('agent_doctor'));
        self::assertSame(AgentPolicy::TIER_OPERATOR, AgentPolicy::requiredTierForOp('agent_doctor_fix'));
        self::assertSame(CapabilityScope::Control, AgentPolicy::requiredScopeForOp('agent_doctor_fix'));

        $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-doc-mcp-' . bin2hex(random_bytes(4));
        mkdir($tmpDir, 0700, true);
        try {
            $state = new PersistentNodeState($tmpDir);
            $identity = $state->loadOrCreateIdentity();
            $trust = $state->loadTrustStore();
            $peerIdObj = DeviceIdentity::generate();
            $trust->trust($peerIdObj->publicKey, 'peer-op', [CapabilityScope::Observe, CapabilityScope::Control]);
            $state->saveTrustStore($trust);
            $state->saveDesktopPrefs(['ai_autonomy_tier' => AgentPolicy::TIER_OPERATOR]);

            $audit = new AgentAuditLogger($tmpDir);
            $policy = SharePolicy::localOnly();
            $runtime = new DesktopAgentRuntime(
                stateDir: $tmpDir,
                osEnv: OsEnvironment::LinuxNative,
                peerId: $identity->peerId,
                label: 'host',
                policy: $policy,
                injector: new VirtualInputInjector(),
            );

            // Null doctorRunner fails gracefully with provenance untested.
            $nullHandler = new AgentRpcHandler($runtime, $audit, $state, $trust);
            $nullResp = $nullHandler->handleFrame(new Frame(['op' => 'agent_doctor']), $peerIdObj->peerId);
            self::assertFalse($nullResp->header['ok']);
            self::assertSame('untested', $nullResp->header['provenance']);

            // Spy check records allowElevated passed to fix().
            $capturedElevated = null;
            $spyCheck = new class ($capturedElevated) implements \Valgorithms\Rigmesh\Doctor\DiagnosticCheckInterface {
                public function __construct(public ?bool &$captured) {}
                public function id(): string { return 'spy_elevated'; }
                public function title(): string { return 'Spy Elevated'; }
                public function fixRiskTier(): \Valgorithms\Rigmesh\Doctor\Enum\FixRiskTier { return \Valgorithms\Rigmesh\Doctor\Enum\FixRiskTier::Safe; }
                public function diagnose(): \Valgorithms\Rigmesh\Doctor\Dto\CheckResult {
                    return new \Valgorithms\Rigmesh\Doctor\Dto\CheckResult(
                        id: 'spy_elevated',
                        title: 'Spy Elevated',
                        severity: \Valgorithms\Rigmesh\Doctor\Enum\CheckSeverity::Warn,
                        summary: 'needs safe check',
                        fixRiskTier: \Valgorithms\Rigmesh\Doctor\Enum\FixRiskTier::Safe,
                        fixAvailable: true,
                    );
                }
                public function fix(bool $dryRun = false, bool $allowElevated = false): \Valgorithms\Rigmesh\Doctor\Dto\FixResult {
                    $this->captured = $allowElevated;
                    return new \Valgorithms\Rigmesh\Doctor\Dto\FixResult(
                        checkId: 'spy_elevated',
                        attempted: true,
                        applied: !$dryRun,
                        dryRun: $dryRun,
                        riskTier: \Valgorithms\Rigmesh\Doctor\Enum\FixRiskTier::Safe,
                        message: 'spy fix ran',
                    );
                }
            };
            $runner = new \Valgorithms\Rigmesh\Doctor\DoctorRunner([$spyCheck], OsEnvironment::LinuxNative);
            $handler = new AgentRpcHandler($runtime, $audit, $state, $trust, null, $runner);

            // Observe tier allows agent_doctor but denies agent_doctor_fix.
            $state->saveDesktopPrefs(['ai_autonomy_tier' => AgentPolicy::TIER_OBSERVE]);
            $diagResp = $handler->handleFrame(new Frame(['op' => 'agent_doctor', 'args' => []]), $peerIdObj->peerId);
            self::assertTrue($diagResp->header['ok']);
            self::assertSame('rigmesh.doctor.report.v1', $diagResp->header['schema']);
            $deniedFix = $handler->handleFrame(new Frame(['op' => 'agent_doctor_fix', 'args' => []]), $peerIdObj->peerId);
            self::assertFalse($deniedFix->header['ok']);

            // Operator tier allows agent_doctor_fix, but allow_elevated is ALWAYS forced false.
            $state->saveDesktopPrefs(['ai_autonomy_tier' => AgentPolicy::TIER_OPERATOR]);
            $fixResp = $handler->handleFrame(new Frame(['op' => 'agent_doctor_fix', 'args' => ['allow_elevated' => true, 'dry_run' => false]]), $peerIdObj->peerId);
            self::assertTrue($fixResp->header['ok']);
            self::assertFalse($capturedElevated);
            self::assertFalse($fixResp->header['allow_elevated']);
            self::assertTrue($audit->verify()['verified']);

            // MCP server rejects allow_elevated and bad argument types with -32602.
            $meshClient = new MeshAgentClient($identity, $trust, $state, $handler);
            $envDoc = new EnvDoctor([
                new PhpToolchainProvider(
                    policy: new PhpVersionPolicy('8.6.1'),
                    versionOverride: '8.6.1',
                    loadedExtensionsOverride: ['curl', 'mbstring', 'openssl', 'sockets', 'sodium', 'zip'],
                ),
            ], OsEnvironment::LinuxNative, Provenance::Simulated);
            $node = new Node(
                doctor: $envDoc,
                hardware: new HardwareRegistry([new PhpCpuBackend(OsEnvironment::LinuxNative, Provenance::Simulated)]),
                osEnv: OsEnvironment::LinuxNative,
                provenance: Provenance::Simulated,
                trustStore: $trust,
                doctorRunner: $runner,
            );
            $mcp = RigmeshMcpServer::fromNode($node, null, $state, null, null, null, $meshClient);

            foreach ([
                ['name' => 'rigmesh_doctor_fix', 'arguments' => ['allow_elevated' => true]],
                ['name' => 'rigmesh_doctor', 'arguments' => ['only' => 'spy_elevated']],
                ['name' => 'rigmesh_doctor_fix', 'arguments' => ['check_ids' => [123]]],
                ['name' => 'rigmesh_doctor_fix', 'arguments' => ['dry_run' => 'yes']],
            ] as $badIdx => $badParams) {
                $raw = $mcp->handleLine((string) json_encode([
                    'jsonrpc' => '2.0',
                    'id' => 100 + $badIdx,
                    'method' => 'tools/call',
                    'params' => $badParams,
                ], JSON_UNESCAPED_SLASHES));
                $decoded = json_decode((string) $raw, true);
                self::assertSame(-32602, $decoded['error']['code'] ?? null, "Expected -32602 for case {$badIdx}: {$raw}");
            }

            $okMcpFix = $this->callMcpTool($mcp, 'rigmesh_doctor_fix', ['check_ids' => ['spy_elevated'], 'dry_run' => true]);
            self::assertTrue($okMcpFix['structuredContent']['ok']);
            self::assertTrue($okMcpFix['structuredContent']['dry_run']);
            self::assertFalse($okMcpFix['structuredContent']['allow_elevated']);
        } finally {
            $this->removeDir($tmpDir);
        }
    }

    public function testHttpMcpServerAuthAndDispatch(): void
    {
        $loop = new StreamSelectLoop();
        $doctor = new EnvDoctor([
            new PhpToolchainProvider(
                policy: new PhpVersionPolicy('8.6.1'),
                versionOverride: '8.6.1',
                loadedExtensionsOverride: ['curl', 'mbstring', 'openssl', 'sockets', 'sodium', 'zip'],
            ),
        ], OsEnvironment::LinuxNative, Provenance::Simulated);
        $node = new Node(
            doctor: $doctor,
            hardware: new HardwareRegistry([new PhpCpuBackend(OsEnvironment::LinuxNative, Provenance::Simulated)]),
            loop: $loop,
            osEnv: OsEnvironment::LinuxNative,
            provenance: Provenance::Simulated,
        );
        $mcp = RigmeshMcpServer::fromNode($node);
        $http = new HttpMcpServer($mcp, 'test-bearer-token-xyz', $loop);

        // Non-loopback bind must be rejected.
        try {
            $http->start('0.0.0.0:0');
            self::fail('Expected non-loopback rejection');
        } catch (InvalidArgumentException) {
            self::assertTrue(true);
        }

        $info = $http->start('127.0.0.1:0');
        try {
            $health = $this->rawHttp($loop, $info['port'], "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
            self::assertStringContainsString('200 OK', $health);

            $rpc = '{"jsonrpc":"2.0","id":1,"method":"tools/list"}';
            $unauth = $this->rawHttp($loop, $info['port'], "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: " . strlen($rpc) . "\r\nConnection: close\r\n\r\n{$rpc}");
            self::assertStringContainsString('401 Unauthorized', $unauth);

            $crossOrigin = $this->rawHttp($loop, $info['port'], "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nAuthorization: Bearer test-bearer-token-xyz\r\nContent-Length: " . strlen($rpc) . "\r\nConnection: close\r\n\r\n{$rpc}");
            self::assertStringContainsString('403 Forbidden', $crossOrigin);

            $ok = $this->rawHttp($loop, $info['port'], "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer test-bearer-token-xyz\r\nContent-Type: application/json\r\nContent-Length: " . strlen($rpc) . "\r\nConnection: close\r\n\r\n{$rpc}");
            self::assertStringContainsString('200 OK', $ok);
            self::assertStringContainsString('rigmesh_status', $ok);
        } finally {
            $http->close();
        }
    }

    /**
     * @param array<string, mixed> $args
     * @return array<string, mixed>
     */
    private function callMcpTool(RigmeshMcpServer $mcp, string $name, array $args): array
    {
        $raw = $mcp->handleLine((string) json_encode([
            'jsonrpc' => '2.0',
            'id' => random_int(1, 9999),
            'method' => 'tools/call',
            'params' => ['name' => $name, 'arguments' => $args],
        ], JSON_UNESCAPED_SLASHES));
        self::assertNotNull($raw);
        $decoded = json_decode($raw, true);
        self::assertArrayHasKey('result', $decoded, 'MCP call failed: ' . $raw);

        return $decoded['result'];
    }

    private function rawHttp(StreamSelectLoop $loop, int $port, string $request): string
    {
        $response = '';
        $connector = new Connector(['dns' => false, 'timeout' => 2.0], $loop);
        $connector->connect("127.0.0.1:{$port}")->then(static function ($conn) use ($request, &$response, $loop): void {
            $conn->on('data', static function (string $chunk) use (&$response): void {
                $response .= $chunk;
            });
            $conn->on('close', static function () use ($loop): void {
                $loop->stop();
            });
            $conn->write($request);
        });
        $timer = $loop->addTimer(2.0, static function () use ($loop): void {
            $loop->stop();
        });
        $loop->run();
        $loop->cancelTimer($timer);

        return $response;
    }

    private static function makeTinyJpeg(int $width, int $height): string
    {
        // Minimal valid JPEG SOI + SOF0 + EOI header for dimension parsing in offline unit tests.
        return "\xFF\xD8\xFF\xC0" . pack('n', 11) . "\x08" . pack('nn', $height, $width) . "\x01\x01\x11\x00\xFF\xD9";
    }

    private function removeDir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        foreach (scandir($dir) ?: [] as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $path = $dir . DIRECTORY_SEPARATOR . $item;
            if (is_link($path) || is_file($path)) {
                @unlink($path);
            } elseif (is_dir($path)) {
                $this->removeDir($path);
            }
        }
        @rmdir($dir);
    }
}
