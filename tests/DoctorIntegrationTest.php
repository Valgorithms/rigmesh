<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use React\Socket\ConnectionInterface;
use React\Socket\Connector;
use RuntimeException;
use Valgorithms\Rigmesh\DesktopAppBridge;
use Valgorithms\Rigmesh\Doctor\DiagnosticCheckInterface;
use Valgorithms\Rigmesh\Doctor\DoctorRunner;
use Valgorithms\Rigmesh\Doctor\Dto\CheckResult;
use Valgorithms\Rigmesh\Doctor\Dto\FixResult;
use Valgorithms\Rigmesh\Doctor\Enum\CheckSeverity;
use Valgorithms\Rigmesh\Doctor\Enum\FixRiskTier;
use Valgorithms\Rigmesh\DoctorFactory;
use Valgorithms\Rigmesh\Env\EnvDoctor;
use Valgorithms\Rigmesh\Env\PhpVersionPolicy;
use Valgorithms\Rigmesh\Env\Toolchain\PhpToolchainProvider;
use Valgorithms\Rigmesh\Hardware\Backend\PhpCpuBackend;
use Valgorithms\Rigmesh\Hardware\HardwareRegistry;
use Valgorithms\Rigmesh\Node;
use Valgorithms\Rigmesh\PersistentNodeState;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\ViewerWebBridge;

final class DoctorIntegrationTest extends TestCase
{
    public function testDoctorFactoryCreatesNineCanonicalChecks(): void
    {
        $stateDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-doc-fac-' . bin2hex(random_bytes(4));
        mkdir($stateDir, 0700, true);
        try {
            $state = new PersistentNodeState($stateDir);
            $runner = DoctorFactory::createRunner(
                repoRoot: dirname(__DIR__),
                state: $state,
                osEnv: OsEnvironment::LinuxNative,
            );

            self::assertSame([
                'toolchains',
                'stale_locks',
                'vendor_mirrors',
                'native_binaries',
                'port_bindings',
                'firewall_rules',
                'state_integrity',
                'audit_chain',
                'git_hygiene',
            ], $runner->checkIds());
        } finally {
            $this->rmDir($stateDir);
        }
    }

    public function testCliEarlyDispatchFreshAndCorruptStateAndFlagValidation(): void
    {
        $bin = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'bin' . DIRECTORY_SEPARATOR . 'rigmesh';
        $freshDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-doc-fresh-' . bin2hex(random_bytes(4));
        $corruptDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-doc-corrupt-' . bin2hex(random_bytes(4));
        mkdir($freshDir, 0700, true);
        mkdir($corruptDir, 0700, true);
        file_put_contents($corruptDir . DIRECTORY_SEPARATOR . 'identity.json', '{not valid json');

        try {
            // Help exits 0 and documents doctor flags.
            $help = $this->runCli([PHP_BINARY, $bin, 'doctor', '--help']);
            self::assertSame(0, $help['exit']);
            self::assertStringContainsString('--fix=<id,...>', $help['stdout']);
            self::assertStringContainsString('--allow-elevated', $help['stdout']);
            self::assertStringContainsString('--only=<id,...>', $help['stdout']);

            // Fresh state dir: read-only doctor must NOT create identity.json.
            $fresh = $this->runCli([PHP_BINARY, $bin, '--state-dir', $freshDir, 'doctor', '--only=state_integrity']);
            self::assertSame(0, $fresh['exit'], $fresh['stderr'] . $fresh['stdout']);
            $freshJson = json_decode($fresh['stdout'], true);
            self::assertSame('rigmesh.doctor.report.v1', $freshJson['schema'] ?? null);
            self::assertTrue($freshJson['healthy'] ?? false);
            self::assertFileDoesNotExist($freshDir . DIRECTORY_SEPARATOR . 'identity.json');

            // Corrupt identity.json: doctor must NOT crash during bootstrap; reports state_integrity fail and exits 1.
            $corrupt = $this->runCli([PHP_BINARY, $bin, '--state-dir', $corruptDir, 'doctor', '--only=state_integrity']);
            self::assertSame(1, $corrupt['exit']);
            $corruptJson = json_decode($corrupt['stdout'], true);
            self::assertSame('rigmesh.doctor.report.v1', $corruptJson['schema'] ?? null);
            self::assertFalse($corruptJson['healthy'] ?? true);
            self::assertSame('fail', $corruptJson['checks'][0]['severity'] ?? null);

            // Empty --fix=, empty --only=, conflicting --only + --fix=<ids>, and unknown ID all fail closed (exit 1).
            foreach ([
                [PHP_BINARY, $bin, '--state-dir', $freshDir, 'doctor', '--fix='],
                [PHP_BINARY, $bin, '--state-dir', $freshDir, 'doctor', '--only='],
                [PHP_BINARY, $bin, '--state-dir', $freshDir, 'doctor', '--only=state_integrity', '--fix=stale_locks'],
                [PHP_BINARY, $bin, '--state-dir', $freshDir, 'doctor', '--only=no_such_check'],
            ] as $badCmd) {
                $bad = $this->runCli($badCmd);
                self::assertSame(1, $bad['exit'], 'Expected exit 1 for: ' . implode(' ', $badCmd));
            }
        } finally {
            $this->rmDir($freshDir);
            $this->rmDir($corruptDir);
        }
    }

    public function testNodeDoctorBackwardsCompatibilityAndDoctorRunnerDelegation(): void
    {
        $envDoctor = new EnvDoctor([
            new PhpToolchainProvider(
                policy: new PhpVersionPolicy('8.6.1'),
                versionOverride: '8.6.1',
                loadedExtensionsOverride: ['curl', 'mbstring', 'openssl', 'sockets', 'sodium', 'zip'],
            ),
        ], OsEnvironment::LinuxNative, Provenance::Simulated);

        $legacyNode = new Node(
            doctor: $envDoctor,
            hardware: new HardwareRegistry([new PhpCpuBackend(OsEnvironment::LinuxNative, Provenance::Simulated)]),
            osEnv: OsEnvironment::LinuxNative,
            provenance: Provenance::Simulated,
        );
        $legacy = $legacyNode->doctorReport();
        self::assertSame('rigmesh.env.doctor.v1', $legacy['schema'] ?? null);

        $this->expectException(RuntimeException::class);
        $legacyNode->doctorFix();
    }

    public function testNodeDoctorWithRunnerReturnsV1AndRunsFix(): void
    {
        $envDoctor = new EnvDoctor([
            new PhpToolchainProvider(
                policy: new PhpVersionPolicy('8.6.1'),
                versionOverride: '8.6.1',
                loadedExtensionsOverride: ['curl', 'mbstring', 'openssl', 'sockets', 'sodium', 'zip'],
            ),
        ], OsEnvironment::LinuxNative, Provenance::Simulated);

        $check = new class implements DiagnosticCheckInterface {
            public function id(): string { return 'unit_check'; }
            public function title(): string { return 'Unit Check'; }
            public function fixRiskTier(): FixRiskTier { return FixRiskTier::Safe; }
            public function diagnose(): CheckResult {
                return new CheckResult('unit_check', 'Unit Check', CheckSeverity::Warn, 'warn', FixRiskTier::Safe, true);
            }
            public function fix(bool $dryRun = false, bool $allowElevated = false): FixResult {
                return new FixResult('unit_check', true, !$dryRun, $dryRun, FixRiskTier::Safe, $allowElevated ? 'elevated' : 'safe');
            }
        };
        $node = new Node(
            doctor: $envDoctor,
            hardware: new HardwareRegistry([new PhpCpuBackend(OsEnvironment::LinuxNative, Provenance::Simulated)]),
            osEnv: OsEnvironment::LinuxNative,
            provenance: Provenance::Simulated,
            doctorRunner: new DoctorRunner([$check], OsEnvironment::LinuxNative),
        );

        $report = $node->doctorReport();
        self::assertSame('rigmesh.doctor.report.v1', $report['schema']);
        $fix = $node->doctorFix(['unit_check'], dryRun: true, allowElevated: false);
        self::assertSame('rigmesh.doctor.fix.v1', $fix['schema']);
        self::assertTrue($fix['dry_run']);
    }

    public function testDesktopAppBridgeDoctorActionsEnforceSafeOnlyAndReentrancy(): void
    {
        $stateDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-doc-ws-' . bin2hex(random_bytes(4));
        mkdir($stateDir, 0700, true);
        $loop = new StreamSelectLoop();
        $state = new PersistentNodeState($stateDir);
        $identity = DeviceIdentity::generate();
        $trustStore = new TrustStore();
        $viewer = new ViewerWebBridge($identity, $trustStore, $state, $loop, OsEnvironment::LinuxNative);

        $capturedAllowElevated = null;
        $runCount = 0;

        $bridge = new DesktopAppBridge(
            identity: $identity,
            trustStore: $trustStore,
            state: $state,
            viewer: $viewer,
            loop: $loop,
            callbacks: [
                'doctor_run' => static function (?array $onlyIds) use (&$runCount): array {
                    $runCount++;
                    return [
                        'ok' => true,
                        'schema' => 'rigmesh.doctor.report.v1',
                        'healthy' => true,
                        'checks' => [],
                        'summary' => ['total' => 0, 'ok' => 0, 'warn' => 0, 'fail' => 0, 'fixable_safe' => 0, 'fixable_elevated' => 0, 'manual_actions' => 0],
                        'only_received' => $onlyIds,
                    ];
                },
                'doctor_fix' => static function (?array $checkIds, bool $dryRun, bool $allowElevated) use (&$capturedAllowElevated): array {
                    $capturedAllowElevated = $allowElevated;
                    return [
                        'ok' => true,
                        'schema' => 'rigmesh.doctor.fix.v1',
                        'dry_run' => $dryRun,
                        'allow_elevated' => $allowElevated,
                        'fixes' => [],
                        'summary' => ['requested' => 0, 'attempted' => 0, 'applied' => 0, 'verified_fixed' => 0, 'skipped' => 0, 'failed' => 0],
                        'post_report' => ['healthy' => true, 'checks' => [], 'summary' => []],
                    ];
                },
            ],
            sessionToken: 'doctor-ws-token-123',
        );

        $info = $bridge->start(0);
        $received = [];
        $recvBuf = '';

        try {
            $connector = new Connector(['dns' => false, 'timeout' => 2.0], $loop);
            $connector->connect("127.0.0.1:{$info['port']}")->then(static function (ConnectionInterface $conn) use ($info, $loop, &$received, &$recvBuf): void {
                $key = base64_encode(random_bytes(16));
                $upgraded = false;
                $conn->on('data', static function (string $chunk) use ($conn, $loop, &$upgraded, &$received, &$recvBuf): void {
                    $recvBuf .= $chunk;
                    if (!$upgraded) {
                        $pos = strpos($recvBuf, "\r\n\r\n");
                        if ($pos === false) {
                            return;
                        }
                        $recvBuf = substr($recvBuf, $pos + 4);
                        $upgraded = true;
                        // Trigger invalid arg, doctor_run, and an overlapping doctor_fix (blocked by re-entrancy guard).
                        $conn->write(self::encodeClientWsText(json_encode(['type' => 'doctor_run', 'only' => 'bad'])));
                        $conn->write(self::encodeClientWsText(json_encode(['type' => 'doctor_run', 'only' => ['state_integrity']])));
                        $conn->write(self::encodeClientWsText(json_encode(['type' => 'doctor_fix', 'allow_elevated' => true])));
                    }
                    foreach (self::decodeServerWsTextFrames($recvBuf) as $jsonStr) {
                        $msg = json_decode($jsonStr, true);
                        if (!is_array($msg)) {
                            continue;
                        }
                        $type = $msg['type'] ?? '';
                        if (in_array($type, ['doctor_result', 'doctor_fix_result'], true)) {
                            $received[] = $msg;
                            if (count($received) === 3) {
                                // After first run finishes and finally resets $doctorBusy, send doctor_fix with allow_elevated: true.
                                $conn->write(self::encodeClientWsText(json_encode(['type' => 'doctor_fix', 'allow_elevated' => true, 'dry_run' => true])));
                            } elseif (count($received) === 4) {
                                $conn->close();
                                $loop->stop();
                            }
                        }
                    }
                });
                $conn->write(
                    "GET /ws?token={$info['token']} HTTP/1.1\r\n"
                    . "Host: 127.0.0.1:{$info['port']}\r\n"
                    . "Upgrade: websocket\r\n"
                    . "Connection: Upgrade\r\n"
                    . "Sec-WebSocket-Key: {$key}\r\n"
                    . "Sec-WebSocket-Version: 13\r\n\r\n"
                );
            });
            $loop->addTimer(3.0, static fn () => $loop->stop());
            $loop->run();

            self::assertCount(4, $received);
            self::assertFalse($received[0]['ok']); // invalid only arg
            self::assertFalse($received[1]['ok']); // overlapping doctor_fix blocked by $doctorBusy
            self::assertStringContainsString('already running', strtolower((string) ($received[1]['error'] ?? '')));
            self::assertTrue($received[2]['ok']); // doctor_run completed
            self::assertSame(['state_integrity'], $received[2]['only_received'] ?? null);
            self::assertTrue($received[3]['ok']); // doctor_fix ran after guard reset
            self::assertFalse($capturedAllowElevated); // hardcoded false!
            self::assertSame(1, $runCount);
        } finally {
            $bridge->close();
            $this->rmDir($stateDir);
        }
    }

    public function testDesktopUiDoctorCardEscapesAndHasNoInlineOnclick(): void
    {
        $html = (string) file_get_contents(dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'DesktopUi.html');
        self::assertStringContainsString('System Diagnostics (Doctor)', $html);
        self::assertStringContainsString('id="doctorRunBtn"', $html);
        self::assertStringContainsString('id="doctorFixSafeBtn"', $html);
        self::assertStringContainsString('id="doctorDryRunBtn"', $html);
        self::assertStringContainsString('data-doctor-fix="${esc(c.id)}"', $html);
        self::assertStringContainsString('data-doctor-copy="${esc(c.suggested_command)}"', $html);
        self::assertStringContainsString('doctorLastFixWasPartial', $html);
        self::assertStringContainsString('Disconnected — retry after reconnect.', $html);
        self::assertDoesNotMatchRegularExpression('/\bonclick\s*=/i', $html);
    }

    public function testNativeBinaryTargetsForIdsFiltersStrictly(): void
    {
        $updater = new \Valgorithms\Rigmesh\NativeBinaryUpdater(
            new \Valgorithms\Rigmesh\Env\Updater\AutoUpdater(new \Valgorithms\Rigmesh\Env\Updater\GitHubReleaseFetcher()),
            dirname(__DIR__),
            OsEnvironment::Windows,
        );
        $onlyHid = $updater->targetsForIds(['rigmesh_hid_bridge']);
        self::assertCount(1, $onlyHid);
        self::assertSame('hid_bridge', $onlyHid[0]['id']);

        $none = $updater->targetsForIds(['nonexistent_binary']);
        self::assertSame([], $none);
    }

    /**
     * @param list<string> $cmd
     * @return array{exit: int, stdout: string, stderr: string}
     */
    private function runCli(array $cmd): array
    {
        $pipes = [];
        $proc = proc_open(
            $cmd,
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
    }

    private static function encodeClientWsText(string $payload): string
    {
        $mask = random_bytes(4);
        $len = strlen($payload);
        $hdr = "\x81";
        if ($len < 126) {
            $hdr .= chr(0x80 | $len);
        } else {
            $hdr .= chr(0x80 | 126) . pack('n', $len);
        }
        $masked = '';
        for ($i = 0; $i < $len; $i++) {
            $masked .= $payload[$i] ^ $mask[$i & 3];
        }

        return $hdr . $mask . $masked;
    }

    /**
     * @return list<string>
     */
    private static function decodeServerWsTextFrames(string &$buf): array
    {
        $out = [];
        while (strlen($buf) >= 2) {
            $b0 = ord($buf[0]);
            $b1 = ord($buf[1]);
            $len = $b1 & 0x7F;
            $offset = 2;
            if ($len === 126) {
                if (strlen($buf) < 4) {
                    break;
                }
                $len = unpack('n', substr($buf, 2, 2))[1];
                $offset = 4;
            } elseif ($len === 127) {
                if (strlen($buf) < 10) {
                    break;
                }
                $len = unpack('J', substr($buf, 2, 8))[1];
                $offset = 10;
            }
            if (strlen($buf) < $offset + $len) {
                break;
            }
            $payload = substr($buf, $offset, $len);
            $buf = substr($buf, $offset + $len);
            if (($b0 & 0x0F) === 0x01) {
                $out[] = $payload;
            }
        }

        return $out;
    }

    private function rmDir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        $it = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::CHILD_FIRST,
        );
        foreach ($it as $item) {
            $path = $item->getPathname();
            if ($item->isDir() && !$item->isLink()) {
                @rmdir($path);
            } else {
                @unlink($path);
            }
        }
        @rmdir($dir);
    }
}
