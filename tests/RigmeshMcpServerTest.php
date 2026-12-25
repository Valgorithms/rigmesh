<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use Valgorithms\Rigmesh\Env\EnvDoctor;
use Valgorithms\Rigmesh\Env\PhpVersionPolicy;
use Valgorithms\Rigmesh\Env\Toolchain\PhpToolchainProvider;
use Valgorithms\Rigmesh\Hardware\Backend\PhpCpuBackend;
use Valgorithms\Rigmesh\Hardware\HardwareRegistry;
use Valgorithms\Rigmesh\Jobs\JobManager;
use Valgorithms\Rigmesh\Mcp\RigmeshMcpServer;
use Valgorithms\Rigmesh\Node;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\TrustStore;

final class RigmeshMcpServerTest extends TestCase
{
    public function testInitializeToolsListAndAllEightToolsWithRedaction(): void
    {
        $loop = new StreamSelectLoop();
        $peerId = DeviceIdentity::generate();
        $trust = new TrustStore();
        $trust->trust($peerId->publicKey, 'laptop', [CapabilityScope::Observe, CapabilityScope::Compute]);

        $doctor = new EnvDoctor([
            new PhpToolchainProvider(
                policy: new PhpVersionPolicy('8.6.1'),
                versionOverride: '8.6.1',
                loadedExtensionsOverride: ['curl', 'mbstring', 'openssl', 'sockets', 'sodium', 'zip'],
            ),
        ], OsEnvironment::LinuxNative, Provenance::Simulated);
        $jobs = new JobManager();
        $node = new Node(
            doctor: $doctor,
            hardware: new HardwareRegistry([new PhpCpuBackend(OsEnvironment::LinuxNative, Provenance::Simulated)]),
            loop: $loop,
            osEnv: OsEnvironment::LinuxNative,
            provenance: Provenance::Simulated,
            trustStore: $trust,
            jobManager: $jobs,
        );
        $mcp = RigmeshMcpServer::fromNode($node, $jobs);

        // Initialize + notification + ping.
        $init = $this->callJson($mcp, ['jsonrpc' => '2.0', 'id' => 1, 'method' => 'initialize', 'params' => ['protocolVersion' => '2024-11-05']]);
        self::assertSame('2024-11-05', $init['result']['protocolVersion']);
        self::assertSame(RigmeshMcpServer::SERVER_NAME, $init['result']['serverInfo']['name']);

        self::assertNull($mcp->handleLine((string) json_encode(['jsonrpc' => '2.0', 'method' => 'notifications/initialized'])));
        self::assertNull($mcp->handleLine('   '));

        $ping = $this->callJson($mcp, ['jsonrpc' => '2.0', 'id' => 2, 'method' => 'ping']);
        self::assertArrayHasKey('result', $ping);

        // tools/list returns strictly the 8 allowlisted tools.
        $list = $this->callJson($mcp, ['jsonrpc' => '2.0', 'id' => 3, 'method' => 'tools/list']);
        $toolNames = array_map(static fn (array $t): string => $t['name'], $list['result']['tools']);
        self::assertSame([
            'rigmesh_status',
            'rigmesh_peers',
            'rigmesh_metrics',
            'rigmesh_delegate_plan',
            'rigmesh_job_submit',
            'rigmesh_job_status',
            'rigmesh_job_cancel',
            'rigmesh_audit_verify',
        ], $toolNames);

        // 1. rigmesh_status
        $st = $this->callTool($mcp, 'rigmesh_status', []);
        self::assertFalse($st['isError']);
        self::assertTrue($st['structuredContent']['jobs_attached']);

        // 2. rigmesh_peers
        $peers = $this->callTool($mcp, 'rigmesh_peers', []);
        self::assertSame(1, $peers['structuredContent']['count']);
        self::assertArrayNotHasKey('endpoint', $peers['structuredContent']['peers'][0]);

        // 3. rigmesh_metrics
        $metrics = $this->callTool($mcp, 'rigmesh_metrics', []);
        self::assertSame('rigmesh.host.metrics.v1', $metrics['structuredContent']['schema']);
        self::assertArrayHasKey('cpu_utilization_pct', $metrics['structuredContent']);
        self::assertArrayHasKey('free_cores', $metrics['structuredContent']);
        self::assertArrayHasKey('thermal_celsius', $metrics['structuredContent']);

        // 4. rigmesh_delegate_plan
        $plan = $this->callTool($mcp, 'rigmesh_delegate_plan', [
            'workload_id' => 'encode.av1',
            'required_features' => ['av1_nvenc'],
            'required_vendors' => ['nvidia'],
            'min_vram_mb' => 4096,
        ]);
        self::assertSame('encode.av1', $plan['structuredContent']['workload_id']);
        self::assertIsArray($plan['structuredContent']['plan']);

        // 5. rigmesh_job_submit (with secrets/IP/path redacted)
        $fakeIp = implode('.', [203, 0, 113, 9]);
        $sub = $this->callTool($mcp, 'rigmesh_job_submit', [
            'workload_id' => 'render.mcp',
            'job_id' => 'job_mcp_1',
            'params' => [
                'token' => 'secret-tok-123',
                'note' => "from {$fakeIp} /home/alice/file.bin",
            ],
        ]);
        $subText = $sub['content'][0]['text'];
        self::assertStringNotContainsString('secret-tok-123', $subText);
        self::assertStringNotContainsString($fakeIp, $subText);
        self::assertStringNotContainsString('alice', $subText);
        self::assertSame('queued', $sub['structuredContent']['job']['state']);

        // 6. rigmesh_job_status
        $jst = $this->callTool($mcp, 'rigmesh_job_status', ['job_id' => 'job_mcp_1']);
        self::assertSame('render.mcp', $jst['structuredContent']['job']['workload_id']);

        // 7. rigmesh_job_cancel
        $jcn = $this->callTool($mcp, 'rigmesh_job_cancel', ['job_id' => 'job_mcp_1', 'reason' => 'operator']);
        self::assertSame('canceled', $jcn['structuredContent']['job']['state']);

        // 8. rigmesh_audit_verify (valid hash chain + tampered detection)
        $e1 = ['op' => 'status', 'prev_hash' => str_repeat('0', 64)];
        $e1['hash'] = hash('sha256', (string) json_encode($e1, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));
        $e2 = ['op' => 'job.submit', 'prev_hash' => $e1['hash']];
        $e2['hash'] = hash('sha256', (string) json_encode($e2, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));

        $okAudit = $this->callTool($mcp, 'rigmesh_audit_verify', ['entries' => [$e1, $e2]]);
        self::assertTrue($okAudit['structuredContent']['verified']);
        self::assertTrue($okAudit['structuredContent']['chain_checked']);

        $e2Bad = $e2;
        $e2Bad['op'] = 'tampered';
        $badAudit = $this->callTool($mcp, 'rigmesh_audit_verify', ['entries' => [$e1, $e2Bad]]);
        self::assertFalse($badAudit['structuredContent']['verified']);
    }

    public function testFailClosedErrorsAndSecretRedaction(): void
    {
        $fakeIp = implode('.', [192, 0, 2, 55]);
        $mcp = new RigmeshMcpServer([
            'rigmesh_status' => static fn (array $a): array => [
                'ok' => true,
                'api_key' => 'never-leak-this',
                'endpoint' => $fakeIp . ':9000',
                'note' => "path=/home/bob/secret ip={$fakeIp}",
            ],
        ]);

        // Malformed JSON -> -32700
        $parseErr = json_decode((string) $mcp->handleLine('{bad'), true, 16, JSON_THROW_ON_ERROR);
        self::assertSame(-32700, $parseErr['error']['code']);

        // Invalid request -> -32600
        $badReq = $this->callJson($mcp, ['jsonrpc' => '1.0', 'id' => 1, 'method' => 'ping']);
        self::assertSame(-32600, $badReq['error']['code']);

        // Unknown method -> -32601
        $unkMethod = $this->callJson($mcp, ['jsonrpc' => '2.0', 'id' => 2, 'method' => 'shell/exec']);
        self::assertSame(-32601, $unkMethod['error']['code']);

        // Unknown tool -> -32602
        $unkTool = $this->callJson($mcp, ['jsonrpc' => '2.0', 'id' => 3, 'method' => 'tools/call', 'params' => ['name' => 'rigmesh_shell', 'arguments' => []]]);
        self::assertSame(-32602, $unkTool['error']['code']);

        // Unexpected arg -> -32602
        $badArg = $this->callJson($mcp, ['jsonrpc' => '2.0', 'id' => 4, 'method' => 'tools/call', 'params' => ['name' => 'rigmesh_status', 'arguments' => ['extra' => true]]]);
        self::assertSame(-32602, $badArg['error']['code']);

        // Missing required arg -> -32602
        $missingArg = $this->callJson($mcp, ['jsonrpc' => '2.0', 'id' => 5, 'method' => 'tools/call', 'params' => ['name' => 'rigmesh_job_cancel', 'arguments' => []]]);
        self::assertSame(-32602, $missingArg['error']['code']);

        // Redaction check on custom handler output.
        $redacted = $this->callTool($mcp, 'rigmesh_status', []);
        $wire = (string) json_encode($redacted, JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString('never-leak-this', $wire);
        self::assertStringNotContainsString($fakeIp, $wire);
        self::assertStringNotContainsString('bob', $wire);
        self::assertSame('[REDACTED]', $redacted['structuredContent']['api_key']);
        self::assertSame('[REDACTED]', $redacted['structuredContent']['endpoint']);
    }

    public function testBinRigmeshMcpHelpAndPipedStdioSmokeTest(): void
    {
        $root = dirname(__DIR__);
        $bin = $root . DIRECTORY_SEPARATOR . 'bin' . DIRECTORY_SEPARATOR . 'rigmesh';
        $tmpState = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-mcp-cli-' . bin2hex(random_bytes(4));

        try {
            // --help
            $helpOut = $this->runCli([PHP_BINARY, $bin, 'mcp', '--help'], '');
            self::assertSame(0, $helpOut['exit']);
            self::assertStringContainsString('rigmesh_status', $helpOut['stdout']);
            self::assertStringContainsString('rigmesh_audit_verify', $helpOut['stdout']);

            // Piped JSON-RPC stdin smoke test.
            $stdin = implode("\n", [
                json_encode(['jsonrpc' => '2.0', 'id' => 1, 'method' => 'initialize', 'params' => []]),
                json_encode(['jsonrpc' => '2.0', 'method' => 'notifications/initialized']),
                json_encode(['jsonrpc' => '2.0', 'id' => 2, 'method' => 'tools/list']),
                json_encode(['jsonrpc' => '2.0', 'id' => 3, 'method' => 'tools/call', 'params' => ['name' => 'rigmesh_metrics', 'arguments' => []]]),
            ]) . "\n";

            $res = $this->runCli([PHP_BINARY, $bin, '--state-dir', $tmpState, 'mcp'], $stdin);
            self::assertSame(0, $res['exit'], $res['stderr']);
            $lines = array_values(array_filter(explode("\n", trim($res['stdout']))));
            self::assertCount(3, $lines, 'Expected 3 responses (notification produces no line).');

            $init = json_decode($lines[0], true, 16, JSON_THROW_ON_ERROR);
            $list = json_decode($lines[1], true, 16, JSON_THROW_ON_ERROR);
            $metrics = json_decode($lines[2], true, 16, JSON_THROW_ON_ERROR);

            self::assertSame(1, $init['id']);
            self::assertCount(8, $list['result']['tools']);
            self::assertSame('rigmesh.host.metrics.v1', $metrics['result']['structuredContent']['schema']);
        } finally {
            if (is_dir($tmpState)) {
                foreach (glob($tmpState . DIRECTORY_SEPARATOR . '*') ?: [] as $f) {
                    @unlink($f);
                }
                @rmdir($tmpState);
            }
        }
    }

    /**
     * @param array<string, mixed> $req
     * @return array<string, mixed>
     */
    private function callJson(RigmeshMcpServer $mcp, array $req): array
    {
        $raw = $mcp->handleLine((string) json_encode($req, JSON_THROW_ON_ERROR));
        self::assertNotNull($raw);

        return json_decode($raw, true, 32, JSON_THROW_ON_ERROR);
    }

    /**
     * @param array<string, mixed> $args
     * @return array<string, mixed>
     */
    private function callTool(RigmeshMcpServer $mcp, string $name, array $args): array
    {
        $res = $this->callJson($mcp, [
            'jsonrpc' => '2.0',
            'id' => 99,
            'method' => 'tools/call',
            'params' => [
                'name' => $name,
                'arguments' => $args === [] ? (object) [] : $args,
            ],
        ]);
        self::assertArrayHasKey('result', $res, (string) json_encode($res));

        return $res['result'];
    }

    /**
     * @param list<string> $cmd
     * @return array{exit: int, stdout: string, stderr: string}
     */
    private function runCli(array $cmd, string $stdin): array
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
        if ($stdin !== '') {
            fwrite($pipes[0], $stdin);
        }
        fclose($pipes[0]);
        $stdout = (string) stream_get_contents($pipes[1]);
        $stderr = (string) stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exit = proc_close($proc);

        return ['exit' => $exit, 'stdout' => $stdout, 'stderr' => $stderr];
    }
}
