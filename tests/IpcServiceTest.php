<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use RuntimeException;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Framing\FrameCodec;
use Valgorithms\Rigmesh\Service\IpcService;

final class IpcServiceTest extends TestCase
{
    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-ipc-svc-' . bin2hex(random_bytes(6));
    }

    protected function tearDown(): void
    {
        foreach (['ipc.json', 'ipc-token'] as $file) {
            @unlink($this->dir . DIRECTORY_SEPARATOR . $file);
        }
        @rmdir($this->dir);
    }

    public function testRejectsNonLoopbackListenAddresses(): void
    {
        $node = IpcOpsTest::makeNode(new StreamSelectLoop());
        foreach (['0.0.0.0:0', 'localhost:0', '[::1]:0', '127.0.0.1:99999', '127.0.0.1'] as $bad) {
            try {
                new IpcService($node, $this->dir, $bad);
                self::fail("Expected listen address to be rejected: {$bad}");
            } catch (InvalidArgumentException) {
                self::addToAssertionCount(1);
            }
        }
        self::assertDirectoryDoesNotExist($this->dir);
    }

    public function testRefusesWhenAnotherLiveServiceHoldsTheFolder(): void
    {
        $loop = new StreamSelectLoop();
        $first = IpcOpsTest::makeNode($loop);
        $info = (new IpcService($first, $this->dir))->start();
        $tokenBefore = file_get_contents($this->dir . DIRECTORY_SEPARATOR . 'ipc-token');

        $second = IpcOpsTest::makeNode($loop);
        try {
            (new IpcService($second, $this->dir))->start();
            self::fail('Expected second service to refuse a live state folder.');
        } catch (RuntimeException $e) {
            self::assertSame('a node is already serving this state folder', $e->getMessage());
        }
        self::assertNull($second->ipcAddress());
        self::assertSame($info, IpcService::readInfo($this->dir));
        self::assertSame($tokenBefore, file_get_contents($this->dir . DIRECTORY_SEPARATOR . 'ipc-token'));

        $first->stop();
        self::assertFileDoesNotExist($this->dir . DIRECTORY_SEPARATOR . 'ipc.json');
        self::assertFileDoesNotExist($this->dir . DIRECTORY_SEPARATOR . 'ipc-token');
    }

    public function testReplacesStaleInfoFile(): void
    {
        $probe = stream_socket_server('tcp://127.0.0.1:0');
        self::assertIsResource($probe);
        $deadPort = (int) parse_url('tcp://' . stream_socket_get_name($probe, false), PHP_URL_PORT);
        fclose($probe);

        mkdir($this->dir, 0700, true);
        file_put_contents($this->dir . DIRECTORY_SEPARATOR . 'ipc.json', json_encode([
            'schema' => 'rigmesh.ipc.v1',
            'host' => '127.0.0.1',
            'port' => $deadPort,
            'pid' => getmypid(),
            'php_version' => PHP_VERSION,
            'started_unix' => time() - 3600,
            'token_file' => 'ipc-token',
        ]) . "\n");
        file_put_contents($this->dir . DIRECTORY_SEPARATOR . 'ipc-token', 'stale');

        $node = IpcOpsTest::makeNode(new StreamSelectLoop());
        $info = (new IpcService($node, $this->dir))->start();

        self::assertNotSame($deadPort, $info['port']);
        self::assertSame($info, IpcService::readInfo($this->dir));
        self::assertNotSame('stale', file_get_contents($this->dir . DIRECTORY_SEPARATOR . 'ipc-token'));

        $node->stop();
    }

    public function testReadInfoRejectsInvalidFiles(): void
    {
        mkdir($this->dir, 0700, true);
        $path = $this->dir . DIRECTORY_SEPARATOR . 'ipc.json';
        self::assertNull(IpcService::readInfo($this->dir));

        $valid = ['schema' => 'rigmesh.ipc.v1', 'host' => '127.0.0.1', 'port' => 4000, 'pid' => 10, 'php_version' => '8.6.1', 'started_unix' => 1, 'token_file' => 'ipc-token'];
        file_put_contents($path, json_encode($valid));
        self::assertSame($valid, IpcService::readInfo($this->dir));

        foreach ([
            ['schema' => 'other'],
            ['host' => 'localhost'],
            ['port' => 0],
            ['port' => '4000'],
            ['pid' => 0],
            ['token_file' => '../ipc-token'],
        ] as $override) {
            file_put_contents($path, json_encode([...$valid, ...$override]));
            self::assertNull(IpcService::readInfo($this->dir), json_encode($override));
        }
        file_put_contents($path, 'not json');
        self::assertNull(IpcService::readInfo($this->dir));
    }

    public function testServeWithIpcStatePublishesInfoAndExitsOnShutdownOp(): void
    {
        $root = dirname(__DIR__);
        $proc = proc_open(
            [PHP_BINARY, $root . DIRECTORY_SEPARATOR . 'bin' . DIRECTORY_SEPARATOR . 'rigmesh', '--state-dir', $this->dir . '-state', 'serve', '--listen', '127.0.0.1:0', '--no-udp', '--no-discovery', '--ipc-state', $this->dir],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
            $root,
            null,
            ['bypass_shell' => true],
        );
        self::assertIsResource($proc);
        fclose($pipes[0]);

        try {
            $line = (string) fgets($pipes[1]);
            $printed = json_decode($line, true);
            if (!is_array($printed) || !is_array($printed['ipc'] ?? null)) {
                proc_terminate($proc);
                self::fail('serve --ipc-state must print ipc discovery info: ' . $line . stream_get_contents($pipes[2]));
            }
            $ipc = $printed['ipc'];
            self::assertSame('rigmesh.ipc.v1', $ipc['schema']);
            self::assertSame($ipc, IpcService::readInfo($this->dir));

            $token = (string) file_get_contents($this->dir . DIRECTORY_SEPARATOR . 'ipc-token');
            self::assertStringNotContainsString($token, $line);

            $status = self::blockingRequest($ipc['port'], new Frame(['op' => 'status', 'token' => $token]));
            self::assertTrue($status->header['ok']);
            self::assertIsArray($status->header['host_metrics'] ?? null);
            self::assertSame('rigmesh.host.metrics.v1', $status->header['host_metrics']['schema'] ?? null);
            $ack = self::blockingRequest($ipc['port'], new Frame(['op' => 'shutdown', 'token' => $token]));
            self::assertTrue($ack->header['stopping']);

            $deadline = microtime(true) + 10.0;
            do {
                $st = proc_get_status($proc);
                if (!$st['running']) {
                    break;
                }
                usleep(50_000);
            } while (microtime(true) < $deadline);
            self::assertFalse($st['running'], 'serve must exit after the shutdown op.');
            self::assertSame(0, $st['exitcode']);
            self::assertFileDoesNotExist($this->dir . DIRECTORY_SEPARATOR . 'ipc.json');
            self::assertFileDoesNotExist($this->dir . DIRECTORY_SEPARATOR . 'ipc-token');
        } finally {
            fclose($pipes[1]);
            fclose($pipes[2]);
            if (proc_get_status($proc)['running']) {
                proc_terminate($proc);
            }
            proc_close($proc);
            $stateDir = $this->dir . '-state';
            if (is_dir($stateDir)) {
                foreach (glob($stateDir . DIRECTORY_SEPARATOR . '*') ?: [] as $f) {
                    @unlink($f);
                }
                @rmdir($stateDir);
            }
        }
    }

    private static function blockingRequest(int $port, Frame $frame): Frame
    {
        $codec = new FrameCodec();
        $sock = stream_socket_client("tcp://127.0.0.1:{$port}", $errno, $errstr, 3.0);
        self::assertIsResource($sock, $errstr);
        stream_set_timeout($sock, 5);
        fwrite($sock, $codec->encode($frame));
        $buf = '';
        while (!feof($sock)) {
            $chunk = fread($sock, 65536);
            if ($chunk === false || $chunk === '') {
                if (stream_get_meta_data($sock)['timed_out']) {
                    break;
                }
                continue;
            }
            $buf .= $chunk;
            $frames = $codec->drain($buf);
            if ($frames !== []) {
                fclose($sock);

                return $frames[0];
            }
        }
        fclose($sock);
        self::fail('No IPC reply received.');
    }
}
