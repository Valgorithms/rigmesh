<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Service;

use InvalidArgumentException;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Node;

/**
 * Runs a Node's local RM01 IPC server for a state folder and publishes how to reach it.
 *
 * start() writes two files into the state folder:
 *   - `ipc-token`: the random auth token (owner-only permissions where the OS supports them)
 *   - `ipc.json`: `rigmesh.ipc.v1` discovery info (host, port, pid, ...); never contains the token
 * Both are removed when the Node stops. The listener is always loopback (127.0.0.1) only.
 */
final class IpcService
{
    public const string SCHEMA = 'rigmesh.ipc.v1';
    public const string INFO_FILE = 'ipc.json';
    public const string TOKEN_FILE = 'ipc-token';
    private const string LOOPBACK = '127.0.0.1';

    private bool $started = false;

    public function __construct(
        private readonly Node $node,
        private readonly string $stateDir,
        private readonly string $listen = '127.0.0.1:0',
    ) {
        if ($stateDir === '') {
            throw new InvalidArgumentException('IPC state folder must not be empty.');
        }
        self::parseListen($listen);
    }

    /**
     * Start the IPC server and publish `ipc.json` + `ipc-token`.
     *
     * @param (callable(string, string): (string|\Valgorithms\Rigmesh\Protocol\Framing\Frame|\React\Promise\PromiseInterface<string|\Valgorithms\Rigmesh\Protocol\Framing\Frame>))|null $runHandler passed to Node::startLocalIpcServer()
     * @return array{schema: string, host: string, port: int, pid: int, php_version: string, started_unix: int, token_file: string}
     */
    public function start(?callable $runHandler = null): array
    {
        if ($this->started) {
            throw new RuntimeException('IPC service already started.');
        }

        $this->ensureStateDir();

        $existing = self::readInfo($this->stateDir);
        if ($existing !== null && self::processAlive($existing['pid']) && self::portAcceptsConnection($existing['port'])) {
            throw new RuntimeException('a node is already serving this state folder');
        }

        $tokenPath = $this->path(self::TOKEN_FILE);
        $infoPath = $this->path(self::INFO_FILE);

        $token = bin2hex(random_bytes(32));
        // On Windows there is no chmod-based owner-only mode; the token relies on the state folder living
        // under the user's profile (for example %LOCALAPPDATA%), whose ACL already restricts it to that user.
        self::writeAtomic($tokenPath, $token, 0600);

        try {
            $address = $this->node->startLocalIpcServer($token, $this->listen, $runHandler);
        } catch (Throwable $e) {
            @unlink($tokenPath);

            throw $e;
        }

        $port = (int) parse_url($address, PHP_URL_PORT);
        $info = [
            'schema' => self::SCHEMA,
            'host' => self::LOOPBACK,
            'port' => $port,
            'pid' => (int) getmypid(),
            'php_version' => PHP_VERSION,
            'started_unix' => time(),
            'token_file' => self::TOKEN_FILE,
        ];

        try {
            self::writeAtomic($infoPath, json_encode($info, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n", 0600);
        } catch (Throwable $e) {
            $this->node->stop();
            @unlink($tokenPath);

            throw $e;
        }

        $this->node->onStop(function () use ($infoPath, $tokenPath, $port, $info): void {
            // Only remove files that still describe this service.
            $current = self::readInfo($this->stateDir);
            if ($current !== null && ($current['port'] !== $port || $current['pid'] !== $info['pid'])) {
                return;
            }
            if (is_file($infoPath)) {
                @unlink($infoPath);
            }
            if (is_file($tokenPath)) {
                @unlink($tokenPath);
            }
        });

        $this->started = true;

        return $info;
    }

    /**
     * Read and validate `<stateDir>/ipc.json`. Returns null when missing or invalid.
     *
     * @return array{schema: string, host: string, port: int, pid: int, php_version: string, started_unix: int, token_file: string}|null
     */
    public static function readInfo(string $stateDir): ?array
    {
        $path = rtrim($stateDir, '/\\') . DIRECTORY_SEPARATOR . self::INFO_FILE;
        if (!is_file($path)) {
            return null;
        }
        $raw = @file_get_contents($path);
        if ($raw === false) {
            return null;
        }
        try {
            $data = json_decode($raw, true, 8, JSON_THROW_ON_ERROR);
        } catch (Throwable) {
            return null;
        }
        if (!is_array($data)
            || ($data['schema'] ?? null) !== self::SCHEMA
            || ($data['host'] ?? null) !== self::LOOPBACK
            || !is_int($data['port'] ?? null) || $data['port'] < 1 || $data['port'] > 65535
            || !is_int($data['pid'] ?? null) || $data['pid'] < 1
            || !is_string($data['token_file'] ?? null) || $data['token_file'] !== basename($data['token_file']) || $data['token_file'] === ''
        ) {
            return null;
        }

        return [
            'schema' => $data['schema'],
            'host' => $data['host'],
            'port' => $data['port'],
            'pid' => $data['pid'],
            'php_version' => is_string($data['php_version'] ?? null) ? $data['php_version'] : '',
            'started_unix' => is_int($data['started_unix'] ?? null) ? $data['started_unix'] : 0,
            'token_file' => $data['token_file'],
        ];
    }

    /**
     * @return array{0: string, 1: int} host and port
     */
    private static function parseListen(string $listen): array
    {
        $addr = str_starts_with($listen, 'tcp://') ? substr($listen, 6) : $listen;
        $colon = strrpos($addr, ':');
        if ($colon === false) {
            throw new InvalidArgumentException('IPC listen address must be 127.0.0.1:PORT.');
        }
        $host = substr($addr, 0, $colon);
        $port = substr($addr, $colon + 1);
        if ($host !== self::LOOPBACK) {
            throw new InvalidArgumentException('IPC listen host must be exactly 127.0.0.1 (loopback only).');
        }
        if (preg_match('/^\d{1,5}$/D', $port) !== 1 || (int) $port > 65535) {
            throw new InvalidArgumentException('IPC listen port must be 0-65535.');
        }

        return [$host, (int) $port];
    }

    private function ensureStateDir(): void
    {
        if (is_dir($this->stateDir)) {
            return;
        }
        if (!@mkdir($this->stateDir, 0700, true) && !is_dir($this->stateDir)) {
            throw new RuntimeException('Cannot create IPC state folder.');
        }
        if (PHP_OS_FAMILY !== 'Windows') {
            @chmod($this->stateDir, 0700);
        }
    }

    private function path(string $file): string
    {
        return rtrim($this->stateDir, '/\\') . DIRECTORY_SEPARATOR . $file;
    }

    /**
     * Write via a temp file in the same folder and rename into place, so readers never see a partial file.
     */
    private static function writeAtomic(string $path, string $contents, int $mode): void
    {
        $tmp = $path . '.' . bin2hex(random_bytes(6)) . '.tmp';
        $posix = PHP_OS_FAMILY !== 'Windows';
        $oldUmask = $posix ? umask(0077) : null;
        try {
            if (@file_put_contents($tmp, $contents, LOCK_EX) !== strlen($contents)) {
                @unlink($tmp);

                throw new RuntimeException('Cannot write ' . basename($path) . '.');
            }
            if ($posix) {
                @chmod($tmp, $mode);
            }
            // rename() replaces an existing target on both POSIX and Windows.
            if (!@rename($tmp, $path)) {
                @unlink($tmp);

                throw new RuntimeException('Cannot replace ' . basename($path) . '.');
            }
        } finally {
            if ($oldUmask !== null) {
                umask($oldUmask);
            }
        }
    }

    /**
     * Best-effort, cross-OS liveness check. Unknown answers count as alive so the port probe decides.
     */
    private static function processAlive(int $pid): bool
    {
        if ($pid === getmypid()) {
            return true;
        }
        if (PHP_OS_FAMILY === 'Linux' && is_dir('/proc/self')) {
            return is_dir('/proc/' . $pid);
        }

        return true;
    }

    private static function portAcceptsConnection(int $port): bool
    {
        $errno = 0;
        $errstr = '';
        $sock = @stream_socket_client('tcp://' . self::LOOPBACK . ':' . $port, $errno, $errstr, 0.5);
        if ($sock === false) {
            return false;
        }
        fclose($sock);

        return true;
    }
}
