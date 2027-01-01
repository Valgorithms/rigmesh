<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh;

use InvalidArgumentException;
use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\EventLoop\TimerInterface;
use React\Promise\Deferred;
use React\Promise\PromiseInterface;
use React\Socket\ConnectionInterface;
use React\Socket\Connector;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Framing\FrameCodec;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;
use Valgorithms\Rigmesh\StreamAvatar\LoopbackRm01ClientInterface;

/**
 * Async loopback-only RM01 client forwarding encrypted network workloads to a local worker process.
 *
 * Maintains a persistent keep-alive TCP connection with a serialized in-flight queue and
 * one-shot reconnect if the server dropped an idle connection. Refuses non-loopback hosts
 * and never includes auth tokens in errors, getters, or logs.
 */
final class LocalRm01WorkerClient implements LoopbackRm01ClientInterface
{
    private const array LOOPBACK_HOSTS = ['127.0.0.1', 'localhost', '::1'];

    private readonly string $host;
    private readonly int $port;
    private readonly string $token;
    private readonly float $timeout;
    private readonly LoopInterface $loop;
    private readonly FrameCodec $codec;
    private readonly Connector $connector;

    private ?ConnectionInterface $connection = null;
    private bool $connecting = false;
    private int $connectionGeneration = 0;
    private string $buffer = '';

    /** @var list<object{workload_id: string, payload: string, deferred: Deferred<Frame>, timer: ?TimerInterface, settled: bool, reused: bool, retried: bool}> */
    private array $queue = [];

    /** @var object{workload_id: string, payload: string, deferred: Deferred<Frame>, timer: ?TimerInterface, settled: bool, reused: bool, retried: bool}|null */
    private ?object $inFlight = null;

    public function __construct(
        string $host,
        int $port,
        string $token,
        float $timeout = 2.0,
        ?LoopInterface $loop = null,
    ) {
        $normalizedHost = trim($host, "[] \t\r\n");
        if (!in_array(strtolower($normalizedHost), self::LOOPBACK_HOSTS, true)) {
            throw new InvalidArgumentException('LocalRm01WorkerClient only allows loopback hosts.');
        }
        if ($port <= 0 || $port > 65535) {
            throw new InvalidArgumentException("Invalid local worker port: {$port}.");
        }
        if ($token === '') {
            throw new InvalidArgumentException('Local worker auth token must not be empty.');
        }

        $this->host = strtolower($normalizedHost);
        $this->port = $port;
        $this->token = $token;
        $this->timeout = max(0.1, $timeout);
        $this->loop = $loop ?? Loop::get();
        $this->codec = new FrameCodec();
        $this->connector = new Connector(['dns' => false, 'timeout' => $this->timeout], $this->loop);
    }

    /**
     * Parse "<workload_id>=<host>:<port>:<token>" (supports IPv6 "[::1]:<port>:<token>").
     *
     * @return array{workload_id: string, host: string, port: int, token: string}
     */
    public static function parseWorkerSpec(string $spec): array
    {
        $eqPos = strpos($spec, '=');
        if ($eqPos === false) {
            throw new InvalidArgumentException('Worker spec must match "<workload_id>=<host>:<port>:<token>".');
        }
        $workloadId = trim(substr($spec, 0, $eqPos));
        $target = trim(substr($spec, $eqPos + 1));
        if ($workloadId === '' || $target === '') {
            throw new InvalidArgumentException('Worker spec workload_id and target must not be empty.');
        }

        if (str_starts_with($target, '[')) {
            $close = strpos($target, ']:');
            if ($close === false) {
                throw new InvalidArgumentException('Invalid IPv6 worker spec; expected "[::1]:<port>:<token>".');
            }
            $host = substr($target, 1, $close - 1);
            $rest = substr($target, $close + 2);
        } else {
            $firstColon = strpos($target, ':');
            if ($firstColon === false) {
                throw new InvalidArgumentException('Worker spec must match "<workload_id>=<host>:<port>:<token>".');
            }
            $host = substr($target, 0, $firstColon);
            $rest = substr($target, $firstColon + 1);
        }

        $secondColon = strpos($rest, ':');
        if ($secondColon === false) {
            throw new InvalidArgumentException('Worker spec must include port and token.');
        }
        $portRaw = substr($rest, 0, $secondColon);
        $token = substr($rest, $secondColon + 1);
        if ($portRaw === '' || !ctype_digit($portRaw)) {
            throw new InvalidArgumentException("Invalid worker port in spec for {$workloadId}.");
        }
        $port = (int) $portRaw;
        $normalizedHost = strtolower(trim($host));
        if (!in_array($normalizedHost, self::LOOPBACK_HOSTS, true)) {
            throw new InvalidArgumentException('Worker spec only allows loopback hosts.');
        }
        if ($port <= 0 || $port > 65535) {
            throw new InvalidArgumentException("Worker port out of range for {$workloadId}.");
        }
        if ($token === '') {
            throw new InvalidArgumentException("Worker token must not be empty for {$workloadId}.");
        }

        return [
            'workload_id' => $workloadId,
            'host' => $normalizedHost,
            'port' => $port,
            'token' => $token,
        ];
    }

    public function host(): string
    {
        return $this->host;
    }

    public function port(): int
    {
        return $this->port;
    }

    public function timeout(): float
    {
        return $this->timeout;
    }

    /**
     * Close the persistent socket and reject any pending/in-flight requests.
     *
     * Safe to call repeatedly.
     */
    public function close(): void
    {
        $this->closeConnection();
        $this->connecting = false;

        $inFlight = $this->inFlight;
        $this->inFlight = null;

        $queued = $this->queue;
        $this->queue = [];

        if ($inFlight !== null) {
            $this->rejectEntry($inFlight, 'local worker client closed');
        }
        foreach ($queued as $entry) {
            $this->rejectEntry($entry, 'local worker client closed');
        }
    }

    /**
     * @return PromiseInterface<Frame>
     */
    public function run(string $workloadId, string $payload): PromiseInterface
    {
        /** @var Deferred<Frame> $deferred */
        $deferred = new Deferred();

        $entry = (object) [
            'workload_id' => $workloadId,
            'payload' => $payload,
            'deferred' => $deferred,
            'timer' => null,
            'settled' => false,
            'reused' => false,
            'retried' => false,
        ];

        $entry->timer = $this->loop->addTimer($this->timeout, function () use ($entry, $workloadId): void {
            if ($entry->settled) {
                return;
            }
            if ($this->inFlight === $entry) {
                $this->inFlight = null;
                $this->closeConnection();
            }
            $this->rejectEntry($entry, "local worker timed out for workload {$workloadId}");
            $this->pump();
        });

        $this->queue[] = $entry;
        $this->pump();

        return $deferred->promise();
    }

    private function pump(): void
    {
        $this->pumpReused();
    }

    private function ensureConnected(): void
    {
        if ($this->connecting || $this->connection !== null) {
            return;
        }

        $this->connecting = true;
        $connectGen = ++$this->connectionGeneration;
        $dialHost = $this->host === 'localhost' ? '127.0.0.1' : $this->host;
        $connectHost = str_contains($dialHost, ':') ? "[{$dialHost}]" : $dialHost;

        $this->connector->connect("tcp://{$connectHost}:{$this->port}")->then(
            function (ConnectionInterface $conn) use ($connectGen): void {
                if ($connectGen !== $this->connectionGeneration) {
                    $conn->close();

                    return;
                }

                $this->connecting = false;
                $this->connection = $conn;
                $this->buffer = '';
                self::enableTcpNoDelay($conn);

                $conn->on('data', function (string $chunk) use ($connectGen): void {
                    if ($connectGen !== $this->connectionGeneration) {
                        return;
                    }
                    $this->handleData($chunk);
                });

                $conn->on('error', function (Throwable $e) use ($connectGen): void {
                    if ($connectGen !== $this->connectionGeneration) {
                        return;
                    }
                    $this->handleConnectionLoss($connectGen, 'local worker connection error: ' . $e->getMessage());
                });

                $conn->on('close', function () use ($connectGen): void {
                    if ($connectGen !== $this->connectionGeneration) {
                        return;
                    }
                    $this->handleConnectionLoss($connectGen, 'local worker closed connection early');
                });

                // First request dispatched immediately after connect is on a fresh socket.
                $this->dispatchFreshOrQueued(isFresh: true);
            },
            function (Throwable $e) use ($connectGen): void {
                if ($connectGen !== $this->connectionGeneration) {
                    return;
                }

                $this->connecting = false;
                $message = 'local worker connect failed: ' . $e->getMessage();
                $pending = $this->queue;
                $this->queue = [];
                foreach ($pending as $entry) {
                    $this->rejectEntry($entry, $message);
                }
            },
        );
    }

    private function dispatchFreshOrQueued(bool $isFresh): void
    {
        if ($this->inFlight !== null || $this->connection === null) {
            return;
        }

        while ($this->queue !== [] && $this->queue[0]->settled) {
            array_shift($this->queue);
        }

        if ($this->queue === []) {
            return;
        }

        $entry = array_shift($this->queue);
        if ($entry === null || $entry->settled) {
            return;
        }

        $entry->reused = !$isFresh;
        $this->inFlight = $entry;
        $conn = $this->connection;

        try {
            $conn->write($this->codec->encode(new Frame([
                'op' => 'run',
                'token' => $this->token,
                'workload_id' => $entry->workload_id,
                'keep_alive' => true,
            ], $entry->payload)));
        } catch (Throwable $e) {
            $this->handleConnectionLoss($this->connectionGeneration, 'local worker connection error: ' . $e->getMessage());
        }
    }

    private function handleData(string $chunk): void
    {
        if ($this->inFlight === null) {
            // Unexpected unsolicited data while idle; drop socket to avoid desync.
            if ($chunk !== '') {
                $this->closeConnection();
            }

            return;
        }

        $this->buffer .= $chunk;
        try {
            $frames = $this->codec->drain($this->buffer);
        } catch (Throwable $e) {
            $entry = $this->inFlight;
            $this->inFlight = null;
            $this->closeConnection();
            $this->rejectEntry($entry, 'invalid RM01 reply from local worker: ' . $e->getMessage());
            $this->pumpReused();

            return;
        }

        if ($frames === []) {
            return;
        }

        $reply = $frames[0];
        $unexpectedExtra = count($frames) > 1 || $this->buffer !== '';

        $entry = $this->inFlight;
        $this->inFlight = null;

        if ($unexpectedExtra) {
            $this->closeConnection();
        }

        if (isset($reply->header['error'])) {
            $this->rejectEntry($entry, (string) $reply->header['error']);
        } else {
            $this->resolveEntry($entry, $reply);
        }

        $this->pumpReused();
    }

    private function handleConnectionLoss(int $generation, string $message): void
    {
        if ($generation !== $this->connectionGeneration) {
            return;
        }

        $entry = $this->inFlight;
        $this->inFlight = null;
        $this->closeConnection();

        if ($entry === null) {
            return;
        }

        if (!$entry->settled && $entry->reused && !$entry->retried) {
            // One-shot transparent reconnect when a previously healthy idle connection was dropped.
            $entry->retried = true;
            $entry->reused = false;
            array_unshift($this->queue, $entry);
            $this->pumpReused();

            return;
        }

        $this->rejectEntry($entry, $message);
        $this->pumpReused();
    }

    private function pumpReused(): void
    {
        if ($this->inFlight !== null) {
            return;
        }

        while ($this->queue !== [] && $this->queue[0]->settled) {
            array_shift($this->queue);
        }

        if ($this->queue === []) {
            return;
        }

        if ($this->connection === null) {
            $this->ensureConnected();

            return;
        }

        $this->dispatchFreshOrQueued(isFresh: false);
    }

    private function closeConnection(): void
    {
        $this->connectionGeneration++;
        $this->buffer = '';
        $conn = $this->connection;
        $this->connection = null;
        if ($conn !== null) {
            $conn->close();
        }
    }

    /**
     * @param object{workload_id: string, payload: string, deferred: Deferred<Frame>, timer: ?TimerInterface, settled: bool, reused: bool, retried: bool} $entry
     */
    private function resolveEntry(object $entry, Frame $frame): void
    {
        if ($entry->settled) {
            return;
        }
        $entry->settled = true;
        if ($entry->timer !== null) {
            $this->loop->cancelTimer($entry->timer);
            $entry->timer = null;
        }
        $entry->deferred->resolve($frame);
    }

    /**
     * @param object{workload_id: string, payload: string, deferred: Deferred<Frame>, timer: ?TimerInterface, settled: bool, reused: bool, retried: bool} $entry
     */
    private function rejectEntry(object $entry, string $message): void
    {
        if ($entry->settled) {
            return;
        }
        $entry->settled = true;
        if ($entry->timer !== null) {
            $this->loop->cancelTimer($entry->timer);
            $entry->timer = null;
        }
        $entry->deferred->reject(new RuntimeException($this->sanitize($message)));
    }

    private function sanitize(string $msg): string
    {
        $clean = PrivacySanitizer::sanitizeString($msg);

        return $this->token !== '' ? str_replace($this->token, '[REDACTED]', $clean) : $clean;
    }

    private static function enableTcpNoDelay(ConnectionInterface $conn): void
    {
        if (!isset($conn->stream) || !is_resource($conn->stream)) {
            return;
        }
        if (!function_exists('socket_import_stream') || !function_exists('socket_set_option') || !defined('SOL_TCP') || !defined('TCP_NODELAY')) {
            return;
        }
        try {
            $sock = @socket_import_stream($conn->stream);
            if ($sock !== false) {
                @socket_set_option($sock, SOL_TCP, TCP_NODELAY, 1);
            }
        } catch (Throwable) {
            // Best-effort only; never break custom ConnectionInterface mocks.
        }
    }
}
