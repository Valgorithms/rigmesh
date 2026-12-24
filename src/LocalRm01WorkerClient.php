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

/**
 * Async loopback-only RM01 client forwarding encrypted network workloads to a local worker process.
 *
 * Refuses non-loopback hosts and never includes auth tokens in errors, getters, or logs.
 */
final class LocalRm01WorkerClient
{
    private const array LOOPBACK_HOSTS = ['127.0.0.1', 'localhost', '::1'];

    private readonly string $host;
    private readonly int $port;
    private readonly string $token;
    private readonly float $timeout;
    private readonly LoopInterface $loop;
    private readonly FrameCodec $codec;
    private readonly Connector $connector;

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
     * @return PromiseInterface<Frame>
     */
    public function run(string $workloadId, string $payload): PromiseInterface
    {
        /** @var Deferred<Frame> $deferred */
        $deferred = new Deferred();
        $settled = false;
        /** @var ConnectionInterface|null $activeConn */
        $activeConn = null;
        /** @var TimerInterface|null $timer */
        $timer = null;

        $sanitize = function (string $msg): string {
            $clean = PrivacySanitizer::sanitizeString($msg);

            return $this->token !== '' ? str_replace($this->token, '[REDACTED]', $clean) : $clean;
        };

        $finishError = function (string $message) use (&$settled, &$activeConn, &$timer, $deferred, $sanitize): void {
            if ($settled) {
                return;
            }
            $settled = true;
            if ($timer !== null) {
                $this->loop->cancelTimer($timer);
                $timer = null;
            }
            if ($activeConn !== null) {
                $activeConn->close();
                $activeConn = null;
            }
            $deferred->reject(new RuntimeException($sanitize($message)));
        };

        $finishOk = function (Frame $frame) use (&$settled, &$activeConn, &$timer, $deferred): void {
            if ($settled) {
                return;
            }
            $settled = true;
            if ($timer !== null) {
                $this->loop->cancelTimer($timer);
                $timer = null;
            }
            if ($activeConn !== null) {
                $activeConn->close();
                $activeConn = null;
            }
            $deferred->resolve($frame);
        };

        $timer = $this->loop->addTimer($this->timeout, static function () use ($finishError, $workloadId): void {
            $finishError("local worker timed out for workload {$workloadId}");
        });

        $connectHost = str_contains($this->host, ':') ? "[{$this->host}]" : $this->host;
        $this->connector->connect("tcp://{$connectHost}:{$this->port}")->then(
            function (ConnectionInterface $conn) use (&$settled, &$activeConn, $workloadId, $payload, $finishOk, $finishError): void {
                if ($settled) {
                    $conn->close();

                    return;
                }
                $activeConn = $conn;
                $buffer = '';

                $conn->on('data', function (string $chunk) use (&$buffer, $finishOk, $finishError): void {
                    $buffer .= $chunk;
                    try {
                        $frames = $this->codec->drain($buffer);
                    } catch (Throwable $e) {
                        $finishError('invalid RM01 reply from local worker: ' . $e->getMessage());

                        return;
                    }
                    if ($frames === []) {
                        return;
                    }
                    $reply = $frames[0];
                    if (isset($reply->header['error'])) {
                        $finishError((string) $reply->header['error']);

                        return;
                    }
                    $finishOk($reply);
                });

                $conn->on('error', static function (Throwable $e) use ($finishError): void {
                    $finishError('local worker connection error: ' . $e->getMessage());
                });

                $conn->on('close', static function () use ($finishError): void {
                    $finishError('local worker closed connection early');
                });

                $conn->write($this->codec->encode(new Frame([
                    'op' => 'run',
                    'token' => $this->token,
                    'workload_id' => $workloadId,
                ], $payload)));
            },
            static function (Throwable $e) use ($finishError): void {
                $finishError('local worker connect failed: ' . $e->getMessage());
            },
        );

        return $deferred->promise();
    }
}
