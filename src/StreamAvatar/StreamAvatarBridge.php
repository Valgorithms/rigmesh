<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\StreamAvatar;

use InvalidArgumentException;
use JsonException;
use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\Promise\PromiseInterface;
use RuntimeException;
use Valgorithms\Rigmesh\Discord\CommandRouter;
use Valgorithms\Rigmesh\Protocol\Dto\ControlAction;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;
use Valgorithms\Rigmesh\LocalRm01WorkerClient;

use function React\Promise\reject;

/**
 * Opt-in loopback-only (127.0.0.1) RM01 bridge to a local stream-avatar control server.
 *
 * Uses a persistent LocalRm01WorkerClient so sequential control calls reuse a single socket.
 * Scrubs all returned payloads and errors through PrivacySanitizer and strips raw media/secret
 * fields so zero tokens, IPs, images, or audio leak into responses or logs.
 *
 * Emergency stop (`avatar.stop`) always forwards directly and is never blocked by soft move flags.
 */
final class StreamAvatarBridge
{
    public const string LOOPBACK_IPV4 = '127.0.0.1';

    public const string OP_STATUS = 'avatar.status';
    public const string OP_DIAGNOSE = 'avatar.diagnose';
    public const string OP_CHIP = 'avatar.chip';
    public const string OP_MOVE = 'avatar.move';
    public const string OP_PRESET = 'avatar.preset';
    public const string OP_STOP = 'avatar.stop';

    /** @var list<string> */
    public const array ALLOWED_MOVE_MODES = ['once', 'toggle', 'hold'];

    /** @var list<string> */
    private const array STRIPPED_KEYS = [
        'image',
        'images',
        'raw_image',
        'frame',
        'frames',
        'frame_bytes',
        'pixel',
        'pixels',
        'audio',
        'raw_audio',
        'pcm',
        'wav',
        'samples',
        'token',
        'api_key',
        'bot_token',
        'deck_key',
        'read_key',
        'control_key',
        'settings_key',
        'secret',
        'password',
        'pairing_code',
        'auth_token',
    ];

    private readonly LoopInterface $loop;

    public function __construct(
        private readonly LocalRm01WorkerClient $client,
        private readonly bool $allowMoves = true,
        ?LoopInterface $loop = null,
    ) {
        if ($client->host() !== self::LOOPBACK_IPV4) {
            throw new InvalidArgumentException('StreamAvatarBridge only allows literal IPv4 loopback 127.0.0.1.');
        }
        $this->loop = $loop ?? Loop::get();
    }

    public static function fromLoopback(
        int $port,
        string $token,
        float $timeout = 2.0,
        ?LoopInterface $loop = null,
        bool $allowMoves = true,
    ): self {
        $resolvedLoop = $loop ?? Loop::get();
        $client = new LocalRm01WorkerClient(self::LOOPBACK_IPV4, $port, $token, $timeout, $resolvedLoop);

        return new self($client, $allowMoves, $resolvedLoop);
    }

    public function loop(): LoopInterface
    {
        return $this->loop;
    }

    public function host(): string
    {
        return $this->client->host();
    }

    public function port(): int
    {
        return $this->client->port();
    }

    public function timeout(): float
    {
        return $this->client->timeout();
    }

    public function allowMoves(): bool
    {
        return $this->allowMoves;
    }

    public function close(): void
    {
        $this->client->close();
    }

    /**
     * @return PromiseInterface<array<string, mixed>>
     */
    public function status(): PromiseInterface
    {
        return $this->call(self::OP_STATUS, []);
    }

    /**
     * @return PromiseInterface<array<string, mixed>>
     */
    public function diagnose(): PromiseInterface
    {
        return $this->call(self::OP_DIAGNOSE, []);
    }

    /**
     * @return PromiseInterface<array<string, mixed>>
     */
    public function chip(): PromiseInterface
    {
        return $this->call(self::OP_CHIP, []);
    }

    /**
     * @return PromiseInterface<array<string, mixed>>
     */
    public function move(string $command, ?string $mode = null): PromiseInterface
    {
        if (!$this->allowMoves) {
            return reject(new RuntimeException('Stream Avatar move commands are disabled by bridge policy.'));
        }
        $trimmed = trim($command);
        if ($trimmed === '' || strlen($trimmed) > 5000) {
            return reject(new InvalidArgumentException('Avatar move command must be a non-empty string up to 5000 bytes.'));
        }
        $params = ['command' => $trimmed];
        if ($mode !== null) {
            if (!in_array($mode, self::ALLOWED_MOVE_MODES, true)) {
                return reject(new InvalidArgumentException('Avatar move mode must be one of once, toggle, hold.'));
            }
            $params['mode'] = $mode;
        }

        return $this->call(self::OP_MOVE, $params);
    }

    /**
     * @return PromiseInterface<array<string, mixed>>
     */
    public function preset(string $preset): PromiseInterface
    {
        if (!$this->allowMoves) {
            return reject(new RuntimeException('Stream Avatar preset commands are disabled by bridge policy.'));
        }
        $trimmed = trim($preset);
        if ($trimmed === '' || strlen($trimmed) > 128) {
            return reject(new InvalidArgumentException('Avatar preset must be a non-empty string up to 128 bytes.'));
        }

        return $this->call(self::OP_PRESET, ['preset' => $trimmed]);
    }

    /**
     * Always forwards directly without checking soft move restrictions.
     *
     * @return PromiseInterface<array<string, mixed>>
     */
    public function stop(): PromiseInterface
    {
        return $this->call(self::OP_STOP, []);
    }

    /**
     * Dispatch a validated Stream Avatar op over loopback RM01 and return a sanitized array.
     *
     * @param array<string, mixed> $params
     * @return PromiseInterface<array<string, mixed>>
     */
    public function call(string $op, array $params = []): PromiseInterface
    {
        try {
            $payload = json_encode($params === [] ? (object) [] : $params, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            return reject(new InvalidArgumentException('Invalid avatar request parameters: ' . self::sanitizeText($e->getMessage())));
        }

        return $this->client->run($op, $payload)->then(
            static function (Frame $reply): array {
                $data = self::decodeReplyFrame($reply);

                return self::scrub($data);
            },
            static function (\Throwable $e): never {
                throw new RuntimeException(self::sanitizeText($e->getMessage()));
            },
        );
    }

    /**
     * Wire all six Stream Avatar subcommands onto a DiscordPHP CommandRouter.
     */
    public function registerOnRouter(CommandRouter $router): void
    {
        $router->registerAvatarBridge(
            statusHandler: fn (ControlAction $a): PromiseInterface => $this->status(),
            diagnoseHandler: fn (ControlAction $a): PromiseInterface => $this->diagnose(),
            chipHandler: fn (ControlAction $a): PromiseInterface => $this->chip(),
            moveHandler: fn (ControlAction $a): PromiseInterface => $this->move(
                (string) ($a->params['command'] ?? ''),
                isset($a->params['mode']) && is_string($a->params['mode']) ? $a->params['mode'] : null,
            ),
            presetHandler: fn (ControlAction $a): PromiseInterface => $this->preset(
                (string) ($a->params['preset'] ?? ''),
            ),
            stopHandler: fn (ControlAction $a): PromiseInterface => $this->stop(),
        );
    }

    /**
     * Extract a sanitized associative result from an RM01 reply frame.
     *
     * @return array<string, mixed>
     */
    private static function decodeReplyFrame(Frame $reply): array
    {
        $out = $reply->header;
        if ($reply->payload !== '') {
            try {
                $decoded = json_decode($reply->payload, true, 32, JSON_THROW_ON_ERROR);
                if (is_array($decoded)) {
                    $out = array_replace($out, $decoded);
                }
            } catch (JsonException) {
                // Never include raw binary payloads (images/audio/etc.) in responses or logs.
                $out['payload_dropped'] = true;
            }
        }

        return $out;
    }

    /**
     * Deeply sanitize an avatar response array and strip raw media/secret keys.
     *
     * @param array<array-key, mixed> $data
     * @return array<string, mixed>
     */
    public static function scrub(array $data): array
    {
        $sanitized = PrivacySanitizer::sanitizeArray($data);
        $clean = self::scrubRecursive($sanitized);

        return is_array($clean) ? $clean : [];
    }

    /**
     * @param array<array-key, mixed> $data
     * @return array<array-key, mixed>
     */
    private static function scrubRecursive(array $data): array
    {
        $out = [];
        foreach ($data as $key => $value) {
            if (is_string($key)) {
                $lower = strtolower(trim($key));
                if (in_array($lower, self::STRIPPED_KEYS, true)) {
                    continue;
                }
                if (in_array($lower, ['local_path', 'host_path', 'root_path', 'absolute_path', 'file_path', 'endpoint', 'public_key_b64', 'ip', 'host_ip', 'hostname', 'mac'], true)) {
                    $out[$key] = PrivacySanitizer::REDACTED;
                    continue;
                }
            }

            if (is_array($value)) {
                $out[$key] = self::scrubRecursive($value);
            } elseif (is_string($value)) {
                $out[$key] = self::sanitizeText($value);
            } else {
                $out[$key] = $value;
            }
        }

        return $out;
    }

    private static function sanitizeText(string $text): string
    {
        $clean = PrivacySanitizer::sanitizeString($text);
        $clean = (string) preg_replace('/(?i)[A-Z]:\\\\(?:[^\s"\'\\\\]+\\\\)+[^\s"\'\\\\]*/', '[REDACTED_PATH]', $clean);
        $clean = (string) preg_replace('/(?<![\w\[])\/(?:home|Users|tmp|var|etc|opt|root|proc|sys)\/[^\s"\']*/', '[REDACTED_PATH]', $clean);

        return $clean;
    }
}
