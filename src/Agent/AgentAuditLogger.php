<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Agent;

use JsonException;
use RuntimeException;
use Valgorithms\Rigmesh\Mcp\McpSanitizer;
use Valgorithms\Rigmesh\Mcp\RigmeshMcpServer;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;

/**
 * Append-only SHA-256 hash-chained JSONL audit logger for agentic AI actions.
 *
 * Compatible with RigmeshMcpServer::verifyAuditFile() and verifyAuditEntries().
 * Never logs clipboard text, typed text, file contents, screenshot bytes, or secrets.
 */
final class AgentAuditLogger
{
    public const string SCHEMA = 'rigmesh.agent_audit.v1';

    /** @var list<string> */
    private const array SENSITIVE_LENGTH_ONLY_KEYS = [
        'text',
        'content',
        'content_b64',
        'image_b64',
        'data',
        'clipboard',
        'clipboard_bytes',
        'clipboard_b64',
        'password',
        'token',
        'secret',
    ];

    private readonly string $filePath;

    public function __construct(string $stateDirOrFilePath)
    {
        $trimmed = rtrim(trim($stateDirOrFilePath), '/\\');
        if (str_ends_with(strtolower($trimmed), '.jsonl')) {
            $this->filePath = $trimmed;
        } else {
            $this->filePath = $trimmed . DIRECTORY_SEPARATOR . 'agent_audit.jsonl';
        }
    }

    public function filePath(): string
    {
        return $this->filePath;
    }

    /**
     * @param array<string, mixed> $args
     * @return array<string, mixed>
     */
    public function record(
        string $actorPeerId,
        string $op,
        string $tierActive,
        bool $allowed,
        string $reason = '',
        array $args = [],
        string $provenance = 'measured',
    ): array {
        if (is_link($this->filePath)) {
            throw new RuntimeException('Refusing to append to symlinked agent audit log.');
        }

        $dir = dirname($this->filePath);
        if (!is_dir($dir) && !mkdir($dir, 0700, true) && !is_dir($dir)) {
            throw new RuntimeException('Failed to create agent audit log directory.');
        }

        $fh = @fopen($this->filePath, 'c+b');
        if (!is_resource($fh)) {
            throw new RuntimeException('Failed to open agent audit log.');
        }

        try {
            @flock($fh, LOCK_EX);
            $prevHash = $this->readLastHashFromHandle($fh);

            $entryWithoutHash = [
                'schema' => self::SCHEMA,
                'prev_hash' => $prevHash,
                'ts_unix' => time(),
                'actor_peer_id' => PrivacySanitizer::sanitizeString(substr(trim($actorPeerId), 0, 128)),
                'op' => PrivacySanitizer::sanitizeString(substr(trim($op), 0, 64)),
                'tier_active' => AgentPolicy::normalizeTier($tierActive),
                'allowed' => $allowed,
                'reason' => McpSanitizer::sanitizeText(substr(trim($reason), 0, 256)),
                'args_summary' => self::summarizeArgs($args),
                'provenance' => in_array($provenance, ['measured', 'simulated', 'untested'], true) ? $provenance : 'measured',
            ];

            $payloadJson = json_encode($entryWithoutHash, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
            $hash = hash('sha256', $payloadJson);
            $entry = [...$entryWithoutHash, 'hash' => $hash];
            $line = json_encode($entry, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n";

            fseek($fh, 0, SEEK_END);
            if (fwrite($fh, $line) === false) {
                throw new RuntimeException('Failed to write agent audit entry.');
            }
            fflush($fh);
        } finally {
            @flock($fh, LOCK_UN);
            fclose($fh);
        }
        @chmod($this->filePath, 0600);

        return $entry;
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function tail(int $limit = 50): array
    {
        $clamped = max(1, min(500, $limit));
        if (is_link($this->filePath) || !is_file($this->filePath)) {
            return [];
        }
        $fh = @fopen($this->filePath, 'rb');
        if (!is_resource($fh)) {
            return [];
        }

        try {
            $stat = fstat($fh);
            $size = is_array($stat) ? (int) ($stat['size'] ?? 0) : 0;
            if ($size <= 0) {
                return [];
            }

            $window = min($size, max(16_384, $clamped * 512));
            $lines = [];
            while (true) {
                fseek($fh, -$window, SEEK_END);
                $chunk = stream_get_contents($fh);
                if (!is_string($chunk) || $chunk === '') {
                    return [];
                }
                if ($window < $size) {
                    $firstNl = strpos($chunk, "\n");
                    if ($firstNl === false) {
                        $window = min($size, $window * 2);
                        continue;
                    }
                    $chunk = substr($chunk, $firstNl + 1);
                }
                $rawLines = preg_split('/\r?\n/', trim($chunk)) ?: [];
                $lines = array_values(array_filter($rawLines, static fn (string $l): bool => trim($l) !== ''));
                if (count($lines) >= $clamped || $window >= $size) {
                    break;
                }
                $window = min($size, $window * 2);
            }
        } finally {
            fclose($fh);
        }

        $slice = array_slice($lines, -$clamped);
        $out = [];
        foreach ($slice as $line) {
            try {
                $decoded = json_decode($line, true, 16, JSON_THROW_ON_ERROR);
            } catch (JsonException) {
                continue;
            }
            if (is_array($decoded)) {
                $out[] = McpSanitizer::deepSanitize($decoded);
            }
        }

        return $out;
    }

    /**
     * @return array<string, mixed>
     */
    public function verify(): array
    {
        if (!file_exists($this->filePath) && !is_link($this->filePath)) {
            return [
                'ok' => true,
                'verified' => true,
                'entry_count' => 0,
                'chain_checked' => false,
                'errors' => [],
                'provenance' => 'measured',
            ];
        }

        return RigmeshMcpServer::verifyAuditFile($this->filePath);
    }

    /**
     * @param array<string, mixed> $args
     * @return array<string, mixed>
     */
    public static function summarizeArgs(array $args): array
    {
        $summary = [];
        foreach ($args as $k => $v) {
            if (!is_string($k) || $k === '') {
                continue;
            }
            $lk = strtolower(trim($k));
            if (in_array($lk, self::SENSITIVE_LENGTH_ONLY_KEYS, true)) {
                $summary[$lk . '_bytes'] = is_string($v) ? strlen($v) : (is_array($v) ? count($v) : 0);
                continue;
            }
            if (in_array($lk, ['path', 'cwd', 'local_path', 'host_path', 'root_path', 'file_path', 'absolute_path'], true)) {
                $summary[$lk . '_len'] = is_string($v) ? strlen($v) : 0;
                if (is_string($v) && !str_contains($v, ':') && !str_starts_with($v, '/') && !str_starts_with($v, '\\')) {
                    $summary[$lk . '_rel'] = substr(str_replace('\\', '/', $v), 0, 128);
                }
                continue;
            }
            if (is_bool($v) || is_int($v) || is_float($v) || $v === null) {
                $summary[$lk] = $v;
                continue;
            }
            if (is_string($v)) {
                $summary[$lk] = McpSanitizer::sanitizeText(substr($v, 0, 120));
                continue;
            }
            if (is_array($v)) {
                $summary[$lk . '_count'] = count($v);
            }
        }

        ksort($summary);

        return McpSanitizer::deepSanitize($summary);
    }

    /**
     * @param resource $fh
     */
    private function readLastHashFromHandle($fh): string
    {
        $zero = str_repeat('0', 64);
        $stat = fstat($fh);
        $size = is_array($stat) ? (int) ($stat['size'] ?? 0) : 0;
        if ($size <= 0) {
            return $zero;
        }

        $window = min($size, 16_384);
        $lastLine = '';
        while (true) {
            fseek($fh, -$window, SEEK_END);
            $tailChunk = stream_get_contents($fh);
            if (!is_string($tailChunk)) {
                throw new RuntimeException('Failed to read existing agent audit log tail.');
            }
            $trimmed = rtrim($tailChunk, "\r\n");
            if ($trimmed === '') {
                if ($window >= $size) {
                    return $zero;
                }
                $window = min($size, $window * 2);
                continue;
            }
            $nlPos = strrpos($trimmed, "\n");
            if ($nlPos !== false) {
                $lastLine = trim(substr($trimmed, $nlPos + 1));
                break;
            }
            if ($window >= $size) {
                $lastLine = trim($trimmed);
                break;
            }
            $window = min($size, $window * 2);
        }

        if ($lastLine === '') {
            return $zero;
        }

        try {
            $decoded = json_decode($lastLine, true, 16, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw new RuntimeException('Corrupted tail entry in agent audit log.');
        }
        $lastHash = is_array($decoded) && is_string($decoded['hash'] ?? null) ? $decoded['hash'] : '';
        if (preg_match('/^[0-9a-f]{64}$/i', $lastHash) !== 1) {
            throw new RuntimeException('Invalid hash in tail entry of agent audit log.');
        }

        return strtolower($lastHash);
    }
}
