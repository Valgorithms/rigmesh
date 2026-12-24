<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh;

use Throwable;
use Valgorithms\Rigmesh\Env\Updater\SemVer;

/**
 * ETag-cached GitHub Releases watcher for long-running Rigmesh nodes.
 * Uses If-None-Match conditional requests (0 API quota on HTTP 304) and defers
 * restart signals while active streaming sessions are running.
 */
final class ReleaseUpdateWatcher
{
    public const EXIT_CODE_UPDATE_RESTART = 75;

    /** @var callable(string, ?string): array{status: int, body: string, etag: ?string} */
    private $httpGet;

    /** @var callable(): int */
    private $clockSeconds;

    /** @var array<string, string> repo => ETag */
    private array $etags = [];

    private int $lastCheckAt = 0;

    /**
     * @var array{
     *   repository: string,
     *   current_version: string,
     *   latest_version: string,
     *   tag_name: string
     * }|null
     */
    private ?array $pendingUpdate = null;

    /**
     * @param array<string, string> $watchedRepositories map of owner/repo => current version
     * @param (callable(string, ?string): array{status: int, body: string, etag: ?string})|null $httpGet
     * @param (callable(): int)|null $clockSeconds
     */
    public function __construct(
        private readonly array $watchedRepositories,
        private readonly int $minIntervalSeconds = 300,
        ?callable $httpGet = null,
        ?callable $clockSeconds = null,
    ) {
        $this->httpGet = $httpGet ?? [self::class, 'defaultHttpGet'];
        $this->clockSeconds = $clockSeconds ?? static fn (): int => time();
    }

    /**
     * @return array{
     *   checked: bool,
     *   status: string,
     *   update_available: bool,
     *   deferred_busy: bool,
     *   should_restart: bool,
     *   repository: ?string,
     *   current_version: ?string,
     *   latest_version: ?string,
     *   tag_name: ?string
     * }
     */
    public function check(bool $force = false, bool $isBusy = false): array
    {
        $now = (int) ($this->clockSeconds)();

        if ($this->pendingUpdate !== null) {
            if ($isBusy) {
                return [
                    'checked' => false,
                    'status' => 'deferred_busy',
                    'update_available' => true,
                    'deferred_busy' => true,
                    'should_restart' => false,
                    'repository' => $this->pendingUpdate['repository'],
                    'current_version' => $this->pendingUpdate['current_version'],
                    'latest_version' => $this->pendingUpdate['latest_version'],
                    'tag_name' => $this->pendingUpdate['tag_name'],
                ];
            }

            return [
                'checked' => false,
                'status' => 'update_available',
                'update_available' => true,
                'deferred_busy' => false,
                'should_restart' => true,
                'repository' => $this->pendingUpdate['repository'],
                'current_version' => $this->pendingUpdate['current_version'],
                'latest_version' => $this->pendingUpdate['latest_version'],
                'tag_name' => $this->pendingUpdate['tag_name'],
            ];
        }

        if ($isBusy) {
            return [
                'checked' => false,
                'status' => 'deferred_busy',
                'update_available' => false,
                'deferred_busy' => true,
                'should_restart' => false,
                'repository' => null,
                'current_version' => null,
                'latest_version' => null,
                'tag_name' => null,
            ];
        }

        if (!$force && $this->minIntervalSeconds > 0 && $this->lastCheckAt > 0 && ($now - $this->lastCheckAt) < $this->minIntervalSeconds) {
            return [
                'checked' => false,
                'status' => 'throttled',
                'update_available' => false,
                'deferred_busy' => false,
                'should_restart' => false,
                'repository' => null,
                'current_version' => null,
                'latest_version' => null,
                'tag_name' => null,
            ];
        }

        $this->lastCheckAt = $now;
        $sawResponse = false;
        $allNotModified = true;
        $sawError = false;

        foreach ($this->watchedRepositories as $repo => $currentVersion) {
            if (preg_match('/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/', $repo) !== 1) {
                continue;
            }
            $url = "https://api.github.com/repos/{$repo}/releases/latest";
            $cachedEtag = $this->etags[$repo] ?? null;
            try {
                $resp = ($this->httpGet)($url, $cachedEtag);
            } catch (Throwable) {
                $sawError = true;
                $allNotModified = false;
                continue;
            }

            $status = (int) ($resp['status'] ?? 0);
            if ($status === 304) {
                $sawResponse = true;
                continue;
            }
            $allNotModified = false;
            if ($status < 200 || $status >= 300) {
                $sawError = true;
                continue;
            }
            $sawResponse = true;
            if (isset($resp['etag']) && is_string($resp['etag']) && trim($resp['etag']) !== '') {
                $this->etags[$repo] = trim($resp['etag']);
            }

            $decoded = json_decode((string) ($resp['body'] ?? ''), true);
            if (!is_array($decoded) || !isset($decoded['tag_name']) || !is_string($decoded['tag_name'])) {
                continue;
            }
            $tagName = trim($decoded['tag_name']);
            if ($tagName === '') {
                continue;
            }

            try {
                $latest = SemVer::normalize($tagName);
                $current = SemVer::normalize($currentVersion);
                $newer = SemVer::isNewer($latest, $current);
            } catch (Throwable) {
                continue;
            }

            if ($newer) {
                $this->pendingUpdate = [
                    'repository' => $repo,
                    'current_version' => $current,
                    'latest_version' => $latest,
                    'tag_name' => $tagName,
                ];

                return [
                    'checked' => true,
                    'status' => 'update_available',
                    'update_available' => true,
                    'deferred_busy' => false,
                    'should_restart' => true,
                    'repository' => $repo,
                    'current_version' => $current,
                    'latest_version' => $latest,
                    'tag_name' => $tagName,
                ];
            }
        }

        $statusLabel = match (true) {
            $sawResponse && $allNotModified => 'not_modified',
            $sawResponse => 'up_to_date',
            $sawError => 'error',
            default => 'up_to_date',
        };

        return [
            'checked' => true,
            'status' => $statusLabel,
            'update_available' => false,
            'deferred_busy' => false,
            'should_restart' => false,
            'repository' => null,
            'current_version' => null,
            'latest_version' => null,
            'tag_name' => null,
        ];
    }

    public function hasPendingUpdate(): bool
    {
        return $this->pendingUpdate !== null;
    }

    /**
     * @return array{repository: string, current_version: string, latest_version: string, tag_name: string}|null
     */
    public function pendingUpdate(): ?array
    {
        return $this->pendingUpdate;
    }

    /**
     * @return array{status: int, body: string, etag: ?string}
     */
    public static function defaultHttpGet(string $url, ?string $etag): array
    {
        if (!function_exists('curl_init')) {
            return ['status' => 0, 'body' => '', 'etag' => null];
        }
        $ch = curl_init($url);
        if ($ch === false) {
            return ['status' => 0, 'body' => '', 'etag' => null];
        }

        $headers = [
            'User-Agent: rigmesh-update-watcher',
            'Accept: application/vnd.github+json',
            'X-GitHub-Api-Version: 2022-11-28',
        ];
        if ($etag !== null && trim($etag) !== '') {
            $headers[] = 'If-None-Match: ' . trim($etag);
        }
        $token = getenv('GITHUB_TOKEN');
        if (is_string($token) && trim($token) !== '') {
            $headers[] = 'Authorization: Bearer ' . trim($token);
        }

        $capturedEtag = null;
        $opts = [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_MAXREDIRS => 3,
            CURLOPT_CONNECTTIMEOUT => 3,
            CURLOPT_TIMEOUT => 5,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_HEADERFUNCTION => static function ($curl, string $headerLine) use (&$capturedEtag): int {
                if (stripos($headerLine, 'etag:') === 0) {
                    $val = trim(substr($headerLine, 5));
                    if ($val !== '') {
                        $capturedEtag = $val;
                    }
                }

                return strlen($headerLine);
            },
        ];
        if (defined('CURLSSLOPT_NATIVE_CA')) {
            $opts[CURLOPT_SSL_OPTIONS] = CURLSSLOPT_NATIVE_CA;
        }
        curl_setopt_array($ch, $opts);

        $body = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);

        return [
            'status' => $status,
            'body' => is_string($body) ? $body : '',
            'etag' => $capturedEtag,
        ];
    }
}
