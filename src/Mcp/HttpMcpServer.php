<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Mcp;

use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\Socket\ConnectionInterface;
use React\Socket\SocketServer;
use InvalidArgumentException;
use Valgorithms\Rigmesh\Transport\Wan\StunCodec;

/**
 * Loopback-only (127.0.0.1) bearer-token authenticated HTTP JSON-RPC 2.0 server
 * wrapping RigmeshMcpServer for HTTP-capable MCP clients.
 */
final class HttpMcpServer
{
    public const int MAX_BODY_BYTES = 2_097_152;
    public const int MAX_HEADER_BYTES = 16_384;

    private readonly LoopInterface $loop;
    private readonly string $token;
    private ?SocketServer $server = null;
    private string $boundHost = '127.0.0.1';
    private int $boundPort = 0;

    /** @var array<int, ConnectionInterface> */
    private array $connections = [];

    public function __construct(
        private readonly RigmeshMcpServer $mcpServer,
        ?string $token = null,
        ?LoopInterface $loop = null,
    ) {
        $this->loop = $loop ?? Loop::get();
        $clean = trim((string) $token);
        $this->token = $clean !== '' ? $clean : bin2hex(random_bytes(24));
    }

    /**
     * @return array{host: string, port: int, token: string, url: string}
     */
    public function start(string $listen = '127.0.0.1:45125'): array
    {
        if ($this->server !== null) {
            return $this->endpointInfo();
        }

        $cleanListen = (string) preg_replace('#^https?://#i', '', trim($listen));
        [$host, $port] = StunCodec::splitHostPort($cleanListen);
        $normHost = strtolower(trim($host, '[]'));
        if (!in_array($normHost, ['127.0.0.1', 'localhost', '::1'], true)) {
            throw new InvalidArgumentException('HttpMcpServer only binds to loopback addresses (127.0.0.1, localhost, or ::1).');
        }
        $bindHost = $normHost === 'localhost' ? '127.0.0.1' : ($normHost === '::1' ? '[::1]' : '127.0.0.1');
        $bindPort = max(0, min(65535, $port));

        $server = new SocketServer("{$bindHost}:{$bindPort}", [], $this->loop);
        $rawAddr = (string) $server->getAddress();
        [, $actualPort] = StunCodec::splitHostPort((string) preg_replace('#^tcp://#i', '', $rawAddr));
        $this->server = $server;
        $this->boundHost = $normHost === '::1' ? '[::1]' : '127.0.0.1';
        $this->boundPort = $actualPort;

        $server->on('connection', function (ConnectionInterface $conn): void {
            $this->handleConnection($conn);
        });

        return $this->endpointInfo();
    }

    /**
     * @return array{host: string, port: int, token: string, url: string}
     */
    public function endpointInfo(): array
    {
        return [
            'host' => $this->boundHost,
            'port' => $this->boundPort,
            'token' => $this->token,
            'url' => "http://{$this->boundHost}:{$this->boundPort}/mcp",
        ];
    }

    public function close(): void
    {
        if ($this->server !== null) {
            $this->server->close();
            $this->server = null;
        }
        $active = $this->connections;
        $this->connections = [];
        foreach ($active as $conn) {
            $conn->close();
        }
    }

    public static function isAllowedLoopbackOrigin(string $origin): bool
    {
        $trimmed = trim($origin);
        if ($trimmed === '') {
            return true;
        }
        $parsed = parse_url($trimmed);
        if (!is_array($parsed)) {
            return false;
        }
        $scheme = strtolower((string) ($parsed['scheme'] ?? ''));
        if ($scheme !== 'http') {
            return false;
        }
        if (isset($parsed['user']) || isset($parsed['pass']) || isset($parsed['query']) || isset($parsed['fragment'])) {
            return false;
        }
        $originPath = (string) ($parsed['path'] ?? '');
        if ($originPath !== '' && $originPath !== '/') {
            return false;
        }
        $originHost = strtolower(trim((string) ($parsed['host'] ?? ''), '[]'));
        if (!in_array($originHost, ['127.0.0.1', 'localhost', '::1'], true)) {
            return false;
        }
        if (isset($parsed['port']) && ($parsed['port'] < 1 || $parsed['port'] > 65535)) {
            return false;
        }

        return true;
    }

    private function handleConnection(ConnectionInterface $conn): void
    {
        $connId = spl_object_id($conn);
        $this->connections[$connId] = $conn;
        $conn->on('close', function () use ($connId): void {
            unset($this->connections[$connId]);
        });

        $buffer = '';
        $responded = false;
        $parsedHeaderMeta = null;

        $conn->on('data', function (string $chunk) use ($conn, &$buffer, &$responded, &$parsedHeaderMeta): void {
            if ($responded) {
                return;
            }
            $buffer .= $chunk;

            if ($parsedHeaderMeta === null) {
                $headerEnd = strpos($buffer, "\r\n\r\n");
                if ($headerEnd === false) {
                    if (strlen($buffer) > self::MAX_HEADER_BYTES) {
                        $responded = true;
                        $this->send($conn, 431, 'Request Header Fields Too Large', 'application/json', '{"error":"headers too large"}');
                    }

                    return;
                }
                if ($headerEnd > self::MAX_HEADER_BYTES) {
                    $responded = true;
                    $this->send($conn, 431, 'Request Header Fields Too Large', 'application/json', '{"error":"headers too large"}');

                    return;
                }

                $rawHeader = substr($buffer, 0, $headerEnd);
                $buffer = substr($buffer, $headerEnd + 4);
                $lines = explode("\r\n", $rawHeader);
                $requestLine = array_shift($lines) ?? '';
                $parts = explode(' ', $requestLine);
                $method = strtoupper($parts[0] ?? '');
                $rawTarget = $parts[1] ?? '/';

                $headers = [];
                foreach ($lines as $line) {
                    $colon = strpos($line, ':');
                    if ($colon === false) {
                        continue;
                    }
                    $headers[strtolower(trim(substr($line, 0, $colon)))] = trim(substr($line, $colon + 1));
                }

                $hasContentLength = isset($headers['content-length']);
                $contentLength = $hasContentLength ? max(0, (int) $headers['content-length']) : 0;
                if ($contentLength > self::MAX_BODY_BYTES) {
                    $responded = true;
                    $this->send($conn, 413, 'Payload Too Large', 'application/json', '{"error":"payload too large"}');

                    return;
                }

                $parsedHeaderMeta = [
                    'method' => $method,
                    'raw_target' => $rawTarget,
                    'headers' => $headers,
                    'has_content_length' => $hasContentLength,
                    'content_length' => $contentLength,
                ];
            }

            $contentLength = $parsedHeaderMeta['content_length'];
            if (strlen($buffer) > self::MAX_BODY_BYTES && (!$parsedHeaderMeta['has_content_length'] || $contentLength > self::MAX_BODY_BYTES)) {
                $responded = true;
                $this->send($conn, 413, 'Payload Too Large', 'application/json', '{"error":"payload too large"}');

                return;
            }
            if (strlen($buffer) < $contentLength) {
                return;
            }

            $responded = true;
            $method = $parsedHeaderMeta['method'];
            $rawTarget = $parsedHeaderMeta['raw_target'];
            $headers = $parsedHeaderMeta['headers'];
            $body = $parsedHeaderMeta['has_content_length'] ? substr($buffer, 0, $contentLength) : $buffer;

            $parsedUrl = parse_url($rawTarget);
            $path = is_array($parsedUrl) ? (string) ($parsedUrl['path'] ?? '/') : '/';
            $query = [];
            if (is_array($parsedUrl) && isset($parsedUrl['query'])) {
                parse_str((string) $parsedUrl['query'], $query);
            }

            $origin = $headers['origin'] ?? '';
            if ($origin !== '' && !self::isAllowedLoopbackOrigin($origin)) {
                $this->send($conn, 403, 'Forbidden', 'application/json', '{"error":"cross-origin request rejected"}');

                return;
            }

            if ($method === 'GET' && $path === '/health') {
                $payload = (string) json_encode([
                    'ok' => true,
                    'schema' => 'rigmesh.mcp.health.v1',
                    'server' => RigmeshMcpServer::SERVER_NAME,
                    'auth_required' => true,
                ], JSON_UNESCAPED_SLASHES);
                $this->send($conn, 200, 'OK', 'application/json', $payload);

                return;
            }

            $providedToken = $this->extractToken($headers, $query);
            if ($providedToken === '' || !hash_equals($this->token, $providedToken)) {
                $this->send($conn, 401, 'Unauthorized', 'application/json', '{"error":"invalid or missing bearer token"}', [
                    'WWW-Authenticate' => 'Bearer realm="rigmesh-mcp"',
                ]);

                return;
            }

            if ($path !== '/mcp' || $method !== 'POST') {
                $this->send($conn, 404, 'Not Found', 'application/json', '{"error":"expected POST /mcp"}');

                return;
            }

            $response = $this->mcpServer->handleLine($body);
            if ($response === null) {
                $this->send($conn, 202, 'Accepted', 'application/json', '');

                return;
            }
            $this->send($conn, 200, 'OK', 'application/json', $response);
        });
    }

    /**
     * @param array<string, string> $headers
     * @param array<string, mixed> $query
     */
    private function extractToken(array $headers, array $query): string
    {
        $auth = $headers['authorization'] ?? '';
        if (stripos($auth, 'Bearer ') === 0) {
            return trim(substr($auth, 7));
        }
        if (isset($query['token']) && is_string($query['token'])) {
            return trim($query['token']);
        }

        return '';
    }

    /**
     * @param array<string, string> $extraHeaders
     */
    private function send(
        ConnectionInterface $conn,
        int $code,
        string $reason,
        string $contentType,
        string $body,
        array $extraHeaders = [],
    ): void {
        $resp = "HTTP/1.1 {$code} {$reason}\r\n"
            . "Content-Type: {$contentType}\r\n"
            . 'Content-Length: ' . strlen($body) . "\r\n"
            . "Cache-Control: no-store\r\n"
            . "X-Content-Type-Options: nosniff\r\n"
            . "Connection: close\r\n";
        foreach ($extraHeaders as $k => $v) {
            $resp .= "{$k}: {$v}\r\n";
        }
        $resp .= "\r\n" . $body;
        $conn->end($resp);
    }
}
