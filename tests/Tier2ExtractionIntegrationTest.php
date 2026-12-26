<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use PHPUnit\Framework\TestCase;
use Valgorithms\Rigmesh\LocalRm01WorkerClient;
use Valgorithms\Rigmesh\Mcp\McpSanitizer;
use Valgorithms\Rigmesh\Mcp\McpServer;
use Valgorithms\Rigmesh\Mcp\McpToolDefinition;
use Valgorithms\Rigmesh\StreamAvatar\LoopbackRm01ClientInterface;
use Valgorithms\Rigmesh\StreamAvatar\StreamAvatarBridge;
use Valgorithms\Rigmesh\ViewerWebBridge;
use Valgorithms\Rigmesh\Web\HostClassifier;
use Valgorithms\Rigmesh\Web\LoopbackAuthHelper;
use Valgorithms\Rigmesh\Web\WsFrameCodec;

final class Tier2ExtractionIntegrationTest extends TestCase
{
    public function testExtractedSubmodulesIntegrateWithUmbrellaClasses(): void
    {
        // rigmesh-mcp standalone + umbrella delegation
        $srv = new McpServer([
            new McpToolDefinition('ping_tool', 'Test', [], [], ['type' => 'object', 'properties' => []]),
        ], [
            'ping_tool' => static fn (): array => ['ip' => '192.168.1.9', 'path' => '/var/log/a'],
        ]);
        $reply = json_decode((string) $srv->handleLine('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ping_tool","arguments":{}}}'), true);
        self::assertSame('[REDACTED]', $reply['result']['structuredContent']['ip']);
        self::assertSame('[REDACTED_PATH]', McpSanitizer::sanitizeText('/var/log/a'));

        // rigmesh-web standalone + ViewerWebBridge delegation
        self::assertSame(
            WsFrameCodec::encodeFrame('hi', 0x1),
            ViewerWebBridge::encodeWsFrame('hi', 0x1),
        );
        self::assertSame(
            HostClassifier::isPrivateLanHost('10.2.3.4'),
            ViewerWebBridge::isPrivateLanHost('10.2.3.4'),
        );
        self::assertTrue(LoopbackAuthHelper::verifyToken('abc', 'abc'));

        // rigmesh-stream-avatar interface implemented by LocalRm01WorkerClient
        $client = new LocalRm01WorkerClient('127.0.0.1', 50123, 'tok');
        self::assertInstanceOf(LoopbackRm01ClientInterface::class, $client);
        $bridge = new StreamAvatarBridge($client);
        self::assertSame('127.0.0.1', $bridge->host());
        $bridge->close();
    }
}
