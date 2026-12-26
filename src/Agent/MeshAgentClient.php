<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Agent;

use React\EventLoop\LoopInterface;
use React\EventLoop\StreamSelectLoop;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\PersistentNodeState;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\PeerTrustTier;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\TrustedPeer;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Transport\TcpTransportClient;
use Valgorithms\Rigmesh\Transport\Wan\UdpTransportClient;

/**
 * Mesh router enabling RigmeshMcpServer (or callers) to invoke agent_* ops on
 * 'local' or any paired peer (by peer_id or case-insensitive label) over encrypted RM01.
 * Prefers TCP transport with automatic UDP fallback.
 */
final class MeshAgentClient
{
    public function __construct(
        private readonly DeviceIdentity $identity,
        private readonly TrustStore $trustStore,
        private readonly PersistentNodeState $state,
        private readonly ?AgentRpcHandler $localHandler = null,
        private readonly float $timeoutSeconds = 10.0,
        private readonly ?LoopInterface $loop = null,
    ) {
    }

    /**
     * Resolve a target string ('local', '', 'self', peer_id, or case-insensitive label).
     *
     * @return array{is_local: bool, peer_id: string, label: string, endpoint: ?string}
     */
    public function resolveTarget(string $target): array
    {
        $clean = trim($target);
        $lower = strtolower($clean);
        if ($clean === '' || $lower === 'local' || $lower === 'self' || $clean === $this->identity->peerId) {
            return [
                'is_local' => true,
                'peer_id' => $this->identity->peerId,
                'label' => 'local',
                'endpoint' => null,
            ];
        }

        $this->state->syncTrustStoreInto($this->trustStore);
        $endpoints = $this->state->loadPeerEndpoints();

        $matched = $this->trustStore->get($clean);
        if ($matched === null) {
            foreach ($this->trustStore->all() as $peer) {
                if (!$peer->revoked && strcasecmp($peer->label, $clean) === 0) {
                    $matched = $peer;
                    break;
                }
            }
        }
        if ($matched === null) {
            throw new RuntimeException("Unknown peer target '{$clean}'.");
        }
        if ($matched->revoked || $matched->isExpired()) {
            throw new RuntimeException("Peer '{$matched->label}' ({$matched->peerId}) is revoked or expired.");
        }
        $endpoint = $endpoints[$matched->peerId] ?? null;
        if ($endpoint === null || $endpoint === '') {
            throw new RuntimeException("No endpoint recorded for peer '{$matched->label}' ({$matched->peerId}).");
        }

        return [
            'is_local' => false,
            'peer_id' => $matched->peerId,
            'label' => $matched->label,
            'endpoint' => $endpoint,
        ];
    }

    /**
     * Invoke an agent_* op synchronously on 'local' or a paired remote peer.
     *
     * @param array<string, mixed> $args
     * @return array<string, mixed>
     */
    public function call(string $target, string $op, array $args = []): array
    {
        $resolved = $this->resolveTarget($target);
        $frame = new Frame(['op' => $op, 'args' => $args]);

        if ($resolved['is_local']) {
            if ($this->localHandler === null) {
                return [
                    'ok' => false,
                    'peer_id' => $this->identity->peerId,
                    'error' => 'Local agent control handler is not configured.',
                ];
            }
            $ownerPeer = new TrustedPeer(
                peerId: $this->identity->peerId,
                publicKey: $this->identity->publicKey,
                label: 'local-owner',
                grantedScopes: CapabilityScope::cases(),
                revoked: false,
                trustTier: PeerTrustTier::OwnerDevice,
            );
            $reply = $this->localHandler->handleFrame($frame, $this->identity->peerId, $ownerPeer);

            return self::normalizeErrorKey(['target' => 'local', 'peer_id' => $this->identity->peerId, ...$reply->header]);
        }

        $endpoint = (string) $resolved['endpoint'];
        $tcpError = null;
        try {
            $reply = $this->sendViaTcp($endpoint, $frame);

            return self::normalizeErrorKey([
                'target' => $resolved['label'],
                'peer_id' => $resolved['peer_id'],
                'transport' => 'tcp',
                ...$reply->header,
            ]);
        } catch (Throwable $e) {
            $tcpError = PrivacySanitizer::sanitizeString($e->getMessage());
            if (self::isApplicationError($tcpError)) {
                return [
                    'ok' => false,
                    'target' => $resolved['label'],
                    'peer_id' => $resolved['peer_id'],
                    'transport' => 'tcp',
                    'error' => $tcpError,
                    'provenance' => Provenance::Measured->value,
                ];
            }
        }

        try {
            $reply = $this->sendViaUdp($endpoint, $frame);

            return self::normalizeErrorKey([
                'target' => $resolved['label'],
                'peer_id' => $resolved['peer_id'],
                'transport' => 'udp',
                ...$reply->header,
            ]);
        } catch (Throwable $udpErr) {
            $udpMsg = PrivacySanitizer::sanitizeString($udpErr->getMessage());

            return [
                'ok' => false,
                'target' => $resolved['label'],
                'peer_id' => $resolved['peer_id'],
                'error' => "Peer unreachable (tcp: {$tcpError}; udp: {$udpMsg})",
                'provenance' => Provenance::Measured->value,
            ];
        }
    }

    /**
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    private static function normalizeErrorKey(array $payload): array
    {
        if (array_key_exists('agent_error', $payload)) {
            $err = $payload['agent_error'];
            unset($payload['agent_error']);
            if (!array_key_exists('error', $payload) || $payload['error'] === null || $payload['error'] === '') {
                $payload['error'] = $err;
            }
        }

        return $payload;
    }

    private static function isApplicationError(string $message): bool
    {
        $lower = strtolower($message);
        foreach (['unsupported op', 'unknown op', 'denied:', 'emergency stop', 'untrusted', 'revoked', 'expired', 'missing required'] as $needle) {
            if (str_contains($lower, $needle)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Probe local node and all trusted peers with endpoints for reachability, RTT, and agent capabilities.
     *
     * @return array<string, mixed>
     */
    public function probeMesh(float $timeoutSeconds = 3.0): array
    {
        $this->state->syncTrustStoreInto($this->trustStore);
        $endpoints = $this->state->loadPeerEndpoints();
        $localInfo = $this->localHandler !== null
            ? $this->call('local', 'agent_info')
            : ['ok' => true, 'peer_id' => $this->identity->peerId, 'label' => 'local', 'agent_attached' => false];

        $peersOut = [];
        $reachable = 0;
        $clampedTimeout = max(0.5, min(15.0, $timeoutSeconds));

        foreach ($this->trustStore->all() as $peer) {
            if ($peer->revoked || $peer->isExpired()) {
                continue;
            }
            $ep = $endpoints[$peer->peerId] ?? '';
            if ($ep === '') {
                $peersOut[] = [
                    'peer_id' => $peer->peerId,
                    'label' => $peer->label,
                    'reachable' => false,
                    'rtt_ms' => null,
                    'error' => 'no endpoint configured',
                    'scopes' => array_map(static fn (CapabilityScope $s): string => $s->value, $peer->grantedScopes),
                    'provenance' => Provenance::Untested->value,
                ];
                continue;
            }

            $startNs = hrtime(true);
            try {
                $reply = $this->sendViaTcp($ep, new Frame(['op' => 'agent_info']), $clampedTimeout);
                $rttMs = round((hrtime(true) - $startNs) / 1_000_000.0, 2);
                $reachable++;
                $peersOut[] = [
                    'peer_id' => $peer->peerId,
                    'label' => $peer->label,
                    'reachable' => true,
                    'rtt_ms' => $rttMs,
                    'agent' => $reply->header,
                    'scopes' => array_map(static fn (CapabilityScope $s): string => $s->value, $peer->grantedScopes),
                    'provenance' => Provenance::Measured->value,
                ];
            } catch (Throwable $e) {
                $peersOut[] = [
                    'peer_id' => $peer->peerId,
                    'label' => $peer->label,
                    'reachable' => false,
                    'rtt_ms' => null,
                    'error' => PrivacySanitizer::sanitizeString($e->getMessage()),
                    'scopes' => array_map(static fn (CapabilityScope $s): string => $s->value, $peer->grantedScopes),
                    'provenance' => Provenance::Measured->value,
                ];
            }
        }

        return [
            'ok' => true,
            'local' => $localInfo,
            'reachable_count' => $reachable,
            'peers' => $peersOut,
            'provenance' => Provenance::Measured->value,
        ];
    }

    private function sendViaTcp(string $endpoint, Frame $frame, ?float $timeout = null): Frame
    {
        $loop = $this->loop ?? new StreamSelectLoop();
        $effTimeout = $timeout ?? $this->timeoutSeconds;
        $uri = str_contains($endpoint, '://') ? $endpoint : 'tcp://' . $endpoint;
        $client = new TcpTransportClient($uri, $this->identity, $this->trustStore, $effTimeout, $loop);

        return $this->awaitPromise($loop, $client->sendFrame($frame), $effTimeout + 0.5);
    }

    private function sendViaUdp(string $endpoint, Frame $frame, ?float $timeout = null): Frame
    {
        $loop = $this->loop ?? new StreamSelectLoop();
        $effTimeout = $timeout ?? $this->timeoutSeconds;
        $client = new UdpTransportClient($endpoint, $this->identity, $this->trustStore, $effTimeout, $loop);
        try {
            return $this->awaitPromise($loop, $client->sendFrame($frame), $effTimeout + 0.5);
        } finally {
            $client->close();
        }
    }

    private function awaitPromise(LoopInterface $loop, \React\Promise\PromiseInterface $promise, float $maxWait): Frame
    {
        $settled = false;
        $result = null;
        $error = null;

        $timer = $loop->addTimer(max(0.2, $maxWait), static function () use (&$settled, &$error, $loop): void {
            if (!$settled) {
                $settled = true;
                $error = new RuntimeException('Mesh agent request timed out.');
                $loop->stop();
            }
        });

        $promise->then(
            static function ($value) use (&$settled, &$result, $loop): void {
                if (!$settled) {
                    $settled = true;
                    $result = $value;
                    $loop->stop();
                }
            },
            static function (Throwable $e) use (&$settled, &$error, $loop): void {
                if (!$settled) {
                    $settled = true;
                    $error = $e;
                    $loop->stop();
                }
            },
        );

        if (!$settled) {
            $loop->run();
        }
        $loop->cancelTimer($timer);

        if ($error !== null) {
            throw $error;
        }
        if (!$result instanceof Frame) {
            throw new RuntimeException('Mesh agent request returned an invalid response.');
        }

        return $result;
    }
}
