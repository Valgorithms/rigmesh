<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh;

use React\Promise\PromiseInterface;
use RuntimeException;
use Valgorithms\Rigmesh\Protocol\Dto\NodeCapabilityProfile;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;
use Valgorithms\Rigmesh\Transport\TransportInterface;

use function React\Promise\reject;

/**
 * Tracks advertised capability profiles, encrypted transports, and transient failure cooldowns
 * for remote peers participating in capability-aware task delegation.
 */
final class PeerCapabilityDirectory
{
    /** @var array<string, array{profile: NodeCapabilityProfile, transport: TransportInterface, failed_until: float}> */
    private array $peers = [];

    public function registerPeer(NodeCapabilityProfile $profile, TransportInterface $transport): void
    {
        $this->peers[$profile->peerId] = [
            'profile' => $profile,
            'transport' => $transport,
            'failed_until' => 0.0,
        ];
    }

    public function updatePeerProfile(NodeCapabilityProfile $profile): void
    {
        if (!isset($this->peers[$profile->peerId])) {
            throw new RuntimeException("Unknown peer '{$profile->peerId}' in capability directory.");
        }
        $this->peers[$profile->peerId]['profile'] = $profile;
    }

    public function unregisterPeer(string $peerId): void
    {
        unset($this->peers[$peerId]);
    }

    public function markPeerFailure(string $peerId, float $cooldownSeconds = 30.0, ?float $nowSeconds = null): void
    {
        if (!isset($this->peers[$peerId])) {
            return;
        }
        $now = $nowSeconds ?? microtime(true);
        $this->peers[$peerId]['failed_until'] = $now + max(0.0, $cooldownSeconds);
    }

    public function clearPeerCooldown(string $peerId): void
    {
        if (isset($this->peers[$peerId])) {
            $this->peers[$peerId]['failed_until'] = 0.0;
        }
    }

    /**
     * @return list<string>
     */
    public function excludedPeerIds(?float $nowSeconds = null): array
    {
        $now = $nowSeconds ?? microtime(true);
        $excluded = [];
        foreach ($this->peers as $peerId => $entry) {
            if ($entry['failed_until'] > $now) {
                $excluded[] = $peerId;
            }
        }

        return $excluded;
    }

    /**
     * @return list<NodeCapabilityProfile>
     */
    public function profiles(): array
    {
        return array_values(array_map(
            static fn (array $entry): NodeCapabilityProfile => $entry['profile'],
            $this->peers,
        ));
    }

    public function transportFor(string $peerId): ?TransportInterface
    {
        return $this->peers[$peerId]['transport'] ?? null;
    }

    /**
     * Query a remote peer's live capability profile over its encrypted transport.
     *
     * @return PromiseInterface<NodeCapabilityProfile>
     */
    public function refreshPeerCapabilities(string $peerId): PromiseInterface
    {
        $transport = $this->transportFor($peerId);
        if ($transport === null) {
            return reject(new RuntimeException("No transport registered for peer '{$peerId}'."));
        }

        return $transport->sendFrame(new Frame(['op' => 'capabilities']))->then(
            function (Frame $reply) use ($peerId): NodeCapabilityProfile {
                if (isset($reply->header['error'])) {
                    throw new RuntimeException(PrivacySanitizer::sanitizeString((string) $reply->header['error']));
                }
                $rawProfile = $reply->header['profile'] ?? null;
                if (!is_array($rawProfile)) {
                    throw new RuntimeException("Peer '{$peerId}' returned invalid capability profile.");
                }
                $profile = NodeCapabilityProfile::fromArray($rawProfile);
                if ($profile->peerId !== '' && $profile->peerId !== $peerId) {
                    throw new RuntimeException("Peer capability profile ID mismatch for '{$peerId}'.");
                }
                $this->updatePeerProfile($profile);

                return $profile;
            }
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function summary(?float $nowSeconds = null): array
    {
        $now = $nowSeconds ?? microtime(true);
        $items = [];
        foreach ($this->peers as $peerId => $entry) {
            $items[] = [
                'peer_id' => $peerId,
                'in_cooldown' => $entry['failed_until'] > $now,
                'profile' => $entry['profile']->toArray(),
            ];
        }

        /** @var array<string, mixed> */
        return PrivacySanitizer::sanitizeArray([
            'peer_count' => count($items),
            'peers' => $items,
        ]);
    }
}
