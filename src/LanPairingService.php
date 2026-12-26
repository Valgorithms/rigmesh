<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh;

use InvalidArgumentException;
use JsonException;
use RuntimeException;
use Socket;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\PeerTrustTier;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\TrustedPeer;
use Valgorithms\Rigmesh\Security\TrustStore;

/**
 * Zero-copy LAN auto-discovery and mutually authenticated 6-digit PIN pairing (RMLP v1).
 *
 * Security invariants:
 * - Never transmits IP addresses, hostnames, secrets, or plaintext PINs in wire payloads.
 * - Peer IP addresses are derived strictly from observed UDP source addresses.
 * - Client proves knowledge of the PBKDF2-derived PIN key first (no offline PIN oracle).
 * - Enforces a strict 5-attempt lockout per pairing window and single-use 30s challenges.
 */
final class LanPairingService
{
    public const int DEFAULT_DISCOVERY_PORT = 45121;
    public const string WIRE_MAGIC = 'RMLP';
    public const int PROTOCOL_VERSION = 1;
    public const int MAX_PACKET_BYTES = 4096;
    public const int PBKDF2_ITERATIONS = 50_000;
    public const int MAX_PIN_ATTEMPTS = 5;
    public const int DEFAULT_WINDOW_SECONDS = 300;
    public const int CHALLENGE_TTL_SECONDS = 30;
    public const int MAX_PENDING_CHALLENGES = 16;

    public const string DISCOVERY_MODE_OFF = 'off';
    public const string DISCOVERY_MODE_PAIRED_ONLY = 'paired_only';
    public const string DISCOVERY_MODE_ALL = 'all';

    /** @var list<string> */
    public const array DEFAULT_SCOPES = [
        'compute',
        'input_gamepad',
        'input_keyboard',
        'input_pointer',
        'observe',
        'stream_view',
    ];

    private ?string $activePin = null;
    private int $windowExpiresAtUnix = 0;
    private int $attemptsLeft = 0;
    private bool $windowFromDisk = false;
    private string $discoveryMode = self::DISCOVERY_MODE_ALL;

    /**
     * @var array<string, array{
     *     challenge_id: string,
     *     client_peer_id: string,
     *     client_public_key: string,
     *     client_label: string,
     *     client_os_env: string,
     *     client_service_port: int,
     *     client_scopes: list<string>,
     *     client_nonce: string,
     *     host_nonce: string,
     *     pair_key: string,
     *     expires_at_unix: int
     * }>
     */
    private array $pendingChallenges = [];

    /** @var list<string> */
    private readonly array $offeredScopes;
    private readonly string $label;

    /**
     * @param list<string> $offeredScopes
     */
    public function __construct(
        private readonly DeviceIdentity $identity,
        private readonly PersistentNodeState $state,
        private readonly TrustStore $trustStore,
        string $label = 'rigmesh-node',
        private readonly OsEnvironment $osEnv = OsEnvironment::LinuxNative,
        private readonly int $servicePort = 45120,
        array $offeredScopes = self::DEFAULT_SCOPES,
    ) {
        $this->label = self::sanitizeWireLabel($label);
        $normalized = self::normalizeScopes($offeredScopes);
        $this->offeredScopes = $normalized !== [] ? $normalized : ['compute', 'observe'];
    }

    public static function generatePin(): string
    {
        return sprintf('%06d', random_int(0, 999_999));
    }

    public static function normalizePin(string $pin): string
    {
        $clean = (string) preg_replace('/[\s-]+/', '', $pin);
        if (preg_match('/^[0-9]{6}$/', $clean) !== 1) {
            throw new InvalidArgumentException('PIN must be exactly 6 digits.');
        }

        return $clean;
    }

    public static function formatPin(string $pin): string
    {
        $digits = self::normalizePin($pin);

        return substr($digits, 0, 3) . ' ' . substr($digits, 3, 3);
    }

    /**
     * @param array<mixed> $scopes
     * @return list<string>
     */
    public static function normalizeScopes(array $scopes): array
    {
        $out = [];
        foreach ($scopes as $scope) {
            $s = strtolower(trim((string) $scope));
            if ($s !== '' && !in_array($s, $out, true)) {
                $out[] = $s;
            }
        }
        sort($out, SORT_STRING);

        return $out;
    }

    public static function sanitizeWireLabel(string $label): string
    {
        $trimmed = trim($label);
        if ($trimmed === '') {
            return 'rigmesh-node';
        }
        $clean = str_replace(['|', "\r", "\n"], '-', $trimmed);
        $clean = PrivacySanitizer::sanitizeString($clean);

        return substr($clean, 0, 64);
    }

    /**
     * @param array<string, mixed> $message
     */
    public static function encodePacket(array $message): string
    {
        $payload = ['v' => self::PROTOCOL_VERSION, ...$message];
        $json = json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        $packet = self::WIRE_MAGIC . $json;
        if (strlen($packet) > self::MAX_PACKET_BYTES) {
            throw new InvalidArgumentException('RMLP packet exceeds maximum allowed size.');
        }

        return $packet;
    }

    /**
     * @return array<string, mixed>|null
     */
    public static function decodePacket(string $raw): ?array
    {
        $len = strlen($raw);
        if ($len <= 4 || $len > self::MAX_PACKET_BYTES) {
            return null;
        }
        if (!str_starts_with($raw, self::WIRE_MAGIC)) {
            return null;
        }

        try {
            $decoded = json_decode(substr($raw, 4), true, 16, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return null;
        }

        if (!is_array($decoded) || (int) ($decoded['v'] ?? 0) !== self::PROTOCOL_VERSION || !is_string($decoded['type'] ?? null)) {
            return null;
        }

        return $decoded;
    }

    public static function announceTranscript(
        string $peerId,
        string $publicKeyB64,
        string $label,
        string $osEnv,
        int $servicePort,
        bool $pairingOpen,
        string $nonceB64,
    ): string {
        return implode('|', [
            'RIGMESH-LAN-ANNOUNCE-V1',
            $peerId,
            $publicKeyB64,
            $label,
            $osEnv,
            (string) $servicePort,
            $pairingOpen ? '1' : '0',
            $nonceB64,
        ]);
    }

    /**
     * @param list<string> $clientScopes
     */
    public static function pairInitTranscript(
        string $clientPeerId,
        string $clientPublicKeyB64,
        string $clientLabel,
        string $clientOsEnv,
        int $clientServicePort,
        array $clientScopes,
        string $clientNonceB64,
    ): string {
        return implode('|', [
            'RIGMESH-LAN-PAIR-INIT-V1',
            $clientPeerId,
            $clientPublicKeyB64,
            $clientLabel,
            $clientOsEnv,
            (string) $clientServicePort,
            implode(',', self::normalizeScopes($clientScopes)),
            $clientNonceB64,
        ]);
    }

    /**
     * @param list<string> $hostScopes
     */
    public static function pairChallengeTranscript(
        string $challengeId,
        string $hostPeerId,
        string $hostPublicKeyB64,
        string $hostLabel,
        string $hostOsEnv,
        int $hostServicePort,
        array $hostScopes,
        string $hostNonceB64,
        string $clientNonceB64,
    ): string {
        return implode('|', [
            'RIGMESH-LAN-PAIR-CHALLENGE-V1',
            $challengeId,
            $hostPeerId,
            $hostPublicKeyB64,
            $hostLabel,
            $hostOsEnv,
            (string) $hostServicePort,
            implode(',', self::normalizeScopes($hostScopes)),
            $hostNonceB64,
            $clientNonceB64,
        ]);
    }

    public static function pairConfirmTranscript(
        string $challengeId,
        string $clientPeerId,
        string $clientProofB64,
    ): string {
        return implode('|', [
            'RIGMESH-LAN-PAIR-CONFIRM-V1',
            $challengeId,
            $clientPeerId,
            $clientProofB64,
        ]);
    }

    public static function pairAckTranscript(
        string $challengeId,
        string $hostPeerId,
        string $hostProofB64,
    ): string {
        return implode('|', [
            'RIGMESH-LAN-PAIR-ACK-V1',
            $challengeId,
            $hostPeerId,
            $hostProofB64,
        ]);
    }

    public static function derivePairKey(
        string $pin,
        string $clientPeerId,
        string $hostPeerId,
        string $clientNonceRaw,
        string $hostNonceRaw,
    ): string {
        $pinDigits = self::normalizePin($pin);
        $salt = 'RIGMESH-LAN-PIN-V1|' . $clientPeerId . '|' . $hostPeerId . '|' . $clientNonceRaw . $hostNonceRaw;

        return hash_pbkdf2('sha256', $pinDigits, $salt, self::PBKDF2_ITERATIONS, 32, true);
    }

    public static function computeClientProof(
        string $pairKey,
        string $challengeId,
        string $clientPeerId,
        string $hostPeerId,
    ): string {
        return hash_hmac('sha256', 'CLIENT-PROOF|' . $challengeId . '|' . $clientPeerId . '|' . $hostPeerId, $pairKey, true);
    }

    public static function computeHostProof(
        string $pairKey,
        string $challengeId,
        string $hostPeerId,
        string $clientPeerId,
    ): string {
        return hash_hmac('sha256', 'HOST-PROOF|' . $challengeId . '|' . $hostPeerId . '|' . $clientPeerId, $pairKey, true);
    }

    /**
     * @return array<string, mixed>
     */
    public static function buildDiscoverProbe(
        DeviceIdentity $identity,
        string $label,
        OsEnvironment $osEnv,
        string $nonceB64,
        int $servicePort = 45120,
    ): array {
        return [
            'v' => self::PROTOCOL_VERSION,
            'type' => 'discover_probe',
            'nonce_b64' => $nonceB64,
            'peer_id' => $identity->peerId,
            'label' => self::sanitizeWireLabel($label),
            'os_env' => $osEnv->value,
            'service_port' => $servicePort,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public static function buildDiscoverAnnounce(
        DeviceIdentity $identity,
        string $label,
        OsEnvironment $osEnv,
        int $servicePort,
        bool $pairingOpen,
        int $pairingExpiresInSec,
        string $nonceB64,
    ): array {
        $pubB64 = base64_encode($identity->publicKey);
        $safeLabel = self::sanitizeWireLabel($label);
        $transcript = self::announceTranscript(
            $identity->peerId,
            $pubB64,
            $safeLabel,
            $osEnv->value,
            $servicePort,
            $pairingOpen,
            $nonceB64,
        );

        return [
            'v' => self::PROTOCOL_VERSION,
            'type' => 'discover_announce',
            'nonce_b64' => $nonceB64,
            'peer_id' => $identity->peerId,
            'public_key_b64' => $pubB64,
            'label' => $safeLabel,
            'os_env' => $osEnv->value,
            'service_port' => $servicePort,
            'pairing_open' => $pairingOpen,
            'pairing_expires_in_sec' => max(0, $pairingExpiresInSec),
            'sig_b64' => base64_encode($identity->sign($transcript)),
        ];
    }

    /**
     * @param array<string, mixed> $msg
     */
    public static function verifyDiscoverAnnounce(array $msg, ?string $expectedNonceB64 = null): bool
    {
        if (($msg['type'] ?? null) !== 'discover_announce') {
            return false;
        }
        $nonceB64 = (string) ($msg['nonce_b64'] ?? '');
        if ($expectedNonceB64 !== null && !hash_equals($expectedNonceB64, $nonceB64)) {
            return false;
        }
        $peerId = trim((string) ($msg['peer_id'] ?? ''));
        $pubB64 = trim((string) ($msg['public_key_b64'] ?? ''));
        $sigB64 = trim((string) ($msg['sig_b64'] ?? ''));
        $label = (string) ($msg['label'] ?? '');
        $osEnv = (string) ($msg['os_env'] ?? '');
        $servicePort = (int) ($msg['service_port'] ?? 0);
        $pairingOpen = (bool) ($msg['pairing_open'] ?? false);

        if ($peerId === '' || $pubB64 === '' || $sigB64 === '' || $servicePort < 0 || $servicePort > 65535) {
            return false;
        }

        $pubKey = self::decodeBase64Strict($pubB64);
        $sig = self::decodeBase64Strict($sigB64);
        if ($pubKey === null || strlen($pubKey) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES || $sig === null || strlen($sig) !== SODIUM_CRYPTO_SIGN_BYTES) {
            return false;
        }

        $derivedPeerId = DeviceIdentity::peerIdFromPublicKey($pubKey);
        if (!hash_equals($derivedPeerId, $peerId)) {
            return false;
        }

        $transcript = self::announceTranscript($peerId, $pubB64, $label, $osEnv, $servicePort, $pairingOpen, $nonceB64);

        return DeviceIdentity::verify($transcript, $sig, $pubKey);
    }

    /**
     * @return array{pin: string, formatted_pin: string, expires_at_unix: int, attempts_left: int}
     */
    public function openPairingWindow(
        ?string $pin = null,
        int $ttlSeconds = self::DEFAULT_WINDOW_SECONDS,
        int $maxAttempts = self::MAX_PIN_ATTEMPTS,
        bool $persistWindowFile = false,
        ?int $nowUnix = null,
    ): array {
        $now = $nowUnix ?? time();
        $digits = $pin !== null ? self::normalizePin($pin) : self::generatePin();
        $expiresAt = $now + max(10, $ttlSeconds);
        $attempts = max(1, $maxAttempts);

        $this->activePin = $digits;
        $this->windowExpiresAtUnix = $expiresAt;
        $this->attemptsLeft = $attempts;
        $this->windowFromDisk = $persistWindowFile;
        $this->pendingChallenges = [];

        if ($persistWindowFile) {
            $this->state->savePairingWindow($digits, $expiresAt, $attempts, $this->label);
        }

        return [
            'pin' => $digits,
            'formatted_pin' => self::formatPin($digits),
            'expires_at_unix' => $expiresAt,
            'attempts_left' => $attempts,
        ];
    }

    public function syncPairingWindowFromDisk(?int $nowUnix = null): void
    {
        $now = $nowUnix ?? time();
        $disk = $this->state->loadPairingWindow($now);
        if ($disk === null) {
            if ($this->windowFromDisk) {
                $this->closePairingWindow(clearDisk: false);
            } elseif ($this->activePin !== null && $now >= $this->windowExpiresAtUnix) {
                $this->closePairingWindow(clearDisk: false);
            }

            return;
        }

        $changed = $this->activePin !== $disk['pin']
            || $this->windowExpiresAtUnix !== $disk['expires_at_unix']
            || !$this->windowFromDisk;

        if ($changed) {
            $this->pendingChallenges = [];
        }
        $this->activePin = $disk['pin'];
        $this->windowExpiresAtUnix = $disk['expires_at_unix'];
        $this->attemptsLeft = $disk['attempts_left'];
        $this->windowFromDisk = true;
    }

    public function isPairingOpen(?int $nowUnix = null): bool
    {
        $now = $nowUnix ?? time();
        if ($this->activePin === null) {
            return false;
        }
        if ($now >= $this->windowExpiresAtUnix || $this->attemptsLeft <= 0) {
            $this->closePairingWindow(clearDisk: $this->windowFromDisk);

            return false;
        }

        return true;
    }

    public function remainingWindowSeconds(?int $nowUnix = null): int
    {
        $now = $nowUnix ?? time();
        if (!$this->isPairingOpen($now)) {
            return 0;
        }

        return max(0, $this->windowExpiresAtUnix - $now);
    }

    public function closePairingWindow(bool $clearDisk = true): void
    {
        $this->activePin = null;
        $this->windowExpiresAtUnix = 0;
        $this->attemptsLeft = 0;
        $this->pendingChallenges = [];
        if ($clearDisk && $this->windowFromDisk) {
            $this->state->clearPairingWindow();
        }
        $this->windowFromDisk = false;
    }

    /**
     * @return array{open: bool, formatted_pin: ?string, remaining_seconds: int, attempts_left: int, expires_at_unix: int}
     */
    public function activePairingStatus(?int $nowUnix = null): array
    {
        $now = $nowUnix ?? time();
        if (!$this->isPairingOpen($now) || $this->activePin === null) {
            return [
                'open' => false,
                'formatted_pin' => null,
                'remaining_seconds' => 0,
                'attempts_left' => 0,
                'expires_at_unix' => 0,
            ];
        }

        return [
            'open' => true,
            'formatted_pin' => self::formatPin($this->activePin),
            'remaining_seconds' => max(0, $this->windowExpiresAtUnix - $now),
            'attempts_left' => $this->attemptsLeft,
            'expires_at_unix' => $this->windowExpiresAtUnix,
        ];
    }

    /**
     * Handle an inbound RMLP UDP datagram.
     *
     * @return array{packet: string, paired_peer: ?TrustedPeer, paired_endpoint: ?string}|null
     */
    public function handleDatagram(
        string $raw,
        string $sourceIp,
        int $sourcePort,
        ?int $nowUnix = null,
    ): ?array {
        $now = $nowUnix ?? time();
        $msg = self::decodePacket($raw);
        if ($msg === null) {
            return null;
        }

        $this->pruneExpiredChallenges($now);

        return match ((string) $msg['type']) {
            'discover_probe' => $this->handleDiscoverProbe($msg, $now),
            'pair_challenge_req' => $this->handlePairChallengeReq($msg, $now),
            'pair_confirm_req' => $this->handlePairConfirmReq($msg, $sourceIp, $now),
            default => null,
        };
    }

    public static function normalizeDiscoveryMode(string $mode): string
    {
        return match (strtolower(trim($mode))) {
            self::DISCOVERY_MODE_OFF => self::DISCOVERY_MODE_OFF,
            self::DISCOVERY_MODE_PAIRED_ONLY => self::DISCOVERY_MODE_PAIRED_ONLY,
            default => self::DISCOVERY_MODE_ALL,
        };
    }

    public function setDiscoveryMode(string $mode): void
    {
        $this->discoveryMode = self::normalizeDiscoveryMode($mode);
    }

    public function discoveryMode(): string
    {
        return $this->discoveryMode;
    }

    /**
     * Refresh saved TCP/UDP endpoints for already-trusted peers from LAN discovery results.
     *
     * @param list<array<string, mixed>> $discoveredPeers
     * @return int Number of paired peer endpoints added or updated.
     */
    public static function refreshPairedEndpoints(
        PersistentNodeState $state,
        TrustStore $trustStore,
        array $discoveredPeers,
    ): int {
        $existing = $state->loadPeerEndpoints();
        $now = time();
        $updated = 0;

        foreach ($discoveredPeers as $entry) {
            if (!is_array($entry)) {
                continue;
            }
            $peerId = trim((string) ($entry['peer_id'] ?? ''));
            $host = trim((string) ($entry['host'] ?? ''), '[] ');
            $port = (int) ($entry['service_port'] ?? 0);
            if ($peerId === '' || $host === '' || $port < 1 || $port > 65535) {
                continue;
            }

            $trusted = $trustStore->get($peerId);
            if ($trusted === null || $trusted->revoked || $trusted->isExpired($now)) {
                continue;
            }

            if (isset($entry['public_key_b64']) && is_string($entry['public_key_b64']) && trim($entry['public_key_b64']) !== '') {
                $pubBytes = self::decodeBase64Strict(trim($entry['public_key_b64']));
                if ($pubBytes === null || !hash_equals($trusted->publicKey, $pubBytes)) {
                    continue;
                }
            }

            $rawEndpoint = str_contains($host, ':') ? "[{$host}]:{$port}" : "{$host}:{$port}";
            $endpoint = PersistentNodeState::normalizeEndpoint($rawEndpoint);
            if ($endpoint === '' || ($existing[$peerId] ?? '') === $endpoint) {
                continue;
            }

            $state->savePeerEndpoint($peerId, $endpoint);
            $existing[$peerId] = $endpoint;
            $updated++;
        }

        return $updated;
    }

    /**
     * @param array<string, mixed> $msg
     * @return array{packet: string, paired_peer: null, paired_endpoint: null}|null
     */
    private function handleDiscoverProbe(array $msg, int $now): ?array
    {
        $nonceB64 = trim((string) ($msg['nonce_b64'] ?? ''));
        $probePeerId = trim((string) ($msg['peer_id'] ?? ''));
        if ($nonceB64 === '' || $probePeerId === $this->identity->peerId) {
            return null;
        }

        $open = $this->isPairingOpen($now);
        if (!$open) {
            if ($this->discoveryMode === self::DISCOVERY_MODE_OFF) {
                return null;
            }
            if ($this->discoveryMode === self::DISCOVERY_MODE_PAIRED_ONLY) {
                if ($probePeerId === '') {
                    return null;
                }
                $trusted = $this->trustStore->get($probePeerId);
                if ($trusted === null || $trusted->revoked || $trusted->isExpired($now)) {
                    return null;
                }
            }
        }

        $remaining = $open ? max(0, $this->windowExpiresAtUnix - $now) : 0;
        $announce = self::buildDiscoverAnnounce(
            $this->identity,
            $this->label,
            $this->osEnv,
            $this->servicePort,
            $open,
            $remaining,
            $nonceB64,
        );

        return [
            'packet' => self::encodePacket($announce),
            'paired_peer' => null,
            'paired_endpoint' => null,
        ];
    }

    /**
     * @param array<string, mixed> $msg
     * @return array{packet: string, paired_peer: null, paired_endpoint: null}
     */
    private function handlePairChallengeReq(array $msg, int $now): array
    {
        if (!$this->isPairingOpen($now) || $this->activePin === null) {
            return $this->errorResponse('pairing_closed');
        }

        $clientPeerId = trim((string) ($msg['client_peer_id'] ?? ''));
        $clientPubB64 = trim((string) ($msg['client_public_key_b64'] ?? ''));
        $clientLabel = (string) ($msg['client_label'] ?? '');
        $clientOsEnv = (string) ($msg['client_os_env'] ?? '');
        $clientServicePort = (int) ($msg['client_service_port'] ?? 0);
        $clientScopesRaw = is_array($msg['client_scopes'] ?? null) ? $msg['client_scopes'] : [];
        $clientScopes = self::normalizeScopes($clientScopesRaw);
        $clientNonceB64 = trim((string) ($msg['client_nonce_b64'] ?? ''));
        $sigB64 = trim((string) ($msg['sig_b64'] ?? ''));

        $clientPub = self::decodeBase64Strict($clientPubB64);
        $clientNonce = self::decodeBase64Strict($clientNonceB64);
        $sig = self::decodeBase64Strict($sigB64);

        if (
            $clientPeerId === ''
            || $clientPub === null
            || strlen($clientPub) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES
            || $clientNonce === null
            || strlen($clientNonce) !== 16
            || $sig === null
            || strlen($sig) !== SODIUM_CRYPTO_SIGN_BYTES
            || $clientServicePort < 0
            || $clientServicePort > 65535
        ) {
            return $this->errorResponse('invalid_signature');
        }

        $derivedPeerId = DeviceIdentity::peerIdFromPublicKey($clientPub);
        if (!hash_equals($derivedPeerId, $clientPeerId)) {
            return $this->errorResponse('invalid_signature');
        }

        $initTranscript = self::pairInitTranscript(
            $clientPeerId,
            $clientPubB64,
            $clientLabel,
            $clientOsEnv,
            $clientServicePort,
            $clientScopes,
            $clientNonceB64,
        );
        if (!DeviceIdentity::verify($initTranscript, $sig, $clientPub)) {
            return $this->errorResponse('invalid_signature');
        }

        if (count($this->pendingChallenges) >= self::MAX_PENDING_CHALLENGES) {
            array_shift($this->pendingChallenges);
        }

        $challengeId = bin2hex(random_bytes(8));
        $hostNonce = random_bytes(16);
        $hostNonceB64 = base64_encode($hostNonce);
        $hostPubB64 = base64_encode($this->identity->publicKey);
        $pairKey = self::derivePairKey(
            $this->activePin,
            $clientPeerId,
            $this->identity->peerId,
            $clientNonce,
            $hostNonce,
        );

        $this->pendingChallenges[$challengeId] = [
            'challenge_id' => $challengeId,
            'client_peer_id' => $clientPeerId,
            'client_public_key' => $clientPub,
            'client_label' => self::sanitizeWireLabel($clientLabel),
            'client_os_env' => $clientOsEnv,
            'client_service_port' => $clientServicePort,
            'client_scopes' => $clientScopes,
            'client_nonce' => $clientNonce,
            'host_nonce' => $hostNonce,
            'pair_key' => $pairKey,
            'expires_at_unix' => $now + self::CHALLENGE_TTL_SECONDS,
        ];

        $challengeTranscript = self::pairChallengeTranscript(
            $challengeId,
            $this->identity->peerId,
            $hostPubB64,
            $this->label,
            $this->osEnv->value,
            $this->servicePort,
            $this->offeredScopes,
            $hostNonceB64,
            $clientNonceB64,
        );

        $resp = [
            'v' => self::PROTOCOL_VERSION,
            'type' => 'pair_challenge_resp',
            'challenge_id' => $challengeId,
            'host_peer_id' => $this->identity->peerId,
            'host_public_key_b64' => $hostPubB64,
            'host_label' => $this->label,
            'host_os_env' => $this->osEnv->value,
            'host_service_port' => $this->servicePort,
            'host_scopes' => $this->offeredScopes,
            'host_nonce_b64' => $hostNonceB64,
            'client_nonce_b64' => $clientNonceB64,
            'sig_b64' => base64_encode($this->identity->sign($challengeTranscript)),
        ];

        return [
            'packet' => self::encodePacket($resp),
            'paired_peer' => null,
            'paired_endpoint' => null,
        ];
    }

    /**
     * @param array<string, mixed> $msg
     * @return array{packet: string, paired_peer: ?TrustedPeer, paired_endpoint: ?string}
     */
    private function handlePairConfirmReq(array $msg, string $sourceIp, int $now): array
    {
        if (!$this->isPairingOpen($now)) {
            return $this->errorResponse('pairing_closed');
        }

        $challengeId = trim((string) ($msg['challenge_id'] ?? ''));
        $challenge = $this->pendingChallenges[$challengeId] ?? null;
        // Single-use: always consume immediately on lookup.
        unset($this->pendingChallenges[$challengeId]);

        if ($challenge === null || $now > $challenge['expires_at_unix']) {
            return $this->errorResponse('challenge_expired');
        }

        $clientPeerId = trim((string) ($msg['client_peer_id'] ?? ''));
        $clientProofB64 = trim((string) ($msg['client_proof_b64'] ?? ''));
        $sigB64 = trim((string) ($msg['sig_b64'] ?? ''));

        $clientProof = self::decodeBase64Strict($clientProofB64);
        $sig = self::decodeBase64Strict($sigB64);
        if (
            !hash_equals($challenge['client_peer_id'], $clientPeerId)
            || $clientProof === null
            || strlen($clientProof) !== 32
            || $sig === null
            || strlen($sig) !== SODIUM_CRYPTO_SIGN_BYTES
        ) {
            return $this->errorResponse('invalid_signature');
        }

        $confirmTranscript = self::pairConfirmTranscript($challengeId, $clientPeerId, $clientProofB64);
        if (!DeviceIdentity::verify($confirmTranscript, $sig, $challenge['client_public_key'])) {
            return $this->errorResponse('invalid_signature');
        }

        $expectedProof = self::computeClientProof(
            $challenge['pair_key'],
            $challengeId,
            $clientPeerId,
            $this->identity->peerId,
        );
        if (!hash_equals($expectedProof, $clientProof)) {
            $this->attemptsLeft = max(0, $this->attemptsLeft - 1);
            if ($this->attemptsLeft <= 0) {
                $this->closePairingWindow(clearDisk: true);

                return $this->errorResponse('pairing_closed', 0);
            }
            if ($this->windowFromDisk && $this->activePin !== null) {
                $this->state->savePairingWindow($this->activePin, $this->windowExpiresAtUnix, $this->attemptsLeft, $this->label);
            }

            return $this->errorResponse('invalid_pin', $this->attemptsLeft);
        }

        $scopes = self::parseCapabilityScopes($challenge['client_scopes']);
        if ($scopes === []) {
            $scopes = [CapabilityScope::Observe, CapabilityScope::Compute];
        }

        $peer = $this->trustStore->trust(
            $challenge['client_public_key'],
            $challenge['client_label'],
            $scopes,
            PeerTrustTier::OwnerDevice,
        );
        $this->state->saveTrustStore($this->trustStore);

        $endpoint = null;
        $cleanIp = trim($sourceIp, '[] ');
        if ($cleanIp !== '' && $challenge['client_service_port'] > 0) {
            $endpoint = str_contains($cleanIp, ':')
                ? "[{$cleanIp}]:{$challenge['client_service_port']}"
                : "{$cleanIp}:{$challenge['client_service_port']}";
            $this->state->savePeerEndpoint($peer->peerId, $endpoint);
        }

        $hostProof = self::computeHostProof(
            $challenge['pair_key'],
            $challengeId,
            $this->identity->peerId,
            $clientPeerId,
        );
        $hostProofB64 = base64_encode($hostProof);
        $ackTranscript = self::pairAckTranscript($challengeId, $this->identity->peerId, $hostProofB64);

        $resp = [
            'v' => self::PROTOCOL_VERSION,
            'type' => 'pair_confirm_resp',
            'challenge_id' => $challengeId,
            'ok' => true,
            'host_peer_id' => $this->identity->peerId,
            'host_proof_b64' => $hostProofB64,
            'sig_b64' => base64_encode($this->identity->sign($ackTranscript)),
        ];

        return [
            'packet' => self::encodePacket($resp),
            'paired_peer' => $peer,
            'paired_endpoint' => $endpoint,
        ];
    }

    /**
     * @return array{packet: string, paired_peer: null, paired_endpoint: null}
     */
    private function errorResponse(string $error, ?int $attemptsLeft = null): array
    {
        $payload = [
            'v' => self::PROTOCOL_VERSION,
            'type' => 'pair_error',
            'error' => $error,
        ];
        if ($attemptsLeft !== null) {
            $payload['attempts_left'] = $attemptsLeft;
        }

        return [
            'packet' => self::encodePacket($payload),
            'paired_peer' => null,
            'paired_endpoint' => null,
        ];
    }

    private function pruneExpiredChallenges(int $now): void
    {
        foreach ($this->pendingChallenges as $id => $entry) {
            if ($now > $entry['expires_at_unix']) {
                unset($this->pendingChallenges[$id]);
            }
        }
    }

    /**
     * Compute global and per-interface directed IPv4 broadcast targets.
     *
     * @return list<string>
     */
    public static function discoverBroadcastTargets(): array
    {
        $targets = ['255.255.255.255'];
        if (function_exists('net_get_interfaces')) {
            $ifaces = @net_get_interfaces();
            if (is_array($ifaces)) {
                foreach ($ifaces as $iface) {
                    if (!is_array($iface) || empty($iface['up'])) {
                        continue;
                    }
                    $unicast = is_array($iface['unicast'] ?? null) ? $iface['unicast'] : [];
                    foreach ($unicast as $entry) {
                        if (!is_array($entry)) {
                            continue;
                        }
                        $ip = $entry['address'] ?? '';
                        $mask = $entry['netmask'] ?? '';
                        if (!is_string($ip) || !is_string($mask) || $ip === '' || $mask === '') {
                            continue;
                        }
                        if (str_starts_with($ip, '127.') || filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
                            continue;
                        }
                        $ipLong = ip2long($ip);
                        $maskLong = ip2long($mask);
                        if ($ipLong === false || $maskLong === false) {
                            continue;
                        }
                        $bcast = long2ip(($ipLong & $maskLong) | (~$maskLong & 0xFFFFFFFF));
                        if (is_string($bcast) && $bcast !== '' && !in_array($bcast, $targets, true)) {
                            $targets[] = $bcast;
                        }
                    }
                }
            }
        }

        return $targets;
    }

    /**
     * Discover nearby Rigmesh peers over UDP LAN broadcast (or explicit target hosts for testing/routed subnets).
     *
     * @param list<string> $explicitTargets
     * @return list<array{
     *     peer_id: string,
     *     public_key_b64: string,
     *     label: string,
     *     os_env: string,
     *     host: string,
     *     service_port: int,
     *     discovery_port: int,
     *     pairing_open: bool,
     *     pairing_expires_in_sec: int
     * }>
     */
    public static function discoverPeers(
        DeviceIdentity $identity,
        string $label,
        OsEnvironment $osEnv,
        int $discoveryPort = self::DEFAULT_DISCOVERY_PORT,
        float $timeoutSeconds = 2.0,
        array $explicitTargets = [],
        int $localServicePort = 45120,
    ): array {
        $sock = self::createUdpSocket(enableBroadcast: true);
        $nonceB64 = base64_encode(random_bytes(16));
        $probePacket = self::encodePacket(self::buildDiscoverProbe($identity, $label, $osEnv, $nonceB64, $localServicePort));
        $targets = $explicitTargets !== [] ? $explicitTargets : self::discoverBroadcastTargets();

        $sendProbeRound = static function () use ($sock, $probePacket, $targets, $discoveryPort): void {
            foreach ($targets as $target) {
                $clean = trim($target);
                if ($clean === '') {
                    continue;
                }
                @socket_sendto($sock, $probePacket, strlen($probePacket), 0, $clean, $discoveryPort);
            }
        };

        $found = [];
        try {
            $start = microtime(true);
            $deadline = $start + max(0.25, $timeoutSeconds);
            $secondRoundAt = $start + 0.3;
            $sentSecond = false;

            $sendProbeRound();

            while (true) {
                $now = microtime(true);
                if ($now >= $deadline) {
                    break;
                }
                if (!$sentSecond && $now >= $secondRoundAt) {
                    $sentSecond = true;
                    $sendProbeRound();
                }

                $waitUntil = $sentSecond ? $deadline : min($deadline, $secondRoundAt);
                $rem = max(0.01, $waitUntil - $now);
                $sec = (int) floor($rem);
                $usec = (int) (($rem - $sec) * 1_000_000);

                $read = [$sock];
                $write = null;
                $except = null;
                $ready = @socket_select($read, $write, $except, $sec, $usec);
                if ($ready === false || $ready === 0) {
                    continue;
                }

                $buf = '';
                $fromIp = '';
                $fromPort = 0;
                $bytes = @socket_recvfrom($sock, $buf, self::MAX_PACKET_BYTES, 0, $fromIp, $fromPort);
                if ($bytes === false || $bytes <= 0 || $fromIp === '') {
                    continue;
                }

                $msg = self::decodePacket($buf);
                if ($msg === null || !self::verifyDiscoverAnnounce($msg, $nonceB64)) {
                    continue;
                }

                $peerId = (string) $msg['peer_id'];
                if ($peerId === $identity->peerId) {
                    continue;
                }

                $found[$peerId] = [
                    'peer_id' => $peerId,
                    'public_key_b64' => (string) $msg['public_key_b64'],
                    'label' => (string) ($msg['label'] ?? 'rigmesh-node'),
                    'os_env' => (string) ($msg['os_env'] ?? 'unknown'),
                    'host' => $fromIp,
                    'service_port' => (int) ($msg['service_port'] ?? 45120),
                    'discovery_port' => $fromPort > 0 ? $fromPort : $discoveryPort,
                    'pairing_open' => (bool) ($msg['pairing_open'] ?? false),
                    'pairing_expires_in_sec' => max(0, (int) ($msg['pairing_expires_in_sec'] ?? 0)),
                ];
            }
        } finally {
            @socket_close($sock);
        }

        $peers = array_values($found);
        usort($peers, static function (array $a, array $b): int {
            if ($a['pairing_open'] !== $b['pairing_open']) {
                return $a['pairing_open'] ? -1 : 1;
            }

            return strcmp($a['label'], $b['label']);
        });

        return $peers;
    }

    /**
     * Perform the 3-step mutually authenticated 6-digit PIN pairing handshake against a LAN host.
     *
     * @param list<string> $localScopes
     * @return array{ok: true, peer: TrustedPeer, endpoint: string, host_os_env: string}
     */
    public static function pairWithHost(
        DeviceIdentity $identity,
        PersistentNodeState $state,
        string $localLabel,
        OsEnvironment $localOsEnv,
        string $targetHost,
        int $discoveryPort,
        string $pin,
        ?string $expectedHostPeerId = null,
        int $localServicePort = 45120,
        array $localScopes = self::DEFAULT_SCOPES,
        float $timeoutSeconds = 4.0,
    ): array {
        $pinDigits = self::normalizePin($pin);
        $scopes = self::normalizeScopes($localScopes);
        $safeLabel = self::sanitizeWireLabel($localLabel);
        $clientPubB64 = base64_encode($identity->publicKey);
        $clientNonce = random_bytes(16);
        $clientNonceB64 = base64_encode($clientNonce);

        $initTranscript = self::pairInitTranscript(
            $identity->peerId,
            $clientPubB64,
            $safeLabel,
            $localOsEnv->value,
            $localServicePort,
            $scopes,
            $clientNonceB64,
        );
        $initPacket = self::encodePacket([
            'v' => self::PROTOCOL_VERSION,
            'type' => 'pair_challenge_req',
            'client_peer_id' => $identity->peerId,
            'client_public_key_b64' => $clientPubB64,
            'client_label' => $safeLabel,
            'client_os_env' => $localOsEnv->value,
            'client_service_port' => $localServicePort,
            'client_scopes' => $scopes,
            'client_nonce_b64' => $clientNonceB64,
            'sig_b64' => base64_encode($identity->sign($initTranscript)),
        ]);

        $sock = self::createUdpSocket(enableBroadcast: false);
        try {
            $challenge = self::sendAndAwaitReply($sock, $initPacket, $targetHost, $discoveryPort, $timeoutSeconds, ['pair_challenge_resp', 'pair_error']);
            if ($challenge === null) {
                throw new RuntimeException('Timed out waiting for pairing challenge from host.');
            }
            if ($challenge['type'] === 'pair_error') {
                throw new RuntimeException(self::formatPairingError($challenge));
            }

            $challengeId = trim((string) ($challenge['challenge_id'] ?? ''));
            $hostPeerId = trim((string) ($challenge['host_peer_id'] ?? ''));
            $hostPubB64 = trim((string) ($challenge['host_public_key_b64'] ?? ''));
            $hostLabel = (string) ($challenge['host_label'] ?? 'rigmesh-host');
            $hostOsEnv = (string) ($challenge['host_os_env'] ?? 'unknown');
            $hostServicePort = (int) ($challenge['host_service_port'] ?? 45120);
            $hostScopes = self::normalizeScopes(is_array($challenge['host_scopes'] ?? null) ? $challenge['host_scopes'] : []);
            $hostNonceB64 = trim((string) ($challenge['host_nonce_b64'] ?? ''));
            $echoedClientNonceB64 = trim((string) ($challenge['client_nonce_b64'] ?? ''));
            $hostSigB64 = trim((string) ($challenge['sig_b64'] ?? ''));

            $hostPub = self::decodeBase64Strict($hostPubB64);
            $hostNonce = self::decodeBase64Strict($hostNonceB64);
            $hostSig = self::decodeBase64Strict($hostSigB64);

            if (
                $challengeId === ''
                || $hostPub === null
                || strlen($hostPub) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES
                || $hostNonce === null
                || strlen($hostNonce) !== 16
                || $hostSig === null
                || strlen($hostSig) !== SODIUM_CRYPTO_SIGN_BYTES
                || !hash_equals($clientNonceB64, $echoedClientNonceB64)
                || $hostServicePort <= 0
                || $hostServicePort > 65535
            ) {
                throw new RuntimeException('Host returned an invalid pairing challenge.');
            }

            $derivedHostId = DeviceIdentity::peerIdFromPublicKey($hostPub);
            if (!hash_equals($derivedHostId, $hostPeerId)) {
                throw new RuntimeException('Host peer_id does not match its Ed25519 public key.');
            }
            if ($expectedHostPeerId !== null && !hash_equals($expectedHostPeerId, $hostPeerId)) {
                throw new RuntimeException('Responding host peer_id does not match the selected device.');
            }

            $challengeTranscript = self::pairChallengeTranscript(
                $challengeId,
                $hostPeerId,
                $hostPubB64,
                $hostLabel,
                $hostOsEnv,
                $hostServicePort,
                $hostScopes,
                $hostNonceB64,
                $clientNonceB64,
            );
            if (!DeviceIdentity::verify($challengeTranscript, $hostSig, $hostPub)) {
                throw new RuntimeException('Host pairing challenge signature verification failed.');
            }

            $pairKey = self::derivePairKey($pinDigits, $identity->peerId, $hostPeerId, $clientNonce, $hostNonce);
            $clientProof = self::computeClientProof($pairKey, $challengeId, $identity->peerId, $hostPeerId);
            $clientProofB64 = base64_encode($clientProof);
            $confirmTranscript = self::pairConfirmTranscript($challengeId, $identity->peerId, $clientProofB64);

            $confirmPacket = self::encodePacket([
                'v' => self::PROTOCOL_VERSION,
                'type' => 'pair_confirm_req',
                'challenge_id' => $challengeId,
                'client_peer_id' => $identity->peerId,
                'client_proof_b64' => $clientProofB64,
                'sig_b64' => base64_encode($identity->sign($confirmTranscript)),
            ]);

            $ack = self::sendAndAwaitReply($sock, $confirmPacket, $targetHost, $discoveryPort, $timeoutSeconds, ['pair_confirm_resp', 'pair_error']);
            if ($ack === null) {
                throw new RuntimeException('Timed out waiting for pairing confirmation from host.');
            }
            if ($ack['type'] === 'pair_error') {
                throw new RuntimeException(self::formatPairingError($ack));
            }

            $ackChallengeId = trim((string) ($ack['challenge_id'] ?? ''));
            $ackHostPeerId = trim((string) ($ack['host_peer_id'] ?? ''));
            $hostProofB64 = trim((string) ($ack['host_proof_b64'] ?? ''));
            $ackSigB64 = trim((string) ($ack['sig_b64'] ?? ''));

            $hostProof = self::decodeBase64Strict($hostProofB64);
            $ackSig = self::decodeBase64Strict($ackSigB64);
            if (
                ($ack['ok'] ?? false) !== true
                || !hash_equals($challengeId, $ackChallengeId)
                || !hash_equals($hostPeerId, $ackHostPeerId)
                || $hostProof === null
                || strlen($hostProof) !== 32
                || $ackSig === null
                || strlen($ackSig) !== SODIUM_CRYPTO_SIGN_BYTES
            ) {
                throw new RuntimeException('Host returned an invalid pairing acknowledgement.');
            }

            $ackTranscript = self::pairAckTranscript($challengeId, $hostPeerId, $hostProofB64);
            if (!DeviceIdentity::verify($ackTranscript, $ackSig, $hostPub)) {
                throw new RuntimeException('Host pairing acknowledgement signature verification failed.');
            }

            $expectedHostProof = self::computeHostProof($pairKey, $challengeId, $hostPeerId, $identity->peerId);
            if (!hash_equals($expectedHostProof, $hostProof)) {
                throw new RuntimeException('Host PIN proof verification failed.');
            }

            $parsedScopes = self::parseCapabilityScopes($hostScopes);
            if ($parsedScopes === []) {
                $parsedScopes = [CapabilityScope::Observe, CapabilityScope::Compute];
            }

            $trustStore = $state->loadTrustStore();
            $peer = $trustStore->trust($hostPub, self::sanitizeWireLabel($hostLabel), $parsedScopes, PeerTrustTier::OwnerDevice);
            $state->saveTrustStore($trustStore);

            $cleanHost = trim($targetHost, '[] ');
            $endpoint = str_contains($cleanHost, ':')
                ? "[{$cleanHost}]:{$hostServicePort}"
                : "{$cleanHost}:{$hostServicePort}";
            $state->savePeerEndpoint($peer->peerId, $endpoint);

            return [
                'ok' => true,
                'peer' => $peer,
                'endpoint' => $endpoint,
                'host_os_env' => $hostOsEnv,
            ];
        } finally {
            @socket_close($sock);
        }
    }

    /**
     * @param array<string, mixed> $msg
     */
    private static function formatPairingError(array $msg): string
    {
        $code = (string) ($msg['error'] ?? 'pairing_failed');
        $attempts = isset($msg['attempts_left']) ? (int) $msg['attempts_left'] : null;

        return match ($code) {
            'pairing_closed' => $attempts === 0
                ? 'Pairing closed after too many wrong PIN attempts. Restart --pair on the host.'
                : 'Pairing window is closed on that host. Start pair-lan or serve --pair there first.',
            'invalid_pin' => $attempts !== null
                ? "Wrong 6-digit PIN ({$attempts} attempt(s) remaining)."
                : 'Wrong 6-digit PIN.',
            'challenge_expired' => 'Pairing challenge expired. Please try again.',
            default => "Pairing rejected ({$code}).",
        };
    }

    /**
     * @param list<string> $expectedTypes
     * @return array<string, mixed>|null
     */
    private static function sendAndAwaitReply(
        Socket $sock,
        string $packet,
        string $host,
        int $port,
        float $timeoutSeconds,
        array $expectedTypes,
    ): ?array {
        $sent = @socket_sendto($sock, $packet, strlen($packet), 0, $host, $port);
        if ($sent === false) {
            throw new RuntimeException('Failed to send pairing UDP packet.');
        }

        $deadline = microtime(true) + max(0.5, $timeoutSeconds);
        while (true) {
            $rem = $deadline - microtime(true);
            if ($rem <= 0.0) {
                return null;
            }
            $sec = (int) floor($rem);
            $usec = (int) (($rem - $sec) * 1_000_000);
            $read = [$sock];
            $write = null;
            $except = null;
            $ready = @socket_select($read, $write, $except, $sec, $usec);
            if ($ready === false || $ready === 0) {
                continue;
            }
            $buf = '';
            $fromIp = '';
            $fromPort = 0;
            $bytes = @socket_recvfrom($sock, $buf, self::MAX_PACKET_BYTES, 0, $fromIp, $fromPort);
            if ($bytes === false || $bytes <= 0) {
                continue;
            }
            $decoded = self::decodePacket($buf);
            if ($decoded !== null && in_array((string) $decoded['type'], $expectedTypes, true)) {
                return $decoded;
            }
        }
    }

    private static function createUdpSocket(bool $enableBroadcast): Socket
    {
        if (!function_exists('socket_create')) {
            throw new RuntimeException('PHP sockets extension is required for LAN discovery and PIN pairing.');
        }
        $sock = @socket_create(AF_INET, SOCK_DGRAM, SOL_UDP);
        if (!$sock instanceof Socket) {
            throw new RuntimeException('Failed to create UDP socket for LAN pairing.');
        }
        @socket_set_option($sock, SOL_SOCKET, SO_REUSEADDR, 1);
        if ($enableBroadcast) {
            @socket_set_option($sock, SOL_SOCKET, SO_BROADCAST, 1);
        }
        if (!@socket_bind($sock, '0.0.0.0', 0)) {
            @socket_close($sock);
            throw new RuntimeException('Failed to bind ephemeral UDP socket for LAN pairing.');
        }

        return $sock;
    }

    private static function decodeBase64Strict(string $raw): ?string
    {
        $clean = (string) preg_replace('/\s+/', '', $raw);
        if ($clean === '') {
            return null;
        }
        $decoded = base64_decode($clean, true);

        return is_string($decoded) ? $decoded : null;
    }

    /**
     * @param list<string> $rawScopes
     * @return list<CapabilityScope>
     */
    private static function parseCapabilityScopes(array $rawScopes): array
    {
        $out = [];
        foreach ($rawScopes as $item) {
            $parsed = CapabilityScope::tryFrom(strtolower(trim($item)));
            if ($parsed !== null && !in_array($parsed, $out, true)) {
                $out[] = $parsed;
            }
        }

        return $out;
    }
}
