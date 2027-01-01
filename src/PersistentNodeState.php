<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh;

use InvalidArgumentException;
use JsonException;
use RuntimeException;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\PeerTrustTier;
use Valgorithms\Rigmesh\Protocol\HostDomain;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\TrustedPeer;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Agent\AgentPolicy;
use Valgorithms\Rigmesh\Stream\StreamPresets;

/**
 * Persists local Ed25519 identity, paired TrustStore, peer endpoints, and verified hardware features
 * outside the git working tree so pairing and verified capabilities survive restarts and auto-updates.
 */
final class PersistentNodeState
{
    public readonly string $stateDir;

    public function __construct(?string $stateDir = null)
    {
        $resolved = $stateDir !== null && trim($stateDir) !== ''
            ? trim($stateDir)
            : self::defaultStateDir();
        $this->stateDir = rtrim($resolved, '/\\');
    }

    public static function defaultStateDir(): string
    {
        $envDir = getenv('RIGMESH_STATE_DIR');
        if (is_string($envDir) && trim($envDir) !== '') {
            return trim($envDir);
        }

        if (PHP_OS_FAMILY === 'Windows') {
            $localAppData = getenv('LOCALAPPDATA');
            if (is_string($localAppData) && trim($localAppData) !== '') {
                return rtrim($localAppData, '/\\') . DIRECTORY_SEPARATOR . 'Rigmesh' . DIRECTORY_SEPARATOR . 'state';
            }
            $userProfile = getenv('USERPROFILE');
            if (is_string($userProfile) && trim($userProfile) !== '') {
                return rtrim($userProfile, '/\\') . DIRECTORY_SEPARATOR . '.rigmesh' . DIRECTORY_SEPARATOR . 'state';
            }
        }

        $xdg = getenv('XDG_CONFIG_HOME');
        if (is_string($xdg) && trim($xdg) !== '') {
            return rtrim($xdg, '/\\') . DIRECTORY_SEPARATOR . 'rigmesh' . DIRECTORY_SEPARATOR . 'state';
        }
        $home = getenv('HOME');
        if (is_string($home) && trim($home) !== '') {
            return rtrim($home, '/\\') . DIRECTORY_SEPARATOR . '.config' . DIRECTORY_SEPARATOR . 'rigmesh' . DIRECTORY_SEPARATOR . 'state';
        }

        return sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-state';
    }

    public function loadOrCreateIdentity(): DeviceIdentity
    {
        $path = $this->stateDir . DIRECTORY_SEPARATOR . 'identity.json';
        if (is_file($path)) {
            return DeviceIdentity::loadFromFile($path);
        }

        $this->ensureDir();
        $identity = DeviceIdentity::generate();
        $identity->saveToFile($path);

        return $identity;
    }

    public function loadTrustStore(): TrustStore
    {
        $store = new TrustStore();
        $path = $this->stateDir . DIRECTORY_SEPARATOR . 'trust.json';
        if (!is_file($path)) {
            return $store;
        }

        $data = $this->readJsonFile($path);
        $peers = is_array($data['peers'] ?? null) ? $data['peers'] : [];
        foreach ($peers as $row) {
            if (!is_array($row)) {
                continue;
            }
            $pubB64 = (string) ($row['public_key_b64'] ?? '');
            $pubKey = base64_decode($pubB64, true);
            if (!is_string($pubKey) || strlen($pubKey) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
                continue;
            }
            $derivedPeerId = DeviceIdentity::peerIdFromPublicKey($pubKey);
            $claimedPeerId = trim((string) ($row['peer_id'] ?? $derivedPeerId));
            if ($claimedPeerId !== $derivedPeerId) {
                continue;
            }
            $scopes = self::parseScopes(is_array($row['scopes'] ?? null) ? $row['scopes'] : []);
            $tier = PeerTrustTier::tryFrom((string) ($row['trust_tier'] ?? 'owner_device')) ?? PeerTrustTier::OwnerDevice;
            $expires = isset($row['expires_at_unix']) ? (int) $row['expires_at_unix'] : null;
            $apps = [];
            if (is_array($row['allowed_applications'] ?? null)) {
                foreach ($row['allowed_applications'] as $app) {
                    $trimmed = trim((string) $app);
                    if ($trimmed !== '') {
                        $apps[] = $trimmed;
                    }
                }
            }
            $store->trust($pubKey, (string) ($row['label'] ?? 'paired-peer'), $scopes, $tier, $expires, $apps);
            if (($row['revoked'] ?? false) === true) {
                $store->revoke($derivedPeerId);
            }
        }

        return $store;
    }

    public function saveTrustStore(TrustStore $trustStore): void
    {
        $rows = [];
        foreach ($trustStore->all() as $peer) {
            $rows[] = [
                'peer_id' => $peer->peerId,
                'public_key_b64' => base64_encode($peer->publicKey),
                'label' => $peer->label,
                'scopes' => array_map(static fn (CapabilityScope $s): string => $s->value, $peer->grantedScopes),
                'revoked' => $peer->revoked,
                'trust_tier' => $peer->trustTier->value,
                'expires_at_unix' => $peer->expiresAtUnix,
                'allowed_applications' => array_values($peer->allowedApplications),
            ];
        }

        $this->writeJsonFile($this->stateDir . DIRECTORY_SEPARATOR . 'trust.json', [
            'schema' => 'rigmesh.trust.v1',
            'peers' => $rows,
        ]);
    }

    /**
     * Reload trust.json into an active TrustStore so a running daemon picks up newly paired or revoked peers.
     */
    public function syncTrustStoreInto(TrustStore $target): void
    {
        $disk = $this->loadTrustStore();
        $seen = [];
        foreach ($disk->all() as $peer) {
            $seen[$peer->peerId] = true;
            $target->trust(
                $peer->publicKey,
                $peer->label,
                $peer->grantedScopes,
                $peer->trustTier,
                $peer->expiresAtUnix,
                $peer->allowedApplications,
            );
            if ($peer->revoked) {
                $target->revoke($peer->peerId);
            }
        }

        foreach ($target->all() as $existing) {
            if (!isset($seen[$existing->peerId]) && !$existing->revoked) {
                $target->revoke($existing->peerId);
            }
        }
    }

    /**
     * @return array<string, string> peer_id => host:port
     */
    public function loadPeerEndpoints(): array
    {
        $path = $this->stateDir . DIRECTORY_SEPARATOR . 'peers.json';
        if (!is_file($path)) {
            return [];
        }

        $data = $this->readJsonFile($path);
        $raw = is_array($data['endpoints'] ?? null) ? $data['endpoints'] : [];
        $out = [];
        foreach ($raw as $peerId => $endpoint) {
            if (is_string($peerId) && $peerId !== '' && is_string($endpoint)) {
                $clean = self::normalizeEndpoint($endpoint);
                if ($clean !== '') {
                    $out[$peerId] = $clean;
                }
            }
        }

        return $out;
    }

    public function savePeerEndpoint(string $peerId, string $endpoint): void
    {
        $clean = self::normalizeEndpoint($endpoint);
        if ($clean === '') {
            return;
        }
        $endpoints = $this->loadPeerEndpoints();
        $endpoints[$peerId] = $clean;

        $this->writeJsonFile($this->stateDir . DIRECTORY_SEPARATOR . 'peers.json', [
            'schema' => 'rigmesh.peers.v1',
            'endpoints' => $endpoints,
        ]);
    }

    /**
     * @return list<string>
     */
    public function loadVerifiedFeatures(): array
    {
        $path = $this->stateDir . DIRECTORY_SEPARATOR . 'verified_features.json';
        if (!is_file($path)) {
            return [];
        }

        $data = $this->readJsonFile($path);
        $raw = is_array($data['features'] ?? null) ? $data['features'] : [];
        $out = [];
        foreach ($raw as $feature) {
            if (is_string($feature)) {
                $norm = strtolower(trim($feature));
                if ($norm !== '' && !in_array($norm, $out, true)) {
                    $out[] = $norm;
                }
            }
        }

        return $out;
    }

    /**
     * @param list<string> $features
     */
    public function saveVerifiedFeatures(array $features): void
    {
        $norm = [];
        foreach ($features as $feature) {
            $token = strtolower(trim($feature));
            if ($token !== '' && !in_array($token, $norm, true)) {
                $norm[] = $token;
            }
        }

        $this->writeJsonFile($this->stateDir . DIRECTORY_SEPARATOR . 'verified_features.json', [
            'schema' => 'rigmesh.verified_features.v1',
            'updated_at_unix' => time(),
            'features' => $norm,
        ]);
    }

    public function savePairingWindow(
        string $pin,
        int $expiresAtUnix,
        int $attemptsLeft = 5,
        ?string $label = null,
    ): void {
        $digits = LanPairingService::normalizePin($pin);
        $payload = [
            'schema' => 'rigmesh.pairing_window.v1',
            'pin' => $digits,
            'expires_at_unix' => $expiresAtUnix,
            'attempts_left' => max(0, $attemptsLeft),
        ];
        if ($label !== null && trim($label) !== '') {
            $payload['label'] = PrivacySanitizer::sanitizeString(trim($label));
        }

        $this->writeJsonFile($this->stateDir . DIRECTORY_SEPARATOR . 'pairing_window.json', $payload);
    }

    /**
     * @return array{pin: string, expires_at_unix: int, attempts_left: int, label: ?string}|null
     */
    public function loadPairingWindow(?int $nowUnix = null): ?array
    {
        $path = $this->stateDir . DIRECTORY_SEPARATOR . 'pairing_window.json';
        if (!is_file($path)) {
            return null;
        }

        $now = $nowUnix ?? time();
        $data = $this->readJsonFile($path);
        $rawPin = (string) ($data['pin'] ?? '');
        $expiresAt = (int) ($data['expires_at_unix'] ?? 0);
        $attemptsLeft = (int) ($data['attempts_left'] ?? 0);

        if ($expiresAt <= $now || $attemptsLeft <= 0) {
            @unlink($path);

            return null;
        }

        try {
            $pin = LanPairingService::normalizePin($rawPin);
        } catch (InvalidArgumentException) {
            @unlink($path);

            return null;
        }

        $label = isset($data['label']) && is_string($data['label']) && trim($data['label']) !== ''
            ? trim($data['label'])
            : null;

        return [
            'pin' => $pin,
            'expires_at_unix' => $expiresAt,
            'attempts_left' => $attemptsLeft,
            'label' => $label,
        ];
    }

    public function clearPairingWindow(): void
    {
        $path = $this->stateDir . DIRECTORY_SEPARATOR . 'pairing_window.json';
        if (is_file($path)) {
            @unlink($path);
        }
    }

    /**
     * @param list<string>|null $scopes
     * @return array<string, mixed>
     */
    public function createPairingOffer(
        DeviceIdentity $identity,
        string $label = 'rigmesh-node',
        ?array $scopes = null,
        ?string $endpoint = null,
    ): array {
        $effectiveScopes = $scopes !== null && $scopes !== []
            ? array_values(array_unique(array_map(static fn (string $s): string => strtolower(trim($s)), $scopes)))
            : ['observe', 'compute', 'stream_view', 'input_pointer', 'input_gamepad', 'input_keyboard'];
        $offer = [
            'schema' => 'rigmesh.pairing.offer.v1',
            'peer_id' => $identity->peerId,
            'public_key_b64' => base64_encode($identity->publicKey),
            'label' => trim($label) !== '' ? trim($label) : 'rigmesh-node',
            'scopes' => $effectiveScopes,
        ];
        if ($endpoint !== null) {
            $clean = self::normalizeEndpoint($endpoint);
            if ($clean !== '') {
                $offer['endpoint'] = $clean;
            }
        }

        return $offer;
    }

    /**
     * Produce an invite JSON bundle compatible with Android WanInviteClient.parseInviteBundle().
     *
     * @param list<string>|null $scopes
     * @return array<string, mixed>
     */
    public function createAndroidInviteBundle(
        DeviceIdentity $identity,
        string $label,
        string $endpoint,
        ?array $scopes = null,
        int $ttlSeconds = 86_400,
        int $maxBitrateKbps = 12_000,
    ): array {
        $cleanEndpoint = self::normalizeEndpoint($endpoint);
        if ($cleanEndpoint === '') {
            throw new InvalidArgumentException('An endpoint (host:port) is required for --android-invite.');
        }

        $code = implode('-', [
            strtoupper(bin2hex(random_bytes(2))),
            strtoupper(bin2hex(random_bytes(2))),
            strtoupper(bin2hex(random_bytes(2))),
            strtoupper(bin2hex(random_bytes(2))),
        ]);
        $effectiveScopes = $scopes !== null && $scopes !== []
            ? array_values(array_unique(array_map(static fn (string $s): string => strtolower(trim($s)), $scopes)))
            : ['observe', 'compute', 'stream_view', 'input_pointer', 'input_gamepad'];

        return [
            'invite_code' => $code,
            'host_peer_id' => $identity->peerId,
            'host_public_key_b64' => base64_encode($identity->publicKey),
            'host_label' => trim($label) !== '' ? trim($label) : 'rigmesh-host',
            'endpoint' => $cleanEndpoint,
            'scopes' => $effectiveScopes,
            'allowed_applications' => [],
            'max_bitrate_kbps' => max(500, $maxBitrateKbps),
            'expires_at_unix' => time() + max(60, $ttlSeconds),
            'wan_allowed' => true,
        ];
    }

    /**
     * Accept either rigmesh.pairing.offer.v1 JSON or an Android WanInviteClient bundle JSON,
     * verify the Ed25519 peer_id binding, and persist to trust.json and peers.json.
     *
     * @param list<string>|null $scopesOverride
     * @return array{peer: TrustedPeer, endpoint: ?string}
     */
    public function acceptPairingOffer(
        string $json,
        ?string $endpointOverride = null,
        ?string $labelOverride = null,
        ?array $scopesOverride = null,
    ): array {
        $clean = $json;
        if (str_starts_with($clean, "\xEF\xBB\xBF")) {
            $clean = substr($clean, 3);
        }
        $clean = trim($clean);
        if (!str_starts_with($clean, '{')) {
            $start = strpos($clean, '{');
            $end = strrpos($clean, '}');
            if ($start !== false && $end !== false && $end > $start) {
                $clean = substr($clean, $start, $end - $start + 1);
            }
        }
        try {
            $decoded = json_decode($clean, true, 16, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new InvalidArgumentException('Invalid pairing JSON payload.', 0, $e);
        }
        if (!is_array($decoded)) {
            throw new InvalidArgumentException('Pairing payload must be a JSON object.');
        }

        $isInviteBundle = isset($decoded['host_peer_id']) || isset($decoded['host_public_key_b64']);
        $claimedPeerId = trim((string) ($isInviteBundle ? ($decoded['host_peer_id'] ?? '') : ($decoded['peer_id'] ?? '')));
        $pubB64 = trim((string) ($isInviteBundle ? ($decoded['host_public_key_b64'] ?? '') : ($decoded['public_key_b64'] ?? '')));
        $pubKey = base64_decode($pubB64, true);
        if (!is_string($pubKey) || strlen($pubKey) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
            throw new InvalidArgumentException('Invalid Ed25519 public key length in pairing payload.');
        }

        $derivedPeerId = DeviceIdentity::peerIdFromPublicKey($pubKey);
        if ($claimedPeerId === '' || !hash_equals($derivedPeerId, $claimedPeerId)) {
            throw new RuntimeException('Pairing peer_id does not match Ed25519 public key.');
        }

        $rawLabel = $labelOverride !== null && trim($labelOverride) !== ''
            ? trim($labelOverride)
            : trim((string) ($isInviteBundle ? ($decoded['host_label'] ?? 'paired-peer') : ($decoded['label'] ?? 'paired-peer')));
        $label = PrivacySanitizer::sanitizeString($rawLabel !== '' ? $rawLabel : 'paired-peer');

        $rawScopes = $scopesOverride !== null && $scopesOverride !== []
            ? $scopesOverride
            : (is_array($decoded['scopes'] ?? null) ? $decoded['scopes'] : ['observe', 'compute']);
        $scopes = self::parseScopes($rawScopes);
        if ($scopes === []) {
            $scopes = [CapabilityScope::Observe, CapabilityScope::Compute];
        }

        $endpoint = $endpointOverride !== null && trim($endpointOverride) !== ''
            ? self::normalizeEndpoint($endpointOverride)
            : (isset($decoded['endpoint']) && is_string($decoded['endpoint']) ? self::normalizeEndpoint($decoded['endpoint']) : '');

        $store = $this->loadTrustStore();
        $peer = $store->trust($pubKey, $label, $scopes, PeerTrustTier::OwnerDevice);
        $this->saveTrustStore($store);

        if ($endpoint !== '') {
            $this->savePeerEndpoint($peer->peerId, $endpoint);
        }

        return [
            'peer' => $peer,
            'endpoint' => $endpoint !== '' ? $endpoint : null,
        ];
    }

    /**
     * @return array{
     *   live_hid: bool,
     *   default_width: int,
     *   default_height: int,
     *   default_fps: int,
     *   default_bitrate_kbps: int,
     *   default_preset: string,
     *   default_filter: string,
     *   integer_scale: bool,
     *   lan_discovery_mode: string,
     *   auto_refresh_lan_endpoints: bool,
     *   auto_reconnect: bool,
     *   auto_reconnect_peer_id: string,
     *   unattended_control: bool,
     *   last_connected_peer_id: string,
     *   ai_autonomy_tier: string,
     *   agent_allow_clipboard: bool,
     *   agent_file_root: string,
     *   agent_exec_allowlist: list<string>,
     *   host_domain: string,
     *   audio_engine_enabled: bool
     * }
     */
    public function loadDesktopPrefs(): array
    {
        $defaults = [
            'live_hid' => false,
            'default_width' => StreamPresets::DEFAULT_WIDTH,
            'default_height' => StreamPresets::DEFAULT_HEIGHT,
            'default_fps' => 30,
            'default_bitrate_kbps' => 4000,
            'default_preset' => StreamPresets::ID_SMOOTH_DEFAULT,
            'default_filter' => StreamPresets::FILTER_LINEAR,
            'integer_scale' => false,
            'lan_discovery_mode' => LanPairingService::DISCOVERY_MODE_ALL,
            'auto_refresh_lan_endpoints' => true,
            'auto_reconnect' => false,
            'auto_reconnect_peer_id' => '',
            'unattended_control' => false,
            'last_connected_peer_id' => '',
            'ai_autonomy_tier' => AgentPolicy::TIER_OFF,
            'agent_allow_clipboard' => false,
            'agent_file_root' => '',
            'agent_exec_allowlist' => AgentPolicy::DEFAULT_EXEC_ALLOWLIST,
            'host_domain' => '',
            'audio_engine_enabled' => false,
        ];
        $path = $this->stateDir . DIRECTORY_SEPARATOR . 'desktop_prefs.json';
        if (!is_file($path)) {
            return $defaults;
        }
        $data = $this->readJsonFile($path);

        return [
            'live_hid' => (bool) ($data['live_hid'] ?? $defaults['live_hid']),
            'default_width' => max(StreamPresets::MIN_WIDTH, min(StreamPresets::MAX_WIDTH, (int) ($data['default_width'] ?? $defaults['default_width']))),
            'default_height' => max(StreamPresets::MIN_HEIGHT, min(StreamPresets::MAX_HEIGHT, (int) ($data['default_height'] ?? $defaults['default_height']))),
            'default_fps' => max(StreamPresets::MIN_FPS, min(StreamPresets::MAX_FPS, (int) ($data['default_fps'] ?? $defaults['default_fps']))),
            'default_bitrate_kbps' => max(StreamPresets::MIN_BITRATE_KBPS, min(StreamPresets::MAX_BITRATE_KBPS, (int) ($data['default_bitrate_kbps'] ?? $defaults['default_bitrate_kbps']))),
            'default_preset' => StreamPresets::normalizePresetId((string) ($data['default_preset'] ?? $defaults['default_preset'])),
            'default_filter' => StreamPresets::normalizeFilter((string) ($data['default_filter'] ?? $defaults['default_filter'])),
            'integer_scale' => (bool) ($data['integer_scale'] ?? $defaults['integer_scale']),
            'lan_discovery_mode' => LanPairingService::normalizeDiscoveryMode((string) ($data['lan_discovery_mode'] ?? $defaults['lan_discovery_mode'])),
            'auto_refresh_lan_endpoints' => array_key_exists('auto_refresh_lan_endpoints', $data)
                ? (bool) $data['auto_refresh_lan_endpoints']
                : $defaults['auto_refresh_lan_endpoints'],
            'auto_reconnect' => (bool) ($data['auto_reconnect'] ?? $defaults['auto_reconnect']),
            'auto_reconnect_peer_id' => substr(trim((string) ($data['auto_reconnect_peer_id'] ?? $defaults['auto_reconnect_peer_id'])), 0, 64),
            'unattended_control' => (bool) ($data['unattended_control'] ?? $defaults['unattended_control']),
            'last_connected_peer_id' => substr(trim((string) ($data['last_connected_peer_id'] ?? $defaults['last_connected_peer_id'])), 0, 64),
            'ai_autonomy_tier' => AgentPolicy::normalizeTier((string) ($data['ai_autonomy_tier'] ?? $defaults['ai_autonomy_tier'])),
            'agent_allow_clipboard' => (bool) ($data['agent_allow_clipboard'] ?? $defaults['agent_allow_clipboard']),
            'agent_file_root' => substr(trim((string) ($data['agent_file_root'] ?? $defaults['agent_file_root'])), 0, 260),
            'agent_exec_allowlist' => is_array($data['agent_exec_allowlist'] ?? null)
                ? AgentPolicy::normalizeExecAllowlist($data['agent_exec_allowlist'])
                : $defaults['agent_exec_allowlist'],
            'host_domain' => self::normalizeHostDomainPref($data['host_domain'] ?? $defaults['host_domain']),
            'audio_engine_enabled' => (bool) ($data['audio_engine_enabled'] ?? $defaults['audio_engine_enabled']),
        ];
    }

    /**
     * @param array<string, mixed> $prefs
     */
    public function saveDesktopPrefs(array $prefs): void
    {
        $current = $this->loadDesktopPrefs();
        $merged = [
            'schema' => 'rigmesh.desktop_prefs.v1',
            'live_hid' => array_key_exists('live_hid', $prefs) ? (bool) $prefs['live_hid'] : $current['live_hid'],
            'default_width' => array_key_exists('default_width', $prefs)
                ? max(StreamPresets::MIN_WIDTH, min(StreamPresets::MAX_WIDTH, (int) $prefs['default_width']))
                : $current['default_width'],
            'default_height' => array_key_exists('default_height', $prefs)
                ? max(StreamPresets::MIN_HEIGHT, min(StreamPresets::MAX_HEIGHT, (int) $prefs['default_height']))
                : $current['default_height'],
            'default_fps' => array_key_exists('default_fps', $prefs)
                ? max(StreamPresets::MIN_FPS, min(StreamPresets::MAX_FPS, (int) $prefs['default_fps']))
                : $current['default_fps'],
            'default_bitrate_kbps' => array_key_exists('default_bitrate_kbps', $prefs)
                ? max(StreamPresets::MIN_BITRATE_KBPS, min(StreamPresets::MAX_BITRATE_KBPS, (int) $prefs['default_bitrate_kbps']))
                : $current['default_bitrate_kbps'],
            'default_preset' => array_key_exists('default_preset', $prefs)
                ? StreamPresets::normalizePresetId((string) $prefs['default_preset'])
                : $current['default_preset'],
            'default_filter' => array_key_exists('default_filter', $prefs)
                ? StreamPresets::normalizeFilter((string) $prefs['default_filter'])
                : $current['default_filter'],
            'integer_scale' => array_key_exists('integer_scale', $prefs)
                ? (bool) $prefs['integer_scale']
                : $current['integer_scale'],
            'lan_discovery_mode' => array_key_exists('lan_discovery_mode', $prefs)
                ? LanPairingService::normalizeDiscoveryMode((string) $prefs['lan_discovery_mode'])
                : $current['lan_discovery_mode'],
            'auto_refresh_lan_endpoints' => array_key_exists('auto_refresh_lan_endpoints', $prefs)
                ? (bool) $prefs['auto_refresh_lan_endpoints']
                : $current['auto_refresh_lan_endpoints'],
            'auto_reconnect' => array_key_exists('auto_reconnect', $prefs)
                ? (bool) $prefs['auto_reconnect']
                : $current['auto_reconnect'],
            'auto_reconnect_peer_id' => array_key_exists('auto_reconnect_peer_id', $prefs)
                ? substr(trim((string) $prefs['auto_reconnect_peer_id']), 0, 64)
                : $current['auto_reconnect_peer_id'],
            'unattended_control' => array_key_exists('unattended_control', $prefs)
                ? (bool) $prefs['unattended_control']
                : $current['unattended_control'],
            'last_connected_peer_id' => array_key_exists('last_connected_peer_id', $prefs)
                ? substr(trim((string) $prefs['last_connected_peer_id']), 0, 64)
                : $current['last_connected_peer_id'],
            'ai_autonomy_tier' => array_key_exists('ai_autonomy_tier', $prefs)
                ? AgentPolicy::normalizeTier((string) $prefs['ai_autonomy_tier'])
                : $current['ai_autonomy_tier'],
            'agent_allow_clipboard' => array_key_exists('agent_allow_clipboard', $prefs)
                ? (bool) $prefs['agent_allow_clipboard']
                : $current['agent_allow_clipboard'],
            'agent_file_root' => array_key_exists('agent_file_root', $prefs)
                ? substr(trim((string) $prefs['agent_file_root']), 0, 260)
                : $current['agent_file_root'],
            'agent_exec_allowlist' => array_key_exists('agent_exec_allowlist', $prefs) && is_array($prefs['agent_exec_allowlist'])
                ? AgentPolicy::normalizeExecAllowlist($prefs['agent_exec_allowlist'])
                : $current['agent_exec_allowlist'],
            'host_domain' => array_key_exists('host_domain', $prefs)
                ? self::normalizeHostDomainPref($prefs['host_domain'])
                : $current['host_domain'],
            'audio_engine_enabled' => array_key_exists('audio_engine_enabled', $prefs)
                ? (bool) $prefs['audio_engine_enabled']
                : $current['audio_engine_enabled'],
        ];
        $this->writeJsonFile($this->stateDir . DIRECTORY_SEPARATOR . 'desktop_prefs.json', $merged);
    }

    /**
     * Load persisted AudioMixerEngine snapshot (mutes, gains, device bindings, routing matrix, active scene).
     *
     * @return array<string, mixed>|null
     */
    public function loadAudioMixerState(): ?array
    {
        $path = $this->stateDir . DIRECTORY_SEPARATOR . 'audio_mixer.json';
        if (!is_file($path)) {
            return null;
        }
        $data = $this->readJsonFile($path);
        if (!isset($data['strips']) || !is_array($data['strips']) || !isset($data['buses']) || !is_array($data['buses'])) {
            return null;
        }

        return $data;
    }

    /**
     * Persist AudioMixerEngine::exportSnapshot() atomically so mutes and output bindings survive restarts.
     *
     * @param array<string, mixed> $snapshot
     */
    public function saveAudioMixerState(array $snapshot): void
    {
        $this->writeJsonFile($this->stateDir . DIRECTORY_SEPARATOR . 'audio_mixer.json', [
            'schema' => 'rigmesh.audio_mixer.v1',
            'updated_at_unix' => time(),
            ...$snapshot,
        ]);
    }

    private static function normalizeHostDomainPref(mixed $raw): string
    {
        if (!is_string($raw)) {
            return '';
        }
        try {
            return HostDomain::normalize($raw) ?? '';
        } catch (InvalidArgumentException) {
            return '';
        }
    }

    /**
     * @param array<string, mixed> $session
     */
    public function saveDesktopSession(array $session): void
    {
        $payload = [
            'schema' => 'rigmesh.desktop_session.v1',
            'pid' => (int) ($session['pid'] ?? getmypid()),
            'host' => (string) ($session['host'] ?? '127.0.0.1'),
            'port' => (int) ($session['port'] ?? 0),
            'token' => (string) ($session['token'] ?? ''),
            'url' => (string) ($session['url'] ?? ''),
            'version' => (string) ($session['version'] ?? '0.0.0'),
            'head' => (string) ($session['head'] ?? ''),
            'started_at_unix' => (int) ($session['started_at_unix'] ?? time()),
        ];
        $this->writeJsonFile($this->stateDir . DIRECTORY_SEPARATOR . 'desktop-session.json', $payload);
    }

    /**
     * @return array{schema: string, pid: int, host: string, port: int, token: string, url: string, version: string, head: string, started_at_unix: int}|null
     */
    public function loadDesktopSession(): ?array
    {
        $path = $this->stateDir . DIRECTORY_SEPARATOR . 'desktop-session.json';
        if (!is_file($path)) {
            return null;
        }
        $data = $this->readJsonFile($path);
        $port = (int) ($data['port'] ?? 0);
        $token = (string) ($data['token'] ?? '');
        if ($port < 1 || $port > 65535 || $token === '') {
            return null;
        }

        return [
            'schema' => (string) ($data['schema'] ?? 'rigmesh.desktop_session.v1'),
            'pid' => (int) ($data['pid'] ?? 0),
            'host' => (string) ($data['host'] ?? '127.0.0.1'),
            'port' => $port,
            'token' => $token,
            'url' => (string) ($data['url'] ?? "http://127.0.0.1:{$port}/?token={$token}"),
            'version' => (string) ($data['version'] ?? '0.0.0'),
            'head' => (string) ($data['head'] ?? ''),
            'started_at_unix' => (int) ($data['started_at_unix'] ?? 0),
        ];
    }

    public function clearDesktopSession(): void
    {
        $path = $this->stateDir . DIRECTORY_SEPARATOR . 'desktop-session.json';
        if (is_file($path)) {
            @unlink($path);
        }
    }

    public function revokePeer(string $peerId): bool
    {
        $trimmed = trim($peerId);
        if ($trimmed === '') {
            return false;
        }
        $store = $this->loadTrustStore();
        $peer = $store->get($trimmed);
        if ($peer === null) {
            return false;
        }
        $store->revoke($trimmed);
        $this->saveTrustStore($store);

        return true;
    }

    public function updatePeer(string $peerId, ?string $label = null, ?string $endpoint = null): bool
    {
        $trimmed = trim($peerId);
        if ($trimmed === '') {
            return false;
        }
        $store = $this->loadTrustStore();
        $peer = $store->get($trimmed);
        if ($peer === null || $peer->revoked) {
            return false;
        }

        if ($label !== null && trim($label) !== '') {
            $cleanLabel = PrivacySanitizer::sanitizeString(trim($label));
            $store->trust(
                $peer->publicKey,
                $cleanLabel,
                $peer->grantedScopes,
                $peer->trustTier,
                $peer->expiresAtUnix,
                $peer->allowedApplications,
            );
            $this->saveTrustStore($store);
        }

        if ($endpoint !== null) {
            $cleanEp = self::normalizeEndpoint($endpoint);
            if ($cleanEp !== '') {
                $this->savePeerEndpoint($trimmed, $cleanEp);
            }
        }

        return true;
    }

    public static function normalizeEndpoint(string $endpoint): string
    {
        $trimmed = trim($endpoint);
        $trimmed = (string) preg_replace('#^(tcp|udp)://#i', '', $trimmed);

        return rtrim($trimmed, '/');
    }

    /**
     * @param array<mixed> $rawScopes
     * @return list<CapabilityScope>
     */
    private static function parseScopes(array $rawScopes): array
    {
        $out = [];
        foreach ($rawScopes as $item) {
            $parsed = CapabilityScope::tryFrom(strtolower(trim((string) $item)));
            if ($parsed !== null && !in_array($parsed, $out, true)) {
                $out[] = $parsed;
            }
        }

        return $out;
    }

    private function ensureDir(): void
    {
        if (!is_dir($this->stateDir) && !mkdir($this->stateDir, 0700, true) && !is_dir($this->stateDir)) {
            throw new RuntimeException("Failed to create Rigmesh state directory: {$this->stateDir}");
        }
    }

    /**
     * @return array<string, mixed>
     */
    private function readJsonFile(string $path): array
    {
        $raw = @file_get_contents($path);
        if (!is_string($raw)) {
            return [];
        }
        $decoded = json_decode($raw, true);

        return is_array($decoded) ? $decoded : [];
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function writeJsonFile(string $path, array $payload): void
    {
        $this->ensureDir();
        $encoded = json_encode($payload, JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
        $tmp = $path . '.tmp.' . bin2hex(random_bytes(4));
        if (file_put_contents($tmp, $encoded) === false) {
            throw new RuntimeException("Failed to write state file: {$path}");
        }
        @chmod($tmp, 0600);
        if (!rename($tmp, $path)) {
            @unlink($tmp);
            throw new RuntimeException("Failed to finalize state file: {$path}");
        }
        @chmod($path, 0600);
    }
}
