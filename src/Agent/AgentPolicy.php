<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Agent;

use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\PeerTrustTier;
use Valgorithms\Rigmesh\Security\TrustedPeer;

/**
 * Policy gate enforcing per-device AI autonomy tiers, Emergency Stop,
 * peer capability scopes, and opt-in clipboard/exec restrictions.
 *
 * Autonomy tiers (default 'off'):
 *   - off:      no AI control allowed (Emergency Stop=true is always allowed)
 *   - observe:  read-only screen, UI tree, window/app listing, jailed file read, audio state, audit
 *   - operator: observe + pointer/keyboard/nav/UI actions, focus/launch/open_url, jailed file write/delete, audio control, allowlisted exec
 *   - full:     operator + arbitrary non-allowlisted / shell exec
 */
final class AgentPolicy
{
    public const string TIER_OFF = 'off';
    public const string TIER_OBSERVE = 'observe';
    public const string TIER_OPERATOR = 'operator';
    public const string TIER_FULL = 'full';

    /** @var list<string> */
    public const array ALL_TIERS = [
        self::TIER_OFF,
        self::TIER_OBSERVE,
        self::TIER_OPERATOR,
        self::TIER_FULL,
    ];

    /** @var list<string> */
    public const array DEFAULT_EXEC_ALLOWLIST = [
        'git',
        'php',
        'composer',
        'node',
        'npm',
        'python',
        'python3',
        'rg',
        'ls',
        'dir',
        'whoami',
    ];

    public static function normalizeTier(?string $tier): string
    {
        $clean = strtolower(trim((string) $tier));

        return in_array($clean, self::ALL_TIERS, true) ? $clean : self::TIER_OFF;
    }

    public static function tierRank(string $tier): int
    {
        return match (self::normalizeTier($tier)) {
            self::TIER_OFF => 0,
            self::TIER_OBSERVE => 1,
            self::TIER_OPERATOR => 2,
            self::TIER_FULL => 3,
        };
    }

    /**
     * @param array<string, mixed> $args
     */
    public static function requiredTierForOp(string $op, array $args = []): string
    {
        return match ($op) {
            'agent_estop' => (($args['stopped'] ?? true) === false) ? self::TIER_OPERATOR : self::TIER_OFF,
            'agent_info',
            'agent_screenshot',
            'agent_ui_tree',
            'agent_clipboard_get',
            'agent_windows_list',
            'agent_apps_list',
            'agent_file_list',
            'agent_file_read',
            'agent_audio_state',
            'agent_audit_tail',
            'agent_audit_verify',
            'agent_doctor' => self::TIER_OBSERVE,
            'agent_ui_action',
            'agent_click',
            'agent_move',
            'agent_drag',
            'agent_scroll',
            'agent_type_text',
            'agent_hotkey',
            'agent_android_nav',
            'agent_clipboard_set',
            'agent_window_focus',
            'agent_launch_app',
            'agent_open_url',
            'agent_file_write',
            'agent_file_delete',
            'agent_audio_control',
            'agent_doctor_fix' => self::TIER_OPERATOR,
            'agent_virtual_session' => match (strtolower(trim((string) ($args['action'] ?? 'status')))) {
                'status', 'uia_list' => self::TIER_OBSERVE,
                'cdp_eval' => self::TIER_FULL,
                default => self::TIER_OPERATOR,
            },
            'agent_exec' => (($args['shell'] ?? false) === true) ? self::TIER_FULL : self::TIER_OPERATOR,
            default => self::TIER_FULL,
        };
    }

    /**
     * @param array<string, mixed> $args
     */
    public static function requiredScopeForOp(string $op, array $args = []): ?CapabilityScope
    {
        return match ($op) {
            'agent_estop' => (($args['stopped'] ?? true) === false) ? CapabilityScope::Control : null,
            'agent_info',
            'agent_windows_list',
            'agent_apps_list',
            'agent_audit_tail',
            'agent_audit_verify',
            'agent_doctor' => CapabilityScope::Observe,
            'agent_screenshot',
            'agent_ui_tree' => CapabilityScope::StreamView,
            'agent_click',
            'agent_move',
            'agent_drag',
            'agent_scroll',
            'agent_ui_action',
            'agent_android_nav' => CapabilityScope::InputPointer,
            'agent_type_text',
            'agent_hotkey' => CapabilityScope::InputKeyboard,
            'agent_clipboard_get',
            'agent_clipboard_set' => CapabilityScope::InputClipboard,
            'agent_window_focus',
            'agent_launch_app',
            'agent_open_url',
            'agent_exec',
            'agent_doctor_fix' => CapabilityScope::Control,
            'agent_virtual_session' => in_array(strtolower(trim((string) ($args['action'] ?? 'status'))), ['status', 'uia_list'], true)
                ? CapabilityScope::Observe
                : CapabilityScope::Control,
            'agent_file_list',
            'agent_file_read' => CapabilityScope::StorageRead,
            'agent_file_write' => CapabilityScope::StorageWrite,
            'agent_file_delete' => CapabilityScope::StorageDelete,
            'agent_audio_state' => CapabilityScope::AudioObserve,
            'agent_audio_control' => CapabilityScope::AudioControl,
            default => CapabilityScope::Control,
        };
    }

    public static function peerSatisfiesScope(TrustedPeer $peer, CapabilityScope $required): bool
    {
        if ($peer->hasScope($required)) {
            return true;
        }
        // Only already-paired owner devices get compatibility mapping for standard LAN scopes;
        // guest peers always require exact scope grants.
        if ($peer->trustTier !== PeerTrustTier::OwnerDevice) {
            return false;
        }

        return match ($required) {
            CapabilityScope::StorageRead,
            CapabilityScope::AudioObserve => $peer->hasScope(CapabilityScope::Observe)
                && $peer->hasScope(CapabilityScope::Compute),
            CapabilityScope::InputClipboard => $peer->hasScope(CapabilityScope::Observe)
                && ($peer->hasScope(CapabilityScope::InputPointer)
                    || $peer->hasScope(CapabilityScope::InputKeyboard)
                    || $peer->hasScope(CapabilityScope::Compute)),
            CapabilityScope::Control,
            CapabilityScope::StorageWrite,
            CapabilityScope::StorageDelete,
            CapabilityScope::AudioControl => $peer->hasScope(CapabilityScope::Compute)
                && ($peer->hasScope(CapabilityScope::InputPointer)
                    || $peer->hasScope(CapabilityScope::InputKeyboard)),
            default => false,
        };
    }

    /**
     * @param array<string, mixed> $args
     * @return array{allowed: bool, reason: string, required_tier: string, required_scope: ?string}
     */
    public static function authorize(
        TrustedPeer $peer,
        string $op,
        string $activeTier,
        bool $emergencyStopped,
        bool $allowClipboard = false,
        array $args = [],
        bool $isAllowlistedExec = true,
    ): array {
        $normTier = self::normalizeTier($activeTier);
        $requiredTier = self::requiredTierForOp($op, $args);
        if ($op === 'agent_exec' && !$isAllowlistedExec) {
            $requiredTier = self::TIER_FULL;
        }
        $requiredScope = self::requiredScopeForOp($op, $args);
        $scopeLabel = $requiredScope?->value;

        if ($peer->revoked || $peer->isExpired()) {
            return [
                'allowed' => false,
                'reason' => 'Peer is revoked or expired.',
                'required_tier' => $requiredTier,
                'required_scope' => $scopeLabel,
            ];
        }

        // Triggering Emergency Stop is always permitted for any trusted peer regardless of tier/estop state.
        if ($op === 'agent_estop' && ($args['stopped'] ?? true) !== false) {
            return [
                'allowed' => true,
                'reason' => 'Emergency Stop trigger permitted.',
                'required_tier' => self::TIER_OFF,
                'required_scope' => null,
            ];
        }

        if ($emergencyStopped) {
            return [
                'allowed' => false,
                'reason' => 'Emergency stop is active on this device.',
                'required_tier' => $requiredTier,
                'required_scope' => $scopeLabel,
            ];
        }

        if (self::tierRank($normTier) < self::tierRank($requiredTier)) {
            $detail = $op === 'agent_exec' && ($args['shell'] ?? false) === true
                ? 'shell execution'
                : ($op === 'agent_exec' && !$isAllowlistedExec ? 'non-allowlisted command execution' : $op);

            return [
                'allowed' => false,
                'reason' => "Denied: {$detail} requires AI autonomy tier '{$requiredTier}', but device tier is '{$normTier}'.",
                'required_tier' => $requiredTier,
                'required_scope' => $scopeLabel,
            ];
        }

        if (($op === 'agent_clipboard_get' || $op === 'agent_clipboard_set') && !$allowClipboard) {
            return [
                'allowed' => false,
                'reason' => 'Denied: clipboard access is disabled by device preferences.',
                'required_tier' => $requiredTier,
                'required_scope' => $scopeLabel,
            ];
        }

        if ($requiredScope !== null && !self::peerSatisfiesScope($peer, $requiredScope)) {
            return [
                'allowed' => false,
                'reason' => "Denied: peer is missing required scope '{$requiredScope->value}'.",
                'required_tier' => $requiredTier,
                'required_scope' => $scopeLabel,
            ];
        }

        return [
            'allowed' => true,
            'reason' => 'ok',
            'required_tier' => $requiredTier,
            'required_scope' => $scopeLabel,
        ];
    }

    /**
     * @param list<mixed> $raw
     * @return list<string>
     */
    public static function normalizeExecAllowlist(array $raw): array
    {
        $out = [];
        foreach ($raw as $item) {
            if (!is_string($item)) {
                continue;
            }
            $base = strtolower(trim(basename(str_replace('\\', '/', $item))));
            $base = (string) preg_replace('/\.(exe|cmd|bat)$/i', '', $base);
            if ($base === '' || strlen($base) > 64 || !preg_match('/^[a-z0-9._-]+$/', $base)) {
                continue;
            }
            if (!in_array($base, $out, true)) {
                $out[] = $base;
            }
            if (count($out) >= 64) {
                break;
            }
        }

        return $out;
    }
}
