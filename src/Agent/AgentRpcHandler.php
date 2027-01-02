<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Agent;

use InvalidArgumentException;
use Throwable;
use Valgorithms\Rigmesh\Doctor\DoctorRunner;
use Valgorithms\Rigmesh\PersistentNodeState;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;
use Valgorithms\Rigmesh\Security\TrustedPeer;
use Valgorithms\Rigmesh\Security\TrustStore;

/**
 * Policy-enforced, audited RM01 RPC dispatcher for agent_* operations on a desktop node.
 */
final class AgentRpcHandler
{
    /** @var (callable(): ?string)|null */
    private $tierOverrideProvider;

    /** @var (callable(): ?DoctorRunner)|null */
    private $doctorRunnerProvider;

    /**
     * @param (callable(): ?string)|null $tierOverrideProvider optional CLI override for local-only MCP mode
     * @param (callable(): ?DoctorRunner)|null $doctorRunnerProvider optional lazy provider for live bound-port diagnostics
     */
    public function __construct(
        private readonly DesktopAgentRuntime $runtime,
        private readonly AgentAuditLogger $auditLogger,
        private readonly PersistentNodeState $state,
        private readonly TrustStore $trustStore,
        ?callable $tierOverrideProvider = null,
        private readonly ?DoctorRunner $doctorRunner = null,
        ?callable $doctorRunnerProvider = null,
    ) {
        $this->tierOverrideProvider = $tierOverrideProvider;
        $this->doctorRunnerProvider = $doctorRunnerProvider;
    }

    public function auditLogger(): AgentAuditLogger
    {
        return $this->auditLogger;
    }

    public function handleFrame(Frame $frame, string $remotePeerId, ?TrustedPeer $syntheticPeer = null): Frame
    {
        $op = (string) ($frame->header['op'] ?? '');
        $args = is_array($frame->header['args'] ?? null) ? $frame->header['args'] : $frame->header;
        unset($args['op'], $args['req_id']);

        $peer = $syntheticPeer ?? $this->trustStore->get($remotePeerId);
        if ($peer === null) {
            $this->safeRecord($remotePeerId, $op, AgentPolicy::TIER_OFF, false, 'Untrusted peer.', $args);

            return new Frame(['ok' => false, 'agent_error' => 'untrusted peer']);
        }

        $prefs = $this->state->loadDesktopPrefs();
        $this->runtime->setFileRootOverride((string) ($prefs['agent_file_root'] ?? ''));
        $override = $this->tierOverrideProvider !== null ? ($this->tierOverrideProvider)() : null;
        $activeTier = ($override !== null && $override !== '')
            ? AgentPolicy::normalizeTier($override)
            : AgentPolicy::normalizeTier((string) ($prefs['ai_autonomy_tier'] ?? AgentPolicy::TIER_OFF));
        $allowClipboard = (bool) ($prefs['agent_allow_clipboard'] ?? false);
        $allowlist = is_array($prefs['agent_exec_allowlist'] ?? null)
            ? AgentPolicy::normalizeExecAllowlist($prefs['agent_exec_allowlist'])
            : AgentPolicy::DEFAULT_EXEC_ALLOWLIST;

        $isAllowlistedExec = true;
        if ($op === 'agent_exec') {
            $cmdName = (string) ($args['command'] ?? '');
            $isAllowlistedExec = DesktopAgentRuntime::isAllowlistedCommand($cmdName, $allowlist);
        }

        $decision = AgentPolicy::authorize(
            peer: $peer,
            op: $op,
            activeTier: $activeTier,
            emergencyStopped: $this->runtime->isEmergencyStopped(),
            allowClipboard: $allowClipboard,
            args: $args,
            isAllowlistedExec: $isAllowlistedExec,
        );

        $skipAuditOnSuccess = in_array($op, ['agent_audit_tail', 'agent_audit_verify'], true);
        if (!$decision['allowed']) {
            $this->safeRecord($peer->peerId, $op, $activeTier, false, $decision['reason'], $args);

            return new Frame([
                'ok' => false,
                'agent_error' => $decision['reason'],
                'required_tier' => $decision['required_tier'],
                'active_tier' => $activeTier,
            ]);
        }

        try {
            $result = $this->dispatch($op, $args, $peer->peerId, $activeTier, $allowClipboard, $allowlist);
        } catch (InvalidArgumentException $e) {
            $msg = PrivacySanitizer::sanitizeString($e->getMessage());
            $this->safeRecord($peer->peerId, $op, $activeTier, false, $msg, $args);

            return new Frame(['ok' => false, 'agent_error' => $msg]);
        } catch (Throwable $e) {
            $msg = PrivacySanitizer::sanitizeString($e->getMessage());
            $this->safeRecord($peer->peerId, $op, $activeTier, false, $msg, $args);

            return new Frame(['ok' => false, 'agent_error' => $msg]);
        }

        $ok = (bool) ($result['ok'] ?? true);
        $prov = is_string($result['provenance'] ?? null) ? $result['provenance'] : 'measured';
        if (!$skipAuditOnSuccess) {
            $reason = $ok ? 'ok' : (string) ($result['error'] ?? $result['agent_error'] ?? 'failed');
            $this->safeRecord($peer->peerId, $op, $activeTier, $ok, $reason, $args, $prov);
        }
        if (array_key_exists('error', $result)) {
            $errVal = $result['error'];
            unset($result['error']);
            if ($errVal !== null && $errVal !== '') {
                $result['agent_error'] = $errVal;
            }
        }

        return new Frame($result);
    }

    /**
     * @param array<string, mixed> $args
     * @param list<string> $allowlist
     * @return array<string, mixed>
     */
    private function dispatch(
        string $op,
        array $args,
        string $actorPeerId,
        string $activeTier,
        bool $allowClipboard,
        array $allowlist,
    ): array {
        return match ($op) {
            'agent_info' => $this->runtime->info($activeTier, $allowClipboard, $allowlist),
            'agent_estop' => $this->runtime->setEmergencyStop(($args['stopped'] ?? true) !== false),
            'agent_screenshot' => $this->runtime->captureScreenshot(
                maxWidth: (int) ($args['max_width'] ?? 1280),
                quality: (int) ($args['quality'] ?? 75),
                windowHandle: isset($args['window_handle']) && is_string($args['window_handle']) ? $args['window_handle'] : null,
                virtualDisplay: isset($args['virtual_display']) && is_string($args['virtual_display']) ? $args['virtual_display'] : null,
                takeover: (bool) ($args['takeover'] ?? false),
            ),
            'agent_virtual_session' => $this->runtime->virtualSession($args),
            'agent_ui_tree', 'agent_ui_action', 'agent_android_nav' => [
                'ok' => false,
                'error' => "Operation '{$op}' is only supported on Android Accessibility hosts.",
                'provenance' => 'untested',
            ],
            'agent_move' => $this->runtime->move(
                x: $args['x'] ?? 0,
                y: $args['y'] ?? 0,
                screenWidth: (int) ($args['screen_width'] ?? 0),
                screenHeight: (int) ($args['screen_height'] ?? 0),
                normalized: (bool) ($args['normalized'] ?? false),
                windowHandle: isset($args['window_handle']) && is_string($args['window_handle']) ? $args['window_handle'] : null,
                virtualDisplay: isset($args['virtual_display']) && is_string($args['virtual_display']) ? $args['virtual_display'] : null,
                takeover: (bool) ($args['takeover'] ?? false),
            ),
            'agent_click' => $this->runtime->click(
                x: $args['x'] ?? 0,
                y: $args['y'] ?? 0,
                button: (string) ($args['button'] ?? 'left'),
                double: (bool) ($args['double'] ?? false),
                screenWidth: (int) ($args['screen_width'] ?? 0),
                screenHeight: (int) ($args['screen_height'] ?? 0),
                normalized: (bool) ($args['normalized'] ?? false),
                windowHandle: isset($args['window_handle']) && is_string($args['window_handle']) ? $args['window_handle'] : null,
                virtualDisplay: isset($args['virtual_display']) && is_string($args['virtual_display']) ? $args['virtual_display'] : null,
                takeover: (bool) ($args['takeover'] ?? false),
            ),
            'agent_drag' => $this->runtime->drag(
                fromX: $args['from_x'] ?? 0,
                fromY: $args['from_y'] ?? 0,
                toX: $args['to_x'] ?? 0,
                toY: $args['to_y'] ?? 0,
                button: (string) ($args['button'] ?? 'left'),
                steps: (int) ($args['steps'] ?? 8),
                screenWidth: (int) ($args['screen_width'] ?? 0),
                screenHeight: (int) ($args['screen_height'] ?? 0),
                normalized: (bool) ($args['normalized'] ?? false),
                windowHandle: isset($args['window_handle']) && is_string($args['window_handle']) ? $args['window_handle'] : null,
                virtualDisplay: isset($args['virtual_display']) && is_string($args['virtual_display']) ? $args['virtual_display'] : null,
                takeover: (bool) ($args['takeover'] ?? false),
            ),
            'agent_scroll' => $this->runtime->scroll(
                dx: (int) ($args['dx'] ?? 0),
                dy: (int) ($args['dy'] ?? 0),
                windowHandle: isset($args['window_handle']) && is_string($args['window_handle']) ? $args['window_handle'] : null,
                virtualDisplay: isset($args['virtual_display']) && is_string($args['virtual_display']) ? $args['virtual_display'] : null,
                takeover: (bool) ($args['takeover'] ?? false),
            ),
            'agent_type_text' => $this->runtime->typeText(
                text: (string) ($args['text'] ?? ''),
                windowHandle: isset($args['window_handle']) && is_string($args['window_handle']) ? $args['window_handle'] : null,
                virtualDisplay: isset($args['virtual_display']) && is_string($args['virtual_display']) ? $args['virtual_display'] : null,
                takeover: (bool) ($args['takeover'] ?? false),
            ),
            'agent_hotkey' => $this->runtime->hotkey(
                keys: is_array($args['keys'] ?? null) ? array_values($args['keys']) : [],
                windowHandle: isset($args['window_handle']) && is_string($args['window_handle']) ? $args['window_handle'] : null,
                virtualDisplay: isset($args['virtual_display']) && is_string($args['virtual_display']) ? $args['virtual_display'] : null,
                takeover: (bool) ($args['takeover'] ?? false),
            ),
            'agent_clipboard_get' => $this->runtime->clipboardGet(),
            'agent_clipboard_set' => $this->runtime->clipboardSet((string) ($args['text'] ?? '')),
            'agent_windows_list' => $this->runtime->listWindows(),
            'agent_window_focus' => $this->runtime->focusWindow((string) ($args['title'] ?? $args['target'] ?? '')),
            'agent_apps_list' => $this->runtime->listApps(),
            'agent_launch_app' => $this->runtime->launchApp(
                app: (string) ($args['app'] ?? ''),
                args: is_array($args['args'] ?? null) ? array_values($args['args']) : [],
            ),
            'agent_open_url' => $this->runtime->openUrl((string) ($args['url'] ?? '')),
            'agent_file_list' => $this->runtime->fileList((string) ($args['path'] ?? '')),
            'agent_file_read' => $this->runtime->fileRead(
                relPath: (string) ($args['path'] ?? ''),
                asBase64: (bool) ($args['base64'] ?? false),
            ),
            'agent_file_write' => $this->runtime->fileWrite(
                relPath: (string) ($args['path'] ?? ''),
                content: (string) ($args['content'] ?? ''),
                isBase64: (bool) ($args['base64'] ?? false),
            ),
            'agent_file_delete' => $this->runtime->fileDelete((string) ($args['path'] ?? '')),
            'agent_exec' => $this->runtime->execCommand(
                command: (string) ($args['command'] ?? ''),
                args: is_array($args['args'] ?? null) ? array_values($args['args']) : [],
                cwdRel: isset($args['cwd']) && is_string($args['cwd']) ? $args['cwd'] : null,
                timeoutSeconds: (float) ($args['timeout_seconds'] ?? 15.0),
                shell: (bool) ($args['shell'] ?? false),
                allowlist: $allowlist,
                isFullTier: AgentPolicy::normalizeTier($activeTier) === AgentPolicy::TIER_FULL,
            ),
            'agent_audio_state' => $this->runtime->audioState($actorPeerId),
            'agent_audio_control' => $this->runtime->audioControl($actorPeerId, $args),
            'agent_audit_tail' => [
                'ok' => true,
                'entries' => $this->auditLogger->tail((int) ($args['limit'] ?? 50)),
                'provenance' => 'measured',
            ],
            'agent_audit_verify' => $this->auditLogger->verify(),
            'agent_doctor' => $this->runAgentDoctor($args),
            'agent_doctor_fix' => $this->runAgentDoctorFix($args),
            default => ['ok' => false, 'error' => "unsupported agent op: {$op}"],
        };
    }

    private function resolveDoctorRunner(): ?DoctorRunner
    {
        if ($this->doctorRunnerProvider !== null) {
            $provided = ($this->doctorRunnerProvider)();

            return $provided instanceof DoctorRunner ? $provided : null;
        }

        return $this->doctorRunner;
    }

    /**
     * @param array<string, mixed> $args
     * @return array<string, mixed>
     */
    private function runAgentDoctor(array $args): array
    {
        $runner = $this->resolveDoctorRunner();
        if ($runner === null) {
            return [
                'ok' => false,
                'error' => 'DoctorRunner is not configured on this node.',
                'provenance' => 'untested',
            ];
        }
        $onlyIds = null;
        if (array_key_exists('only', $args) && $args['only'] !== null) {
            if (!is_array($args['only']) || !array_is_list($args['only'])) {
                throw new InvalidArgumentException('only must be a list of check ID strings.');
            }
            $onlyIds = [];
            foreach ($args['only'] as $item) {
                if (!is_string($item) || trim($item) === '') {
                    throw new InvalidArgumentException('only must contain non-empty strings.');
                }
                $onlyIds[] = trim($item);
            }
            if (count($onlyIds) > 32) {
                throw new InvalidArgumentException('only must contain at most 32 check IDs.');
            }
        }

        return ['ok' => true, ...$runner->diagnose($onlyIds)->toArray()];
    }

    /**
     * Always enforces allowElevated: false regardless of caller arguments.
     *
     * @param array<string, mixed> $args
     * @return array<string, mixed>
     */
    private function runAgentDoctorFix(array $args): array
    {
        $runner = $this->resolveDoctorRunner();
        if ($runner === null) {
            return [
                'ok' => false,
                'error' => 'DoctorRunner is not configured on this node.',
                'provenance' => 'untested',
            ];
        }
        $checkIds = null;
        if (array_key_exists('check_ids', $args) && $args['check_ids'] !== null) {
            if (!is_array($args['check_ids']) || !array_is_list($args['check_ids'])) {
                throw new InvalidArgumentException('check_ids must be a list of check ID strings.');
            }
            $checkIds = [];
            foreach ($args['check_ids'] as $item) {
                if (!is_string($item) || trim($item) === '') {
                    throw new InvalidArgumentException('check_ids must contain non-empty strings.');
                }
                $checkIds[] = trim($item);
            }
            if (count($checkIds) > 32) {
                throw new InvalidArgumentException('check_ids must contain at most 32 check IDs.');
            }
        }
        $dryRun = array_key_exists('dry_run', $args) ? (bool) $args['dry_run'] : false;

        return ['ok' => true, ...$runner->fix($checkIds, $dryRun, allowElevated: false)->toArray()];
    }

    /**
     * @param array<string, mixed> $args
     */
    private function safeRecord(
        string $actorPeerId,
        string $op,
        string $activeTier,
        bool $allowed,
        string $reason,
        array $args,
        string $provenance = 'measured',
    ): void {
        try {
            $this->auditLogger->record($actorPeerId, $op, $activeTier, $allowed, $reason, $args, $provenance);
        } catch (Throwable) {
            // Never let audit I/O failures bypass or crash the response path.
        }
    }
}
