<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Mcp;

use InvalidArgumentException;
use JsonException;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Jobs\JobManager;
use Valgorithms\Rigmesh\Node;
use Valgorithms\Rigmesh\PersistentNodeState;
use Valgorithms\Rigmesh\Protocol\Dto\CapabilityRequirement;
use Valgorithms\Rigmesh\Protocol\Dto\NodeCapabilityProfile;
use Valgorithms\Rigmesh\Protocol\Dto\WorkloadSpec;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Mcp\McpSanitizer;
use Valgorithms\Rigmesh\Mcp\McpServer;
use Valgorithms\Rigmesh\Mcp\McpToolDefinition;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;
use Valgorithms\Rigmesh\Agent\MeshAgentClient;
use Valgorithms\Rigmesh\StreamAvatar\StreamAvatarBridge;

/**
 * Minimal, fail-closed, line-delimited JSON-RPC 2.0 MCP server over stdio.
 *
 * Exposes only a strictly allowlisted set of sanitized Rigmesh tools. Unknown methods,
 * unknown tools, and unexpected arguments are rejected with standard JSON-RPC errors
 * (-32601 / -32602). Secrets, raw IPs, hostnames, usernames, and machine paths are redacted.
 */
final class RigmeshMcpServer
{
    public const string DEFAULT_PROTOCOL_VERSION = '2024-11-05';
    public const string SERVER_NAME = 'rigmesh-mcp';
    public const string SERVER_VERSION = '0.1.0';

    /** @var array<string, array{description: string, allowed_args: list<string>, required_args: list<string>, schema: array<string, mixed>}> */
    public const array TOOL_DEFINITIONS = [
        'rigmesh_status' => [
            'description' => 'Return sanitized Rigmesh node status and host headroom summary.',
            'allowed_args' => [],
            'required_args' => [],
            'schema' => [
                'type' => 'object',
                'properties' => [],
                'additionalProperties' => false,
            ],
        ],
        'rigmesh_peers' => [
            'description' => 'List trusted peer summaries without endpoints, raw IPs, or key material.',
            'allowed_args' => [],
            'required_args' => [],
            'schema' => [
                'type' => 'object',
                'properties' => [],
                'additionalProperties' => false,
            ],
        ],
        'rigmesh_metrics' => [
            'description' => 'Collect a sanitized host CPU, memory, disk, and thermal metrics snapshot.',
            'allowed_args' => [],
            'required_args' => [],
            'schema' => [
                'type' => 'object',
                'properties' => [],
                'additionalProperties' => false,
            ],
        ],
        'rigmesh_delegate_plan' => [
            'description' => 'Compute a capability delegation plan for a workload without executing remote code.',
            'allowed_args' => ['workload_id', 'required_features', 'required_vendors', 'min_vram_mb', 'allow_degraded_local_fallback'],
            'required_args' => ['workload_id'],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'workload_id' => ['type' => 'string', 'minLength' => 1],
                    'required_features' => ['type' => 'array', 'items' => ['type' => 'string']],
                    'required_vendors' => ['type' => 'array', 'items' => ['type' => 'string']],
                    'min_vram_mb' => ['type' => 'integer', 'minimum' => 0],
                    'allow_degraded_local_fallback' => ['type' => 'boolean'],
                ],
                'required' => ['workload_id'],
                'additionalProperties' => false,
            ],
        ],
        'rigmesh_job_submit' => [
            'description' => 'Submit a job to the Rigmesh job queue.',
            'allowed_args' => ['workload_id', 'params', 'timeout_seconds', 'job_id'],
            'required_args' => ['workload_id'],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'workload_id' => ['type' => 'string', 'minLength' => 1],
                    'params' => ['type' => 'object'],
                    'timeout_seconds' => ['type' => 'integer', 'minimum' => 0, 'maximum' => 86400],
                    'job_id' => ['type' => 'string', 'minLength' => 1],
                ],
                'required' => ['workload_id'],
                'additionalProperties' => false,
            ],
        ],
        'rigmesh_job_status' => [
            'description' => 'Get status for one job by job_id or list recent jobs.',
            'allowed_args' => ['job_id', 'state', 'limit'],
            'required_args' => [],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'job_id' => ['type' => 'string', 'minLength' => 1],
                    'state' => ['type' => 'string', 'enum' => JobManager::ALL_STATES],
                    'limit' => ['type' => 'integer', 'minimum' => 1, 'maximum' => 1000],
                ],
                'additionalProperties' => false,
            ],
        ],
        'rigmesh_job_cancel' => [
            'description' => 'Cancel a queued or running job.',
            'allowed_args' => ['job_id', 'reason'],
            'required_args' => ['job_id'],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'job_id' => ['type' => 'string', 'minLength' => 1],
                    'reason' => ['type' => 'string'],
                ],
                'required' => ['job_id'],
                'additionalProperties' => false,
            ],
        ],
        'rigmesh_audit_verify' => [
            'description' => 'Verify integrity of audit entries or an optional configured audit log.',
            'allowed_args' => ['entries'],
            'required_args' => [],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'entries' => ['type' => 'array', 'items' => ['type' => 'object']],
                ],
                'additionalProperties' => false,
            ],
        ],
    ];

    /**
     * Opt-in Stream Avatar MCP tools advertised only when a StreamAvatarBridge is configured.
     *
     * @var array<string, array{description: string, allowed_args: list<string>, required_args: list<string>, schema: array<string, mixed>}>
     */
    public const array AVATAR_TOOL_DEFINITIONS = [
        'avatar_status' => [
            'description' => 'Return sanitized Stream Avatar tracking, outputs, CPU, and memory status.',
            'allowed_args' => [],
            'required_args' => [],
            'schema' => [
                'type' => 'object',
                'properties' => [],
                'additionalProperties' => false,
            ],
        ],
        'avatar_diagnose' => [
            'description' => 'Return Stream Avatar diagnostics and recommended fixes.',
            'allowed_args' => [],
            'required_args' => [],
            'schema' => [
                'type' => 'object',
                'properties' => [],
                'additionalProperties' => false,
            ],
        ],
        'avatar_chip' => [
            'description' => 'Return compact Stream Avatar status chip summary.',
            'allowed_args' => [],
            'required_args' => [],
            'schema' => [
                'type' => 'object',
                'properties' => [],
                'additionalProperties' => false,
            ],
        ],
        'avatar_move' => [
            'description' => 'Run a Stream Avatar movement command matching api.do.',
            'allowed_args' => ['command', 'mode'],
            'required_args' => ['command'],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'command' => ['type' => 'string', 'minLength' => 1, 'maxLength' => 5000],
                    'mode' => ['type' => 'string', 'enum' => StreamAvatarBridge::ALLOWED_MOVE_MODES],
                ],
                'required' => ['command'],
                'additionalProperties' => false,
            ],
        ],
        'avatar_preset' => [
            'description' => 'Apply a Stream Avatar preset name.',
            'allowed_args' => ['preset'],
            'required_args' => ['preset'],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'preset' => ['type' => 'string', 'minLength' => 1, 'maxLength' => 128],
                ],
                'required' => ['preset'],
                'additionalProperties' => false,
            ],
        ],
        'avatar_stop' => [
            'description' => 'Immediately stop all active Stream Avatar commands.',
            'allowed_args' => [],
            'required_args' => [],
            'schema' => [
                'type' => 'object',
                'properties' => [],
                'additionalProperties' => false,
            ],
        ],
    ];

    /**
     * Opt-in Agentic AI device-control MCP tools advertised only when a MeshAgentClient is attached.
     *
     * @var array<string, array{description: string, allowed_args: list<string>, required_args: list<string>, schema: array<string, mixed>}>
     */
    public const array AGENT_TOOL_DEFINITIONS = [
        'rigmesh_mesh_probe' => [
            'description' => 'Probe local node and paired peers for reachability, RTT, and AI autonomy status.',
            'allowed_args' => ['timeout_seconds'],
            'required_args' => [],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'timeout_seconds' => ['type' => 'number', 'minimum' => 0.5, 'maximum' => 15],
                ],
                'additionalProperties' => false,
            ],
        ],
        'device_info' => [
            'description' => 'Return sanitized agent control capabilities, autonomy tier, and E-Stop status for a device.',
            'allowed_args' => ['target'],
            'required_args' => [],
            'schema' => [
                'type' => 'object',
                'properties' => ['target' => ['type' => 'string']],
                'additionalProperties' => false,
            ],
        ],
        'device_screenshot' => [
            'description' => 'Capture a JPEG screenshot from a target device and return it as an MCP image content block.',
            'allowed_args' => ['target', 'max_width', 'quality'],
            'required_args' => [],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'target' => ['type' => 'string'],
                    'max_width' => ['type' => 'integer', 'minimum' => 320, 'maximum' => 1920],
                    'quality' => ['type' => 'integer', 'minimum' => 30, 'maximum' => 90],
                ],
                'additionalProperties' => false,
            ],
        ],
        'device_ui_tree' => [
            'description' => 'Inspect the current Android Accessibility UI node tree (requires opt-in on device).',
            'allowed_args' => ['target', 'max_nodes', 'include_invisible'],
            'required_args' => [],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'target' => ['type' => 'string'],
                    'max_nodes' => ['type' => 'integer', 'minimum' => 10, 'maximum' => 500],
                    'include_invisible' => ['type' => 'boolean'],
                ],
                'additionalProperties' => false,
            ],
        ],
        'device_ui_action' => [
            'description' => 'Invoke a semantic Accessibility action (click, long_click, set_text, scroll_forward, scroll_backward, focus) on an Android UI node.',
            'allowed_args' => ['target', 'node_id', 'action', 'text'],
            'required_args' => ['node_id', 'action'],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'target' => ['type' => 'string'],
                    'node_id' => ['type' => 'string', 'minLength' => 1],
                    'action' => ['type' => 'string', 'enum' => ['click', 'long_click', 'set_text', 'scroll_forward', 'scroll_backward', 'focus']],
                    'text' => ['type' => 'string', 'maxLength' => 4096],
                ],
                'required' => ['node_id', 'action'],
                'additionalProperties' => false,
            ],
        ],
        'device_click' => [
            'description' => 'Move pointer and click on a target device (normalized 0..1, pixel with screen_width/height, or 0..65535).',
            'allowed_args' => ['target', 'x', 'y', 'button', 'double', 'screen_width', 'screen_height', 'normalized'],
            'required_args' => ['x', 'y'],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'target' => ['type' => 'string'],
                    'x' => ['type' => 'number'],
                    'y' => ['type' => 'number'],
                    'button' => ['type' => 'string', 'enum' => ['left', 'right', 'middle']],
                    'double' => ['type' => 'boolean'],
                    'screen_width' => ['type' => 'integer', 'minimum' => 0],
                    'screen_height' => ['type' => 'integer', 'minimum' => 0],
                    'normalized' => ['type' => 'boolean'],
                ],
                'required' => ['x', 'y'],
                'additionalProperties' => false,
            ],
        ],
        'device_move' => [
            'description' => 'Move the pointer to coordinates on a target device.',
            'allowed_args' => ['target', 'x', 'y', 'screen_width', 'screen_height', 'normalized'],
            'required_args' => ['x', 'y'],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'target' => ['type' => 'string'],
                    'x' => ['type' => 'number'],
                    'y' => ['type' => 'number'],
                    'screen_width' => ['type' => 'integer', 'minimum' => 0],
                    'screen_height' => ['type' => 'integer', 'minimum' => 0],
                    'normalized' => ['type' => 'boolean'],
                ],
                'required' => ['x', 'y'],
                'additionalProperties' => false,
            ],
        ],
        'device_drag' => [
            'description' => 'Drag pointer from (from_x, from_y) to (to_x, to_y) on a target device.',
            'allowed_args' => ['target', 'from_x', 'from_y', 'to_x', 'to_y', 'button', 'steps', 'screen_width', 'screen_height', 'normalized'],
            'required_args' => ['from_x', 'from_y', 'to_x', 'to_y'],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'target' => ['type' => 'string'],
                    'from_x' => ['type' => 'number'],
                    'from_y' => ['type' => 'number'],
                    'to_x' => ['type' => 'number'],
                    'to_y' => ['type' => 'number'],
                    'button' => ['type' => 'string', 'enum' => ['left', 'right', 'middle']],
                    'steps' => ['type' => 'integer', 'minimum' => 1, 'maximum' => 60],
                    'screen_width' => ['type' => 'integer', 'minimum' => 0],
                    'screen_height' => ['type' => 'integer', 'minimum' => 0],
                    'normalized' => ['type' => 'boolean'],
                ],
                'required' => ['from_x', 'from_y', 'to_x', 'to_y'],
                'additionalProperties' => false,
            ],
        ],
        'device_scroll' => [
            'description' => 'Scroll wheel or swipe scroll on a target device.',
            'allowed_args' => ['target', 'dx', 'dy'],
            'required_args' => [],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'target' => ['type' => 'string'],
                    'dx' => ['type' => 'integer', 'minimum' => -1200, 'maximum' => 1200],
                    'dy' => ['type' => 'integer', 'minimum' => -1200, 'maximum' => 1200],
                ],
                'additionalProperties' => false,
            ],
        ],
        'device_type_text' => [
            'description' => 'Type text on the target device (HID US keyboard on Desktop; focused input on Android).',
            'allowed_args' => ['target', 'text'],
            'required_args' => ['text'],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'target' => ['type' => 'string'],
                    'text' => ['type' => 'string', 'maxLength' => 4096],
                ],
                'required' => ['text'],
                'additionalProperties' => false,
            ],
        ],
        'device_hotkey' => [
            'description' => 'Send a key chord / hotkey combination on a desktop target (e.g. ["ctrl", "l"]).',
            'allowed_args' => ['target', 'keys'],
            'required_args' => ['keys'],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'target' => ['type' => 'string'],
                    'keys' => ['type' => 'array', 'items' => ['type' => 'string'], 'minItems' => 1, 'maxItems' => 8],
                ],
                'required' => ['keys'],
                'additionalProperties' => false,
            ],
        ],
        'device_android_nav' => [
            'description' => 'Trigger Android global navigation action (back, home, recents, notifications, quick_settings).',
            'allowed_args' => ['target', 'action'],
            'required_args' => ['action'],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'target' => ['type' => 'string'],
                    'action' => ['type' => 'string', 'enum' => ['back', 'home', 'recents', 'notifications', 'quick_settings']],
                ],
                'required' => ['action'],
                'additionalProperties' => false,
            ],
        ],
        'device_clipboard_get' => [
            'description' => 'Read clipboard text from a target device (opt-in on device; capped at 64 KB; never logged).',
            'allowed_args' => ['target'],
            'required_args' => [],
            'schema' => [
                'type' => 'object',
                'properties' => ['target' => ['type' => 'string']],
                'additionalProperties' => false,
            ],
        ],
        'device_clipboard_set' => [
            'description' => 'Write clipboard text to a target device (opt-in on device; capped at 64 KB; never logged).',
            'allowed_args' => ['target', 'text'],
            'required_args' => ['text'],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'target' => ['type' => 'string'],
                    'text' => ['type' => 'string', 'maxLength' => 65536],
                ],
                'required' => ['text'],
                'additionalProperties' => false,
            ],
        ],
        'device_windows_list' => [
            'description' => 'List visible top-level windows on a desktop target.',
            'allowed_args' => ['target'],
            'required_args' => [],
            'schema' => [
                'type' => 'object',
                'properties' => ['target' => ['type' => 'string']],
                'additionalProperties' => false,
            ],
        ],
        'device_window_focus' => [
            'description' => 'Focus a window by title substring or window id on a desktop target.',
            'allowed_args' => ['target', 'title'],
            'required_args' => ['title'],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'target' => ['type' => 'string'],
                    'title' => ['type' => 'string', 'minLength' => 1, 'maxLength' => 200],
                ],
                'required' => ['title'],
                'additionalProperties' => false,
            ],
        ],
        'device_virtual_session' => [
            'description' => 'Configure non-intrusive virtual remote control (Windows HWND/UIA background input, loopback Electron/Chromium CDP, or Linux Xvfb virtual display) so the user mouse and keyboard are not interrupted.',
            'allowed_args' => ['target', 'action', 'window_handle', 'title', 'cdp_url', 'expression', 'name', 'text', 'display', 'width', 'height', 'mode'],
            'required_args' => ['action'],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'target' => ['type' => 'string'],
                    'action' => ['type' => 'string', 'enum' => ['status', 'bind_window', 'unbind_window', 'bind_cdp', 'cdp_eval', 'uia_list', 'uia_invoke', 'uia_set_text', 'start_display', 'stop_display', 'set_mode']],
                    'window_handle' => ['type' => 'string'],
                    'title' => ['type' => 'string', 'minLength' => 1, 'maxLength' => 200],
                    'cdp_url' => ['type' => 'string'],
                    'expression' => ['type' => 'string', 'maxLength' => 8192],
                    'name' => ['type' => 'string', 'maxLength' => 200],
                    'text' => ['type' => 'string', 'maxLength' => 4096],
                    'display' => ['type' => 'string'],
                    'width' => ['type' => 'integer', 'minimum' => 640, 'maximum' => 3840],
                    'height' => ['type' => 'integer', 'minimum' => 480, 'maximum' => 2160],
                    'mode' => ['type' => 'string', 'enum' => ['virtual', 'takeover']],
                ],
                'required' => ['action'],
                'additionalProperties' => false,
            ],
        ],
        'device_apps_list' => [
            'description' => 'List installed launchable applications on a target device.',
            'allowed_args' => ['target'],
            'required_args' => [],
            'schema' => [
                'type' => 'object',
                'properties' => ['target' => ['type' => 'string']],
                'additionalProperties' => false,
            ],
        ],
        'device_launch_app' => [
            'description' => 'Launch an application by executable/AppID (Desktop) or package name (Android).',
            'allowed_args' => ['target', 'app', 'args'],
            'required_args' => ['app'],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'target' => ['type' => 'string'],
                    'app' => ['type' => 'string', 'minLength' => 1, 'maxLength' => 256],
                    'args' => ['type' => 'array', 'items' => ['type' => 'string']],
                ],
                'required' => ['app'],
                'additionalProperties' => false,
            ],
        ],
        'device_open_url' => [
            'description' => 'Open an http:// or https:// URL on the target device.',
            'allowed_args' => ['target', 'url'],
            'required_args' => ['url'],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'target' => ['type' => 'string'],
                    'url' => ['type' => 'string', 'minLength' => 8, 'maxLength' => 2048],
                ],
                'required' => ['url'],
                'additionalProperties' => false,
            ],
        ],
        'device_exec' => [
            'description' => 'Execute a command on a desktop target (allowlisted commands at operator tier; shell/non-allowlisted requires full tier).',
            'allowed_args' => ['target', 'command', 'args', 'cwd', 'timeout_seconds', 'shell'],
            'required_args' => ['command'],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'target' => ['type' => 'string'],
                    'command' => ['type' => 'string', 'minLength' => 1, 'maxLength' => 4096],
                    'args' => ['type' => 'array', 'items' => ['type' => 'string']],
                    'cwd' => ['type' => 'string'],
                    'timeout_seconds' => ['type' => 'number', 'minimum' => 0.5, 'maximum' => 60],
                    'shell' => ['type' => 'boolean'],
                ],
                'required' => ['command'],
                'additionalProperties' => false,
            ],
        ],
        'device_file_list' => [
            'description' => 'List files inside the device agent-workspace jail (never escapes root).',
            'allowed_args' => ['target', 'path'],
            'required_args' => [],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'target' => ['type' => 'string'],
                    'path' => ['type' => 'string'],
                ],
                'additionalProperties' => false,
            ],
        ],
        'device_file_read' => [
            'description' => 'Read a file (max 512 KB) inside the device agent-workspace jail.',
            'allowed_args' => ['target', 'path', 'base64'],
            'required_args' => ['path'],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'target' => ['type' => 'string'],
                    'path' => ['type' => 'string', 'minLength' => 1],
                    'base64' => ['type' => 'boolean'],
                ],
                'required' => ['path'],
                'additionalProperties' => false,
            ],
        ],
        'device_file_write' => [
            'description' => 'Write a file (max 512 KB) inside the device agent-workspace jail.',
            'allowed_args' => ['target', 'path', 'content', 'base64'],
            'required_args' => ['path', 'content'],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'target' => ['type' => 'string'],
                    'path' => ['type' => 'string', 'minLength' => 1],
                    'content' => ['type' => 'string'],
                    'base64' => ['type' => 'boolean'],
                ],
                'required' => ['path', 'content'],
                'additionalProperties' => false,
            ],
        ],
        'device_file_delete' => [
            'description' => 'Delete a file or empty directory inside the device agent-workspace jail.',
            'allowed_args' => ['target', 'path'],
            'required_args' => ['path'],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'target' => ['type' => 'string'],
                    'path' => ['type' => 'string', 'minLength' => 1],
                ],
                'required' => ['path'],
                'additionalProperties' => false,
            ],
        ],
        'device_audio_state' => [
            'description' => 'Read audio mixer state, strips, buses, and devices from a target node.',
            'allowed_args' => ['target'],
            'required_args' => [],
            'schema' => [
                'type' => 'object',
                'properties' => ['target' => ['type' => 'string']],
                'additionalProperties' => false,
            ],
        ],
        'device_audio_control' => [
            'description' => 'Control audio mixer strips, buses, routing, mix-minus, scenes, or panic mute on a target node.',
            'allowed_args' => ['target', 'action', 'channel_id', 'bus_id', 'strip_id', 'exclude_strip_id', 'updates', 'enabled', 'send_gain_db', 'pre_fader', 'name'],
            'required_args' => ['action'],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'target' => ['type' => 'string'],
                    'action' => ['type' => 'string', 'enum' => ['devices', 'meters', 'strip_set', 'bus_set', 'route_set', 'mix_minus', 'scene_list', 'scene_save', 'scene_load', 'panic_mute']],
                    'channel_id' => ['type' => 'string'],
                    'bus_id' => ['type' => 'string'],
                    'strip_id' => ['type' => 'string'],
                    'exclude_strip_id' => ['type' => 'string'],
                    'updates' => ['type' => 'object'],
                    'enabled' => ['type' => 'boolean'],
                    'send_gain_db' => ['type' => 'number'],
                    'pre_fader' => ['type' => 'boolean'],
                    'name' => ['type' => 'string'],
                ],
                'required' => ['action'],
                'additionalProperties' => false,
            ],
        ],
        'rigmesh_estop' => [
            'description' => 'Trigger or clear Emergency Stop on a target device (stopping is always allowed even at autonomy tier off).',
            'allowed_args' => ['target', 'stopped'],
            'required_args' => ['stopped'],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'target' => ['type' => 'string'],
                    'stopped' => ['type' => 'boolean'],
                ],
                'required' => ['stopped'],
                'additionalProperties' => false,
            ],
        ],
        'rigmesh_agent_audit' => [
            'description' => 'Fetch recent agent audit log entries and optionally verify the SHA-256 hash chain.',
            'allowed_args' => ['target', 'limit', 'verify'],
            'required_args' => [],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'target' => ['type' => 'string'],
                    'limit' => ['type' => 'integer', 'minimum' => 1, 'maximum' => 500],
                    'verify' => ['type' => 'boolean'],
                ],
                'additionalProperties' => false,
            ],
        ],
        'rigmesh_doctor' => [
            'description' => 'Run read-only Rigmesh system diagnostics (9 checks) and return a sanitized report.',
            'allowed_args' => ['target', 'only'],
            'required_args' => [],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'target' => ['type' => 'string'],
                    'only' => ['type' => 'array', 'items' => ['type' => 'string'], 'maxItems' => 32],
                ],
                'additionalProperties' => false,
            ],
        ],
        'rigmesh_doctor_fix' => [
            'description' => 'Apply safe-tier Rigmesh diagnostics fixes only (never runs elevated or manual fixes).',
            'allowed_args' => ['target', 'check_ids', 'dry_run'],
            'required_args' => [],
            'schema' => [
                'type' => 'object',
                'properties' => [
                    'target' => ['type' => 'string'],
                    'check_ids' => ['type' => 'array', 'items' => ['type' => 'string'], 'maxItems' => 32],
                    'dry_run' => ['type' => 'boolean'],
                ],
                'additionalProperties' => false,
            ],
        ],
    ];

    /** @var array<string, array{description: string, allowed_args: list<string>, required_args: list<string>, schema: array<string, mixed>}> */
    private array $activeToolDefinitions;

    /** @var array<string, callable(array<string, mixed>): array<string, mixed>> */
    private array $handlers;

    /** @var array{data: string, mimeType: string}|null */
    private ?array $pendingImageBlock = null;

    private McpServer $server;

    /**
     * @param array<string, callable(array<string, mixed>): array<string, mixed>> $handlers
     */
    public function __construct(
        array $handlers = [],
        ?StreamAvatarBridge $avatarBridge = null,
        ?MeshAgentClient $agentClient = null,
    ) {
        $defs = self::TOOL_DEFINITIONS;
        if ($avatarBridge !== null) {
            $defs = array_merge($defs, self::AVATAR_TOOL_DEFINITIONS);
        }
        if ($agentClient !== null) {
            $defs = array_merge($defs, self::AGENT_TOOL_DEFINITIONS);
        }
        $this->activeToolDefinitions = $defs;
        $this->handlers = [];
        foreach ($handlers as $tool => $handler) {
            if (!isset($this->activeToolDefinitions[$tool])) {
                throw new InvalidArgumentException("Cannot register non-allowlisted MCP tool: '{$tool}'.");
            }
            $this->handlers[$tool] = $handler;
        }

        if ($avatarBridge !== null) {
            foreach (self::buildAvatarHandlers($avatarBridge) as $tool => $handler) {
                $this->handlers[$tool] ??= $handler;
            }
        }
        if ($agentClient !== null) {
            foreach ($this->buildAgentHandlers($agentClient) as $tool => $handler) {
                $this->handlers[$tool] ??= $handler;
            }
        }

        $toolDefs = [];
        foreach ($this->activeToolDefinitions as $name => $raw) {
            $toolDefs[] = McpToolDefinition::fromArray(
                $name,
                $raw,
                static fn (array $args): ?string => self::validateToolArgs($name, $args),
            );
        }

        $this->server = new McpServer(
            toolDefinitions: $toolDefs,
            handlers: $this->handlers,
            serverName: self::SERVER_NAME,
            serverVersion: self::SERVER_VERSION,
        );
    }

    /**
     * Build an MCP server wired to a live Node, optional JobManager, optional PersistentNodeState,
     * and optional audit verifier callback (or audit JSONL file path).
     *
     * @param (callable(array<string, mixed>): array<string, mixed>)|null $auditVerifier
     */
    public static function fromNode(
        Node $node,
        ?JobManager $jobManager = null,
        ?PersistentNodeState $state = null,
        ?callable $auditVerifier = null,
        ?string $auditFile = null,
        ?StreamAvatarBridge $avatarBridge = null,
        ?MeshAgentClient $agentClient = null,
    ): self {
        $jobs = $jobManager ?? $node->jobManager();

        $handlers = [
            'rigmesh_status' => static function (array $args) use ($node): array {
                $status = null;
                $node->status()->then(static function (array $s) use (&$status): void {
                    $status = $s;
                });

                return is_array($status) ? $status : ['error' => 'status unavailable'];
            },
            'rigmesh_peers' => static function (array $args) use ($node): array {
                $peers = [];
                foreach ($node->trustStore->all() as $peer) {
                    $peers[] = [
                        'peer_id' => $peer->peerId,
                        'label' => $peer->label,
                        'trust_tier' => $peer->trustTier->value,
                        'scopes' => array_map(static fn (CapabilityScope $s): string => $s->value, $peer->grantedScopes),
                        'revoked' => $peer->revoked,
                    ];
                }

                return [
                    'count' => count($peers),
                    'peers' => $peers,
                    'provenance' => Provenance::Measured->value,
                ];
            },
            'rigmesh_metrics' => static fn (array $args): array => $node->hostMetrics(),
            'rigmesh_delegate_plan' => static function (array $args) use ($node): array {
                $minMemoryBytes = isset($args['min_vram_mb']) ? ((int) $args['min_vram_mb']) * 1_048_576 : null;
                $req = CapabilityRequirement::fromArray([
                    'required_features' => $args['required_features'] ?? [],
                    'required_vendors' => $args['required_vendors'] ?? [],
                    'min_memory_bytes' => $minMemoryBytes,
                    'allow_degraded_local_fallback' => $args['allow_degraded_local_fallback'] ?? false,
                ]);
                $spec = new WorkloadSpec(id: (string) $args['workload_id'], capabilityRequirement: $req);

                $localProfile = null;
                $node->localCapabilityProfile()->then(static function (NodeCapabilityProfile $p) use (&$localProfile): void {
                    $localProfile = $p;
                });
                if (!$localProfile instanceof NodeCapabilityProfile) {
                    throw new RuntimeException('Local capability profile unavailable.');
                }

                $excluded = $node->peerDirectory->excludedPeerIds();
                $remotes = [];
                foreach ($node->peerDirectory->profiles() as $profile) {
                    if (!$node->trustStore->isTrusted($profile->peerId)) {
                        $excluded[] = $profile->peerId;
                    }
                    $remotes[] = $profile;
                }
                $plan = $node->delegationPlanner->plan(
                    spec: $spec,
                    localProfile: $localProfile,
                    remoteProfiles: $remotes,
                    excludedPeerIds: array_values(array_unique($excluded)),
                    localFailedAtRuntime: false,
                    requiredScope: CapabilityScope::Compute,
                );

                return [
                    'workload_id' => $spec->id,
                    'plan' => $plan->toArray(),
                    'provenance' => $localProfile->provenance->value,
                ];
            },
            'rigmesh_job_submit' => static function (array $args) use ($node, $jobs): array {
                if ($jobs === null) {
                    throw new RuntimeException('Job manager is not configured.');
                }
                if ($node->jobManager() === $jobs) {
                    $job = $node->submitJob(
                        workloadId: (string) $args['workload_id'],
                        params: is_array($args['params'] ?? null) ? $args['params'] : [],
                        jobId: isset($args['job_id']) ? (string) $args['job_id'] : null,
                        timeoutSeconds: isset($args['timeout_seconds']) ? (int) $args['timeout_seconds'] : null,
                        submittedByPeer: 'mcp-stdio',
                    );
                } else {
                    $job = $jobs->submit(
                        workloadId: (string) $args['workload_id'],
                        params: is_array($args['params'] ?? null) ? $args['params'] : [],
                        jobId: isset($args['job_id']) ? (string) $args['job_id'] : null,
                        timeoutSeconds: isset($args['timeout_seconds']) ? (int) $args['timeout_seconds'] : null,
                        submittedByPeer: 'mcp-stdio',
                    );
                }

                return ['ok' => true, 'job' => $job];
            },
            'rigmesh_job_status' => static function (array $args) use ($jobs): array {
                if ($jobs === null) {
                    throw new RuntimeException('Job manager is not configured.');
                }
                if (isset($args['job_id'])) {
                    $job = $jobs->status((string) $args['job_id']);
                    if ($job === null) {
                        throw new RuntimeException("Job '{$args['job_id']}' not found.");
                    }

                    return ['ok' => true, 'job' => $job];
                }
                $list = $jobs->list(
                    state: isset($args['state']) ? (string) $args['state'] : null,
                    limit: isset($args['limit']) ? (int) $args['limit'] : 100,
                );

                return ['ok' => true, 'jobs' => $list, 'count' => count($list)];
            },
            'rigmesh_job_cancel' => static function (array $args) use ($jobs): array {
                if ($jobs === null) {
                    throw new RuntimeException('Job manager is not configured.');
                }
                $job = $jobs->cancel(
                    jobId: (string) $args['job_id'],
                    reason: isset($args['reason']) ? (string) $args['reason'] : 'mcp_canceled',
                );

                return ['ok' => true, 'job' => $job];
            },
            'rigmesh_audit_verify' => static function (array $args) use ($auditVerifier, $auditFile): array {
                if ($auditVerifier !== null) {
                    return $auditVerifier($args);
                }
                if (isset($args['entries']) && is_array($args['entries'])) {
                    return self::verifyAuditEntries($args['entries']);
                }
                if ($auditFile !== null && $auditFile !== '') {
                    return self::verifyAuditFile($auditFile);
                }

                return [
                    'ok' => true,
                    'verified' => true,
                    'entry_count' => 0,
                    'chain_checked' => false,
                    'message' => 'No audit entries or audit log file configured.',
                    'provenance' => Provenance::Untested->value,
                ];
            },
        ];

        // Unused state parameter kept for future read-only audit/peer inspection parity.
        unset($state);

        return new self($handlers, $avatarBridge, $agentClient);
    }

    /**
     * Build synchronous MCP tool handlers backed by a MeshAgentClient router.
     *
     * @return array<string, callable(array<string, mixed>): array<string, mixed>>
     */
    private function buildAgentHandlers(MeshAgentClient $client): array
    {
        $forward = static function (MeshAgentClient $c, string $op, array $args): array {
            $target = isset($args['target']) && is_string($args['target']) ? $args['target'] : 'local';
            $payload = $args;
            unset($payload['target']);

            return $c->call($target, $op, $payload);
        };

        return [
            'rigmesh_mesh_probe' => static fn (array $args): array => $client->probeMesh(
                isset($args['timeout_seconds']) ? (float) $args['timeout_seconds'] : 3.0,
            ),
            'device_info' => static fn (array $args): array => $forward($client, 'agent_info', $args),
            'device_screenshot' => function (array $args) use ($client, $forward): array {
                $res = $forward($client, 'agent_screenshot', $args);
                if (($res['ok'] ?? false) === true && is_string($res['image_b64'] ?? null) && $res['image_b64'] !== '') {
                    $mime = is_string($res['mime_type'] ?? null) && $res['mime_type'] !== '' ? $res['mime_type'] : 'image/jpeg';
                    $this->pendingImageBlock = [
                        'data' => $res['image_b64'],
                        'mimeType' => $mime,
                    ];
                    $summary = $res;
                    unset($summary['image_b64']);
                    $summary['image_attached'] = true;
                    $summary['mime_type'] = $mime;

                    return $summary;
                }

                return $res;
            },
            'device_ui_tree' => static fn (array $args): array => $forward($client, 'agent_ui_tree', $args),
            'device_ui_action' => static fn (array $args): array => $forward($client, 'agent_ui_action', $args),
            'device_click' => static fn (array $args): array => $forward($client, 'agent_click', $args),
            'device_move' => static fn (array $args): array => $forward($client, 'agent_move', $args),
            'device_drag' => static fn (array $args): array => $forward($client, 'agent_drag', $args),
            'device_scroll' => static fn (array $args): array => $forward($client, 'agent_scroll', $args),
            'device_type_text' => static fn (array $args): array => $forward($client, 'agent_type_text', $args),
            'device_hotkey' => static fn (array $args): array => $forward($client, 'agent_hotkey', $args),
            'device_android_nav' => static fn (array $args): array => $forward($client, 'agent_android_nav', $args),
            'device_clipboard_get' => static fn (array $args): array => $forward($client, 'agent_clipboard_get', $args),
            'device_clipboard_set' => static fn (array $args): array => $forward($client, 'agent_clipboard_set', $args),
            'device_windows_list' => static fn (array $args): array => $forward($client, 'agent_windows_list', $args),
            'device_window_focus' => static fn (array $args): array => $forward($client, 'agent_window_focus', $args),
            'device_virtual_session' => static fn (array $args): array => $forward($client, 'agent_virtual_session', $args),
            'device_apps_list' => static fn (array $args): array => $forward($client, 'agent_apps_list', $args),
            'device_launch_app' => static fn (array $args): array => $forward($client, 'agent_launch_app', $args),
            'device_open_url' => static fn (array $args): array => $forward($client, 'agent_open_url', $args),
            'device_exec' => static fn (array $args): array => $forward($client, 'agent_exec', $args),
            'device_file_list' => static fn (array $args): array => $forward($client, 'agent_file_list', $args),
            'device_file_read' => static fn (array $args): array => $forward($client, 'agent_file_read', $args),
            'device_file_write' => static fn (array $args): array => $forward($client, 'agent_file_write', $args),
            'device_file_delete' => static fn (array $args): array => $forward($client, 'agent_file_delete', $args),
            'device_audio_state' => static fn (array $args): array => $forward($client, 'agent_audio_state', $args),
            'device_audio_control' => static fn (array $args): array => $forward($client, 'agent_audio_control', $args),
            'rigmesh_estop' => static fn (array $args): array => $forward($client, 'agent_estop', $args),
            'rigmesh_agent_audit' => static function (array $args) use ($client, $forward): array {
                $target = isset($args['target']) && is_string($args['target']) ? $args['target'] : 'local';
                $tail = $client->call($target, 'agent_audit_tail', ['limit' => (int) ($args['limit'] ?? 50)]);
                if (($args['verify'] ?? false) === true) {
                    $tail['verification'] = $client->call($target, 'agent_audit_verify');
                }

                return $tail;
            },
            'rigmesh_doctor' => static fn (array $args): array => $forward($client, 'agent_doctor', $args),
            'rigmesh_doctor_fix' => static function (array $args) use ($forward, $client): array {
                $clean = [];
                if (array_key_exists('target', $args)) {
                    $clean['target'] = $args['target'];
                }
                if (array_key_exists('check_ids', $args)) {
                    $clean['check_ids'] = $args['check_ids'];
                }
                if (array_key_exists('dry_run', $args)) {
                    $clean['dry_run'] = (bool) $args['dry_run'];
                }

                return $forward($client, 'agent_doctor_fix', $clean);
            },
        ];
    }

    /**
     * Build synchronous MCP tool handlers backed by a loopback StreamAvatarBridge.
     *
     * @return array<string, callable(array<string, mixed>): array<string, mixed>>
     */
    private static function buildAvatarHandlers(StreamAvatarBridge $bridge): array
    {
        $await = static function (\React\Promise\PromiseInterface $promise) use ($bridge): array {
            $loop = $bridge->loop();
            $settled = false;
            $result = null;
            $error = null;
            $timer = $loop->addTimer(max(0.2, $bridge->timeout() + 0.5), static function () use (&$settled, &$error, $loop): void {
                if (!$settled) {
                    $settled = true;
                    $error = new RuntimeException('Stream Avatar bridge timed out.');
                    $loop->stop();
                }
            });

            $promise->then(
                static function (array $data) use (&$settled, &$result, $loop): void {
                    if (!$settled) {
                        $settled = true;
                        $result = $data;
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

            if (!$settled) {
                $settled = true;
                throw new RuntimeException('Stream Avatar bridge wait was interrupted before completion.');
            }
            if ($error !== null) {
                throw $error;
            }

            return is_array($result) ? StreamAvatarBridge::scrub($result) : [];
        };

        return [
            'avatar_status' => static fn (array $args): array => $await($bridge->status()),
            'avatar_diagnose' => static fn (array $args): array => $await($bridge->diagnose()),
            'avatar_chip' => static fn (array $args): array => $await($bridge->chip()),
            'avatar_move' => static fn (array $args): array => $await($bridge->move(
                (string) $args['command'],
                isset($args['mode']) && is_string($args['mode']) ? $args['mode'] : null,
            )),
            'avatar_preset' => static fn (array $args): array => $await($bridge->preset((string) $args['preset'])),
            'avatar_stop' => static fn (array $args): array => $await($bridge->stop()),
        ];
    }

    /**
     * Process a single line-delimited JSON-RPC 2.0 request.
     * Returns a single-line JSON response string, or null for empty lines and notifications.
     */
    public function handleLine(string $line): ?string
    {
        $this->pendingImageBlock = null;
        $response = $this->server->handleLine($line);
        $image = $this->pendingImageBlock;
        $this->pendingImageBlock = null;

        if ($response === null || $image === null) {
            return $response;
        }

        try {
            $decoded = json_decode($response, true, 32, JSON_THROW_ON_ERROR);
            if (is_array($decoded) && isset($decoded['result']['content']) && is_array($decoded['result']['content'])) {
                $decoded['result']['content'][] = [
                    'type' => 'image',
                    'data' => $image['data'],
                    'mimeType' => $image['mimeType'],
                ];

                return (string) json_encode($decoded, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
            }
        } catch (JsonException) {
            // Fall back to unmodified response.
        }

        return $response;
    }

    /**
     * Serve line-delimited JSON-RPC 2.0 over the provided streams until EOF.
     *
     * @param resource $in
     * @param resource $out
     */
    public function runStdio($in = STDIN, $out = STDOUT): int
    {
        while (($line = fgets($in)) !== false) {
            $response = $this->handleLine(rtrim($line, "\r\n"));
            if ($response !== null) {
                fwrite($out, $response . "\n");
                fflush($out);
            }
        }

        return 0;
    }

    /**
     * @param list<mixed> $entries
     * @return array<string, mixed>
     */
    public static function verifyAuditEntries(array $entries): array
    {
        $prevHash = str_repeat('0', 64);
        $checkedChain = false;
        $errors = [];
        foreach ($entries as $idx => $entry) {
            if (!is_array($entry)) {
                $errors[] = "entry {$idx}: expected object";
                continue;
            }
            if (array_key_exists('prev_hash', $entry) || array_key_exists('hash', $entry)) {
                $checkedChain = true;
                $declaredPrev = is_string($entry['prev_hash'] ?? null) ? $entry['prev_hash'] : '';
                if ($declaredPrev !== '' && !hash_equals($prevHash, $declaredPrev)) {
                    $errors[] = "entry {$idx}: prev_hash mismatch";
                    break;
                }
                $copy = $entry;
                $declaredHash = is_string($copy['hash'] ?? null) ? $copy['hash'] : '';
                unset($copy['hash']);
                $expectedHash = hash('sha256', (string) json_encode($copy, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));
                $matched = $declaredHash !== '' && hash_equals($expectedHash, $declaredHash);
                if (!$matched && $declaredHash !== '' && ($copy['schema'] ?? null) === 'rigmesh.agent_audit.v1') {
                    $canonicalKeys = [
                        'schema',
                        'prev_hash',
                        'ts_unix',
                        'actor_peer_id',
                        'op',
                        'tier_active',
                        'allowed',
                        'reason',
                        'args_summary',
                        'provenance',
                    ];
                    if (count($copy) === count($canonicalKeys)) {
                        $canonical = [];
                        $allPresent = true;
                        foreach ($canonicalKeys as $ck) {
                            if (!array_key_exists($ck, $copy)) {
                                $allPresent = false;
                                break;
                            }
                            $canonical[$ck] = $copy[$ck];
                        }
                        if ($allPresent) {
                            if (is_array($canonical['args_summary']) && $canonical['args_summary'] !== [] && !array_is_list($canonical['args_summary'])) {
                                ksort($canonical['args_summary']);
                            }
                            $canonicalHash = hash('sha256', (string) json_encode($canonical, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));
                            $matched = hash_equals($canonicalHash, $declaredHash);
                        }
                    }
                }
                if (!$matched) {
                    $errors[] = "entry {$idx}: hash mismatch";
                    break;
                }
                $prevHash = $declaredHash;
            }
        }

        return [
            'ok' => true,
            'verified' => $errors === [],
            'entry_count' => count($entries),
            'chain_checked' => $checkedChain,
            'errors' => array_map(static fn (string $e): string => PrivacySanitizer::sanitizeString($e), $errors),
            'provenance' => Provenance::Measured->value,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public static function verifyAuditFile(string $auditFile): array
    {
        if (is_link($auditFile)) {
            return [
                'ok' => true,
                'verified' => false,
                'entry_count' => 0,
                'chain_checked' => false,
                'errors' => ['Refusing symlink audit file.'],
                'provenance' => Provenance::Measured->value,
            ];
        }
        if (!is_file($auditFile)) {
            return [
                'ok' => true,
                'verified' => false,
                'entry_count' => 0,
                'chain_checked' => false,
                'errors' => ['Audit file not found or unreadable.'],
                'provenance' => Provenance::Untested->value,
            ];
        }

        $entries = [];
        $lines = @file($auditFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($lines === false) {
            return [
                'ok' => true,
                'verified' => false,
                'entry_count' => 0,
                'chain_checked' => false,
                'errors' => ['Unable to read audit file.'],
                'provenance' => Provenance::Measured->value,
            ];
        }
        foreach ($lines as $idx => $line) {
            try {
                $decoded = json_decode($line, true, 16, JSON_THROW_ON_ERROR);
            } catch (JsonException) {
                return [
                    'ok' => true,
                    'verified' => false,
                    'entry_count' => $idx,
                    'chain_checked' => false,
                    'errors' => ["line {$idx}: malformed JSON"],
                    'provenance' => Provenance::Measured->value,
                ];
            }
            if (!is_array($decoded)) {
                return [
                    'ok' => true,
                    'verified' => false,
                    'entry_count' => $idx,
                    'chain_checked' => false,
                    'errors' => ["line {$idx}: expected object"],
                    'provenance' => Provenance::Measured->value,
                ];
            }
            $entries[] = $decoded;
        }

        return self::verifyAuditEntries($entries);
    }

    /**
     * @param array<string, mixed> $args
     */
    private static function validateToolArgs(string $tool, array $args): ?string
    {
        return match ($tool) {
            'rigmesh_delegate_plan' => self::validateDelegatePlanArgs($args),
            'rigmesh_job_submit' => self::validateJobSubmitArgs($args),
            'rigmesh_job_status' => self::validateJobStatusArgs($args),
            'rigmesh_job_cancel' => self::validateJobCancelArgs($args),
            'rigmesh_audit_verify' => self::validateAuditVerifyArgs($args),
            'rigmesh_doctor' => self::validateDoctorArgs($args),
            'rigmesh_doctor_fix' => self::validateDoctorFixArgs($args),
            'avatar_move' => self::validateAvatarMoveArgs($args),
            'avatar_preset' => self::validateAvatarPresetArgs($args),
            default => null,
        };
    }

    /**
     * @param array<string, mixed> $args
     */
    private static function validateAvatarMoveArgs(array $args): ?string
    {
        if (!is_string($args['command'] ?? null) || trim($args['command']) === '' || strlen($args['command']) > 5000) {
            return 'command must be a non-empty string up to 5000 bytes.';
        }
        if (array_key_exists('mode', $args) && (!is_string($args['mode']) || !in_array($args['mode'], StreamAvatarBridge::ALLOWED_MOVE_MODES, true))) {
            return 'mode must be one of once, toggle, hold.';
        }

        return null;
    }

    /**
     * @param array<string, mixed> $args
     */
    private static function validateAvatarPresetArgs(array $args): ?string
    {
        if (!is_string($args['preset'] ?? null) || trim($args['preset']) === '' || strlen($args['preset']) > 128) {
            return 'preset must be a non-empty string up to 128 bytes.';
        }

        return null;
    }

    /**
     * @param array<string, mixed> $args
     */
    private static function validateDelegatePlanArgs(array $args): ?string
    {
        if (!is_string($args['workload_id'] ?? null) || trim($args['workload_id']) === '') {
            return 'workload_id must be a non-empty string.';
        }
        foreach (['required_features', 'required_vendors'] as $listKey) {
            if (!array_key_exists($listKey, $args)) {
                continue;
            }
            if (!is_array($args[$listKey]) || !array_is_list($args[$listKey])) {
                return "{$listKey} must be a list of strings.";
            }
            foreach ($args[$listKey] as $item) {
                if (!is_string($item)) {
                    return "{$listKey} must contain only strings.";
                }
            }
        }
        if (array_key_exists('min_vram_mb', $args) && (!is_int($args['min_vram_mb']) || $args['min_vram_mb'] < 0)) {
            return 'min_vram_mb must be a non-negative integer.';
        }
        if (array_key_exists('allow_degraded_local_fallback', $args) && !is_bool($args['allow_degraded_local_fallback'])) {
            return 'allow_degraded_local_fallback must be a boolean.';
        }

        return null;
    }

    /**
     * @param array<string, mixed> $args
     */
    private static function validateJobSubmitArgs(array $args): ?string
    {
        if (!is_string($args['workload_id'] ?? null) || trim($args['workload_id']) === '') {
            return 'workload_id must be a non-empty string.';
        }
        if (array_key_exists('params', $args) && (!is_array($args['params']) || ($args['params'] !== [] && array_is_list($args['params'])))) {
            return 'params must be an object.';
        }
        if (array_key_exists('timeout_seconds', $args) && (!is_int($args['timeout_seconds']) || $args['timeout_seconds'] < 0 || $args['timeout_seconds'] > 86_400)) {
            return 'timeout_seconds must be an integer between 0 and 86400.';
        }
        if (array_key_exists('job_id', $args) && (!is_string($args['job_id']) || trim($args['job_id']) === '')) {
            return 'job_id must be a non-empty string.';
        }

        return null;
    }

    /**
     * @param array<string, mixed> $args
     */
    private static function validateJobStatusArgs(array $args): ?string
    {
        if (array_key_exists('job_id', $args) && (!is_string($args['job_id']) || trim($args['job_id']) === '')) {
            return 'job_id must be a non-empty string.';
        }
        if (array_key_exists('state', $args) && (!is_string($args['state']) || !in_array($args['state'], JobManager::ALL_STATES, true))) {
            return 'state must be a valid job state.';
        }
        if (array_key_exists('limit', $args) && (!is_int($args['limit']) || $args['limit'] < 1 || $args['limit'] > 1_000)) {
            return 'limit must be an integer between 1 and 1000.';
        }

        return null;
    }

    /**
     * @param array<string, mixed> $args
     */
    private static function validateJobCancelArgs(array $args): ?string
    {
        if (!is_string($args['job_id'] ?? null) || trim($args['job_id']) === '') {
            return 'job_id must be a non-empty string.';
        }
        if (array_key_exists('reason', $args) && !is_string($args['reason'])) {
            return 'reason must be a string.';
        }

        return null;
    }

    /**
     * @param array<string, mixed> $args
     */
    private static function validateAuditVerifyArgs(array $args): ?string
    {
        if (array_key_exists('entries', $args) && (!is_array($args['entries']) || !array_is_list($args['entries']))) {
            return 'entries must be an array of objects.';
        }

        return null;
    }

    /**
     * @param array<string, mixed> $args
     */
    private static function validateDoctorArgs(array $args): ?string
    {
        if (array_key_exists('target', $args) && (!is_string($args['target']) || trim($args['target']) === '')) {
            return 'target must be a non-empty string.';
        }
        if (array_key_exists('only', $args)) {
            if (!is_array($args['only']) || !array_is_list($args['only'])) {
                return 'only must be a list of check ID strings.';
            }
            if (count($args['only']) > 32) {
                return 'only must contain at most 32 check IDs.';
            }
            foreach ($args['only'] as $item) {
                if (!is_string($item) || trim($item) === '') {
                    return 'only must contain only non-empty strings.';
                }
            }
        }

        return null;
    }

    /**
     * @param array<string, mixed> $args
     */
    private static function validateDoctorFixArgs(array $args): ?string
    {
        if (array_key_exists('target', $args) && (!is_string($args['target']) || trim($args['target']) === '')) {
            return 'target must be a non-empty string.';
        }
        if (array_key_exists('check_ids', $args)) {
            if (!is_array($args['check_ids']) || !array_is_list($args['check_ids'])) {
                return 'check_ids must be a list of check ID strings.';
            }
            if (count($args['check_ids']) > 32) {
                return 'check_ids must contain at most 32 check IDs.';
            }
            foreach ($args['check_ids'] as $item) {
                if (!is_string($item) || trim($item) === '') {
                    return 'check_ids must contain only non-empty strings.';
                }
            }
        }
        if (array_key_exists('dry_run', $args) && !is_bool($args['dry_run'])) {
            return 'dry_run must be a boolean.';
        }

        return null;
    }

    /**
     * @param array<array-key, mixed> $data
     * @return array<array-key, mixed>
     */
    private static function deepSanitize(array $data): array
    {
        return McpSanitizer::deepSanitize($data);
    }

    private static function sanitizeText(string $text): string
    {
        return McpSanitizer::sanitizeText($text);
    }
}
