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
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;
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

    /** @var list<string> */
    private const array SUPPORTED_PROTOCOL_VERSIONS = [
        '2024-11-05',
        '2025-03-26',
        '2025-06-18',
    ];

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

    /** @var array<string, array{description: string, allowed_args: list<string>, required_args: list<string>, schema: array<string, mixed>}> */
    private array $activeToolDefinitions;

    /** @var array<string, callable(array<string, mixed>): array<string, mixed>> */
    private array $handlers;

    /**
     * @param array<string, callable(array<string, mixed>): array<string, mixed>> $handlers
     */
    public function __construct(array $handlers = [], ?StreamAvatarBridge $avatarBridge = null)
    {
        $this->activeToolDefinitions = $avatarBridge !== null
            ? array_merge(self::TOOL_DEFINITIONS, self::AVATAR_TOOL_DEFINITIONS)
            : self::TOOL_DEFINITIONS;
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
            'rigmesh_job_submit' => static function (array $args) use ($jobs): array {
                if ($jobs === null) {
                    throw new RuntimeException('Job manager is not configured.');
                }
                $job = $jobs->submit(
                    workloadId: (string) $args['workload_id'],
                    params: is_array($args['params'] ?? null) ? $args['params'] : [],
                    jobId: isset($args['job_id']) ? (string) $args['job_id'] : null,
                    timeoutSeconds: isset($args['timeout_seconds']) ? (int) $args['timeout_seconds'] : null,
                    submittedByPeer: 'mcp-stdio',
                );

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

        return new self($handlers, $avatarBridge);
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
        $trimmed = trim($line);
        if ($trimmed === '') {
            return null;
        }

        try {
            $decoded = json_decode($trimmed, true, 32, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return $this->encodeError(null, -32700, 'Parse error');
        }

        if (!is_array($decoded) || array_is_list($decoded)) {
            return $this->encodeError(null, -32600, 'Invalid Request');
        }

        $hasId = array_key_exists('id', $decoded);
        $id = $hasId ? $decoded['id'] : null;
        if ($hasId && !is_int($id) && !is_string($id) && $id !== null) {
            return $this->encodeError(null, -32600, 'Invalid Request: id must be string, integer, or null.');
        }

        if (($decoded['jsonrpc'] ?? null) !== '2.0' || !is_string($decoded['method'] ?? null) || $decoded['method'] === '') {
            return $this->encodeError($id, -32600, 'Invalid Request');
        }

        $method = $decoded['method'];
        $params = $decoded['params'] ?? [];
        if (!is_array($params)) {
            return $this->encodeError($id, -32602, 'Invalid params: expected object.');
        }

        if ($method === 'notifications/initialized') {
            return null;
        }
        if (str_starts_with($method, 'notifications/') && !$hasId) {
            return null;
        }

        if (!$hasId) {
            return null;
        }

        return match ($method) {
            'initialize' => $this->handleInitialize($id, $params),
            'ping' => $this->encodeResult($id, (object) []),
            'tools/list' => $this->handleToolsList($id),
            'tools/call' => $this->handleToolsCall($id, $params),
            default => $this->encodeError($id, -32601, "Method not found: {$method}"),
        };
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
                if ($declaredHash === '' || !hash_equals($expectedHash, $declaredHash)) {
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
        if (!is_file($auditFile) || !is_readable($auditFile)) {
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
        $lines = file($auditFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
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
     * @param array<array-key, mixed> $params
     */
    private function handleInitialize(int|string|null $id, array $params): string
    {
        $requested = is_string($params['protocolVersion'] ?? null) ? $params['protocolVersion'] : self::DEFAULT_PROTOCOL_VERSION;
        $version = in_array($requested, self::SUPPORTED_PROTOCOL_VERSIONS, true)
            ? $requested
            : self::DEFAULT_PROTOCOL_VERSION;

        return $this->encodeResult($id, [
            'protocolVersion' => $version,
            'capabilities' => [
                'tools' => ['listChanged' => false],
            ],
            'serverInfo' => [
                'name' => self::SERVER_NAME,
                'version' => self::SERVER_VERSION,
            ],
        ]);
    }

    private function handleToolsList(int|string|null $id): string
    {
        $tools = [];
        foreach ($this->activeToolDefinitions as $name => $def) {
            $schema = $def['schema'];
            if ($schema['properties'] === []) {
                $schema['properties'] = (object) [];
            }
            $tools[] = [
                'name' => $name,
                'description' => $def['description'],
                'inputSchema' => $schema,
            ];
        }

        return $this->encodeResult($id, ['tools' => $tools]);
    }

    /**
     * @param array<array-key, mixed> $params
     */
    private function handleToolsCall(int|string|null $id, array $params): string
    {
        $name = $params['name'] ?? null;
        if (!is_string($name) || !isset($this->activeToolDefinitions[$name])) {
            return $this->encodeError($id, -32602, 'Unknown tool.');
        }

        $allowedParamKeys = ['name', 'arguments', '_meta'];
        foreach (array_keys($params) as $k) {
            if (!is_string($k) || !in_array($k, $allowedParamKeys, true)) {
                return $this->encodeError($id, -32602, "Unexpected parameter: '{$k}'.");
            }
        }

        $rawArgs = $params['arguments'] ?? [];
        if (!is_array($rawArgs)) {
            return $this->encodeError($id, -32602, 'Tool arguments must be an object.');
        }
        if ($rawArgs !== [] && array_is_list($rawArgs)) {
            return $this->encodeError($id, -32602, 'Tool arguments must be an object.');
        }

        $def = $this->activeToolDefinitions[$name];
        foreach (array_keys($rawArgs) as $argKey) {
            if (!is_string($argKey) || !in_array($argKey, $def['allowed_args'], true)) {
                return $this->encodeError($id, -32602, "Unexpected argument '{$argKey}' for tool '{$name}'.");
            }
        }
        foreach ($def['required_args'] as $reqKey) {
            if (!array_key_exists($reqKey, $rawArgs)) {
                return $this->encodeError($id, -32602, "Missing required argument '{$reqKey}' for tool '{$name}'.");
            }
        }

        $typeError = self::validateToolArgs($name, $rawArgs);
        if ($typeError !== null) {
            return $this->encodeError($id, -32602, $typeError);
        }

        if (!isset($this->handlers[$name])) {
            return $this->encodeError($id, -32603, "Tool '{$name}' is not configured.");
        }

        try {
            $rawResult = ($this->handlers[$name])($rawArgs);
        } catch (InvalidArgumentException $e) {
            return $this->encodeError($id, -32602, self::sanitizeText($e->getMessage()));
        } catch (Throwable $e) {
            return $this->encodeError($id, -32603, self::sanitizeText($e->getMessage()));
        }

        $sanitized = self::deepSanitize($rawResult);
        try {
            $text = json_encode($sanitized, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return $this->encodeError($id, -32603, 'Tool result could not be serialized.');
        }

        return $this->encodeResult($id, [
            'content' => [
                ['type' => 'text', 'text' => $text],
            ],
            'structuredContent' => $sanitized,
            'isError' => false,
        ]);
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
     * @param array<array-key, mixed> $data
     * @return array<array-key, mixed>
     */
    private static function deepSanitize(array $data): array
    {
        $sanitized = PrivacySanitizer::sanitizeArray($data);
        foreach ($sanitized as $k => $v) {
            if (is_string($k)) {
                $lower = strtolower(trim($k));
                if (in_array($lower, ['local_path', 'host_path', 'root_path', 'absolute_path', 'file_path', 'state_file', 'endpoint', 'public_key_b64'], true)) {
                    $sanitized[$k] = PrivacySanitizer::REDACTED;
                    continue;
                }
            }
            if (is_string($v)) {
                $sanitized[$k] = self::sanitizeText($v);
            } elseif (is_array($v)) {
                $sanitized[$k] = self::deepSanitize($v);
            }
        }

        return $sanitized;
    }

    private static function sanitizeText(string $text): string
    {
        $out = PrivacySanitizer::sanitizeString($text);
        // Strip remaining generic POSIX/Windows absolute paths outside already-redacted markers.
        $out = (string) preg_replace('/(?i)[A-Z]:\\\\(?:[^\s"\'\\\\]+\\\\)+[^\s"\'\\\\]*/', '[REDACTED_PATH]', $out);
        $out = (string) preg_replace('/(?<![\w\[])\/(?:home|Users|tmp|var|etc|opt|root|proc|sys)\/[^\s"\']*/', '[REDACTED_PATH]', $out);

        return $out;
    }

    private function encodeResult(int|string|null $id, mixed $result): string
    {
        return (string) json_encode([
            'jsonrpc' => '2.0',
            'id' => $id,
            'result' => $result,
        ], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    }

    private function encodeError(int|string|null $id, int $code, string $message): string
    {
        return (string) json_encode([
            'jsonrpc' => '2.0',
            'id' => $id,
            'error' => [
                'code' => $code,
                'message' => self::sanitizeText($message),
            ],
        ], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    }
}
