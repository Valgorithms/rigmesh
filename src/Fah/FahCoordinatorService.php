<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Fah;

use Closure;
use React\Promise\PromiseInterface;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Discord\FahAlertPublisher;
use Valgorithms\Rigmesh\Discord\MessagePublisherInterface;
use Valgorithms\Rigmesh\Env\HostOsDetector;
use Valgorithms\Rigmesh\Hardware\Fah\FahClientInterface;
use Valgorithms\Rigmesh\Hardware\Telemetry\HostTelemetryCollector;
use Valgorithms\Rigmesh\Placement\FahContentionScheduler;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;

use function React\Promise\all;
use function React\Promise\reject;
use function React\Promise\resolve;

/**
 * Umbrella Folding@home (fah-client-bastet) coordinator composing local FAH control,
 * host telemetry, contention-aware scheduling, optional remote fleet dispatchers, and
 * deduplicated Discord alert publishing.
 */
final class FahCoordinatorService
{
    public const string STATUS_SCHEMA = FahClientInterface::STATUS_SCHEMA;
    public const string ALERTS_SCHEMA = 'rigmesh.fah.alerts.v1';
    public const string TICK_SCHEMA = 'rigmesh.fah.tick.v1';
    private const int MAX_RECENT_ALERTS = 100;

    private readonly HostTelemetryCollector $telemetryCollector;
    /** @var (Closure(): array<string, mixed>)|null */
    private readonly ?Closure $telemetryProvider;
    /** @var array<string, Closure(string, array<string, mixed>): PromiseInterface<array<string, mixed>>> */
    private array $peerDispatchers = [];
    /** @var (Closure(string, string, array<string, mixed>): PromiseInterface<array<string, mixed>>)|null */
    private readonly ?Closure $remoteDispatcher;
    private readonly ?FahAlertPublisher $alertPublisher;
    private readonly string $localPeerId;
    private readonly OsEnvironment $osEnv;
    /** @var Closure(): float */
    private readonly Closure $clock;

    /** @var list<array<string, mixed>> */
    private array $recentAlerts = [];

    private int $workloadSeq = 0;

    /** @var array<string, int> */
    private array $pendingWorkloads = [];

    /** @var PromiseInterface<null> */
    private PromiseInterface $opChain;

    /**
     * @param (callable(): array<string, mixed>)|null $telemetryProvider
     * @param array<string, callable(string, array<string, mixed>): PromiseInterface<array<string, mixed>>> $peerDispatchers
     * @param (callable(string, string, array<string, mixed>): PromiseInterface<array<string, mixed>>)|null $remoteDispatcher
     * @param (callable(): float)|null $clock
     */
    public function __construct(
        private readonly FahClientInterface $client,
        private readonly FahContentionScheduler $scheduler = new FahContentionScheduler(),
        ?HostTelemetryCollector $telemetryCollector = null,
        ?callable $telemetryProvider = null,
        array $peerDispatchers = [],
        ?callable $remoteDispatcher = null,
        ?FahAlertPublisher $alertPublisher = null,
        ?MessagePublisherInterface $messagePublisher = null,
        string $alertChannelId = '',
        ?string $localPeerId = null,
        ?OsEnvironment $osEnv = null,
        private readonly ?Provenance $provenance = null,
        ?callable $clock = null,
    ) {
        $this->osEnv = $osEnv ?? HostOsDetector::detect();
        $this->telemetryCollector = $telemetryCollector ?? new HostTelemetryCollector(osEnv: $this->osEnv);
        $this->telemetryProvider = $telemetryProvider !== null ? $telemetryProvider(...) : null;
        foreach ($peerDispatchers as $peerId => $dispatcher) {
            $this->registerPeerDispatcher((string) $peerId, $dispatcher);
        }
        $this->remoteDispatcher = $remoteDispatcher !== null ? $remoteDispatcher(...) : null;
        $this->clock = $clock !== null
            ? $clock(...)
            : static fn (): float => microtime(true);
        $this->localPeerId = ($localPeerId !== null && trim($localPeerId) !== '')
            ? trim($localPeerId)
            : 'local';
        $this->opChain = resolve(null);

        if ($alertPublisher !== null) {
            $this->alertPublisher = $alertPublisher;
        } elseif ($messagePublisher !== null && $alertChannelId !== '') {
            $this->alertPublisher = new FahAlertPublisher(
                publisher: $messagePublisher,
                channelId: $alertChannelId,
                cooldownSeconds: FahAlertPublisher::DEFAULT_COOLDOWN_SECONDS,
                clock: $this->clock,
            );
        } else {
            $this->alertPublisher = null;
        }
    }

    /**
     * Register or replace a remote peer dispatcher for fleet status/pause/resume/alerts.
     *
     * @param callable(string, array<string, mixed>): PromiseInterface<array<string, mixed>> $dispatcher
     */
    public function registerPeerDispatcher(string $peerId, callable $dispatcher): void
    {
        $trimmed = trim($peerId);
        if ($trimmed === '') {
            throw new RuntimeException('Remote FAH peerId must not be empty.');
        }
        $this->peerDispatchers[$trimmed] = $dispatcher(...);
    }

    public function client(): FahClientInterface
    {
        return $this->client;
    }

    public function scheduler(): FahContentionScheduler
    {
        return $this->scheduler;
    }

    public function alertPublisher(): ?FahAlertPublisher
    {
        return $this->alertPublisher;
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function recentAlerts(): array
    {
        return $this->recentAlerts;
    }

    public function close(): void
    {
        $this->pendingWorkloads = [];
        if (method_exists($this->client, 'close')) {
            $this->client->close();
        }
    }

    /**
     * Query local or fleet Folding@home status (rigmesh.fah.status.v1).
     *
     * @return PromiseInterface<array<string, mixed>>
     */
    public function status(?string $peerId = null): PromiseInterface
    {
        if ($this->isRemotePeerTarget($peerId)) {
            /** @var string $target */
            $target = $peerId;

            return $this->dispatchRemote($target, 'fah.status', [])->then(
                fn (array $res): array => $this->scrubWithProvenance($res, $target),
            );
        }

        return $this->client->status()->then(function (array $localStatus) use ($peerId): PromiseInterface {
            $localNorm = $this->scrubWithProvenance($localStatus, $this->localPeerId);

            if ($peerId !== null || $this->peerDispatchers === []) {
                $localNorm['fleet_total_ppd'] = (float) ($localNorm['total_ppd'] ?? 0.0);
                $localNorm['fleet_active_units'] = (int) ($localNorm['active_units'] ?? 0);
                $localNorm['fleet_completed_wus'] = (int) ($localNorm['completed_wus'] ?? 0);
                $localNorm['fleet_stalled_units'] = (int) ($localNorm['stalled_units'] ?? 0);
                $localNorm['peers'] = [$this->localPeerId => $localNorm];

                return resolve($localNorm);
            }

            return $this->fanOutRemote('fah.status', [])->then(function (array $peerResults) use ($localNorm): array {
                $peers = [$this->localPeerId => $localNorm];
                $fleetPpd = (float) ($localNorm['total_ppd'] ?? 0.0);
                $fleetActive = (int) ($localNorm['active_units'] ?? 0);
                $fleetCompleted = (int) ($localNorm['completed_wus'] ?? 0);
                $fleetStalled = (int) ($localNorm['stalled_units'] ?? 0);

                foreach ($peerResults as $pid => $entry) {
                    if (($entry['ok'] ?? false) === true && is_array($entry['result'] ?? null)) {
                        $peerStatus = $this->scrubWithProvenance($entry['result'], $pid);
                        $peers[$pid] = $peerStatus;
                        $fleetPpd += (float) ($peerStatus['total_ppd'] ?? 0.0);
                        $fleetActive += (int) ($peerStatus['active_units'] ?? 0);
                        $fleetCompleted += (int) ($peerStatus['completed_wus'] ?? 0);
                        $fleetStalled += (int) ($peerStatus['stalled_units'] ?? 0);
                    } else {
                        $peers[$pid] = PrivacySanitizer::sanitizeArray([
                            'peer_id' => $pid,
                            'connected' => false,
                            'error' => (string) ($entry['error'] ?? 'peer unreachable'),
                            'provenance' => Provenance::Untested->value,
                        ]);
                    }
                }

                $localNorm['fleet_total_ppd'] = round($fleetPpd, 2);
                $localNorm['fleet_active_units'] = $fleetActive;
                $localNorm['fleet_completed_wus'] = $fleetCompleted;
                $localNorm['fleet_stalled_units'] = $fleetStalled;
                $localNorm['peers'] = $peers;

                /** @var array<string, mixed> */
                return PrivacySanitizer::sanitizeArray($localNorm);
            });
        });
    }

    /**
     * Pause Folding@home locally, on a targeted peer, or across all registered fleet peers.
     *
     * @return PromiseInterface<array<string, mixed>>
     */
    public function pause(?string $peerId = null, ?string $group = null): PromiseInterface
    {
        $params = $group !== null && trim($group) !== '' ? ['group' => trim($group)] : [];

        if ($this->isRemotePeerTarget($peerId)) {
            /** @var string $target */
            $target = $peerId;

            return $this->dispatchRemote($target, 'fah.pause', $params)->then(
                fn (array $res): array => $this->scrubWithProvenance([
                    ...$res,
                    'action' => 'pause',
                ], $target),
            );
        }

        return $this->enqueueOp(function () use ($peerId, $group, $params): PromiseInterface {
            return $this->client->pause($group)->then(function (array $localRes) use ($peerId, $params): PromiseInterface {
                $out = $this->scrubWithProvenance([
                    ...$localRes,
                    'ok' => (bool) ($localRes['ok'] ?? true),
                    'action' => 'pause',
                ], $this->localPeerId);

                if ($peerId !== null || $this->peerDispatchers === []) {
                    return resolve($out);
                }

                return $this->fanOutRemote('fah.pause', $params)->then(function (array $peerResults) use ($out): array {
                    $fleetResults = [$this->localPeerId => $out];
                    foreach ($peerResults as $pid => $entry) {
                        $fleetResults[$pid] = ($entry['ok'] ?? false) === true && is_array($entry['result'] ?? null)
                            ? $this->scrubWithProvenance($entry['result'], $pid)
                            : PrivacySanitizer::sanitizeArray([
                                'ok' => false,
                                'peer_id' => $pid,
                                'error' => (string) ($entry['error'] ?? 'peer pause failed'),
                            ]);
                    }
                    $out['fleet_results'] = $fleetResults;

                    /** @var array<string, mixed> */
                    return PrivacySanitizer::sanitizeArray($out);
                });
            });
        });
    }

    /**
     * Resume Folding@home locally, on a targeted peer, or across all registered fleet peers.
     *
     * @return PromiseInterface<array<string, mixed>>
     */
    public function resume(?string $peerId = null, ?string $group = null): PromiseInterface
    {
        $params = $group !== null && trim($group) !== '' ? ['group' => trim($group)] : [];

        if ($this->isRemotePeerTarget($peerId)) {
            /** @var string $target */
            $target = $peerId;

            return $this->dispatchRemote($target, 'fah.resume', $params)->then(
                fn (array $res): array => $this->scrubWithProvenance([
                    ...$res,
                    'action' => 'resume',
                ], $target),
            );
        }

        return $this->enqueueOp(function () use ($peerId, $group, $params): PromiseInterface {
            return $this->client->resume($group)->then(function (array $localRes) use ($peerId, $params): PromiseInterface {
                $out = $this->scrubWithProvenance([
                    ...$localRes,
                    'ok' => (bool) ($localRes['ok'] ?? true),
                    'action' => 'resume',
                ], $this->localPeerId);

                if ($peerId !== null || $this->peerDispatchers === []) {
                    return resolve($out);
                }

                return $this->fanOutRemote('fah.resume', $params)->then(function (array $peerResults) use ($out): array {
                    $fleetResults = [$this->localPeerId => $out];
                    foreach ($peerResults as $pid => $entry) {
                        $fleetResults[$pid] = ($entry['ok'] ?? false) === true && is_array($entry['result'] ?? null)
                            ? $this->scrubWithProvenance($entry['result'], $pid)
                            : PrivacySanitizer::sanitizeArray([
                                'ok' => false,
                                'peer_id' => $pid,
                                'error' => (string) ($entry['error'] ?? 'peer resume failed'),
                            ]);
                    }
                    $out['fleet_results'] = $fleetResults;

                    /** @var array<string, mixed> */
                    return PrivacySanitizer::sanitizeArray($out);
                });
            });
        });
    }

    /**
     * Retrieve recent sanitized thermal and work-unit stall alerts for local node or fleet.
     *
     * @return PromiseInterface<array<string, mixed>>
     */
    public function alerts(?string $peerId = null): PromiseInterface
    {
        if ($this->isRemotePeerTarget($peerId)) {
            /** @var string $target */
            $target = $peerId;

            return $this->dispatchRemote($target, 'fah.alerts', [])->then(
                fn (array $res): array => $this->scrubWithProvenance([
                    'schema' => self::ALERTS_SCHEMA,
                    ...$res,
                ], $target),
            );
        }

        $localPayload = [
            'schema' => self::ALERTS_SCHEMA,
            'peer_id' => $this->localPeerId,
            'alerts' => $this->recentAlerts,
            'count' => count($this->recentAlerts),
            'provenance' => ($this->provenance ?? Provenance::Untested)->value,
            'os_env' => $this->osEnv->value,
        ];

        if ($peerId !== null || $this->peerDispatchers === []) {
            /** @var array<string, mixed> */
            return resolve(PrivacySanitizer::sanitizeArray($localPayload));
        }

        return $this->fanOutRemote('fah.alerts', [])->then(function (array $peerResults) use ($localPayload): array {
            $combined = $localPayload['alerts'];
            $peerAlerts = [$this->localPeerId => $localPayload['alerts']];

            foreach ($peerResults as $pid => $entry) {
                if (($entry['ok'] ?? false) === true && is_array($entry['result'] ?? null)) {
                    $list = is_array($entry['result']['alerts'] ?? null) ? $entry['result']['alerts'] : [];
                    $peerAlerts[$pid] = $list;
                    foreach ($list as $item) {
                        if (is_array($item)) {
                            $combined[] = $item;
                        }
                    }
                }
            }

            $localPayload['alerts'] = $combined;
            $localPayload['count'] = count($combined);
            $localPayload['peer_alerts'] = $peerAlerts;

            /** @var array<string, mixed> */
            return PrivacySanitizer::sanitizeArray($localPayload);
        });
    }

    /**
     * Notify scheduler that a compute workload is starting; pauses active FAH folding before execution.
     *
     * @return PromiseInterface<array<string, mixed>>
     */
    public function onComputeWorkloadStarting(string $workloadId): PromiseInterface
    {
        $token = ++$this->workloadSeq;
        $this->pendingWorkloads[$workloadId] = $token;

        return $this->enqueueOp(function () use ($workloadId, $token): PromiseInterface {
            if (($this->pendingWorkloads[$workloadId] ?? null) !== $token) {
                return resolve($this->buildWorkloadStartResponse(
                    $workloadId,
                    [
                        'action' => 'noop',
                        'reason' => 'workload_already_finished',
                        'workload_id' => $workloadId,
                    ],
                    [
                        'schema' => self::STATUS_SCHEMA,
                        'connected' => false,
                        'paused' => false,
                        'folding' => false,
                        'provenance' => ($this->provenance ?? Provenance::Untested)->value,
                    ],
                ));
            }

            return $this->client->status()->then(function (array $status) use ($workloadId, $token): PromiseInterface {
                if (($this->pendingWorkloads[$workloadId] ?? null) !== $token) {
                    return resolve($this->buildWorkloadStartResponse(
                        $workloadId,
                        [
                            'action' => 'noop',
                            'reason' => 'workload_already_finished',
                            'workload_id' => $workloadId,
                        ],
                        $status,
                    ));
                }

                $now = ($this->clock)();
                $fahFolding = (bool) ($status['folding'] ?? false);
                $decision = $this->scheduler->onWorkloadStarting($workloadId, $fahFolding, $now);

                if ($decision['action'] === 'pause_fah') {
                    return $this->client->pause()->then(
                        fn (array $pauseStatus): array => $this->buildWorkloadStartResponse($workloadId, $decision, $pauseStatus),
                    );
                }

                return resolve($this->buildWorkloadStartResponse($workloadId, $decision, $status));
            });
        });
    }

    /**
     * Notify scheduler that a compute workload finished and immediately evaluate resume/alerts.
     *
     * @return PromiseInterface<array<string, mixed>>
     */
    public function onComputeWorkloadFinished(string $workloadId): PromiseInterface
    {
        unset($this->pendingWorkloads[$workloadId]);

        return $this->enqueueOp(function () use ($workloadId): PromiseInterface {
            $now = ($this->clock)();
            $this->scheduler->onWorkloadFinished($workloadId, $now);

            return $this->executeTick()->then(
                static function (array $tickResult) use ($workloadId): array {
                    /** @var array<string, mixed> */
                    return PrivacySanitizer::sanitizeArray([
                        ...$tickResult,
                        'workload_id' => $workloadId,
                    ]);
                },
            );
        });
    }

    /**
     * Evaluate FAH resume readiness against telemetry/cooldown and emit deduplicated thermal/stall alerts.
     *
     * @return PromiseInterface<array<string, mixed>>
     */
    public function tick(): PromiseInterface
    {
        return $this->enqueueOp(fn (): PromiseInterface => $this->executeTick());
    }

    /**
     * @return PromiseInterface<array<string, mixed>>
     */
    private function executeTick(): PromiseInterface
    {
        $now = ($this->clock)();
        $telemetry = $this->collectTelemetry();

        return $this->client->status()->then(function (array $fahStatus) use ($telemetry, $now): PromiseInterface {
            if ($this->pendingWorkloads !== []) {
                return $this->finalizeTick($fahStatus, $telemetry, [
                    'action' => 'hold',
                    'reason' => 'workload_active',
                ], $now);
            }

            $connected = (bool) ($fahStatus['connected'] ?? false);
            $fahPaused = (bool) ($fahStatus['paused'] ?? false);

            if ($connected) {
                $resumeDecision = $this->scheduler->evaluateResume($telemetry, $fahPaused, $now);
            } else {
                $resumeDecision = [
                    'action' => 'noop',
                    'reason' => 'fah_disconnected',
                ];
            }

            if ($resumeDecision['action'] === 'resume_fah' && $this->pendingWorkloads === []) {
                $statusPromise = $this->client->resume();
            } else {
                if ($resumeDecision['action'] === 'resume_fah') {
                    $resumeDecision = [
                        'action' => 'hold',
                        'reason' => 'workload_active',
                    ];
                }
                $statusPromise = resolve($fahStatus);
            }

            return $statusPromise->then(
                fn (array $updatedStatus): PromiseInterface => $this->finalizeTick($updatedStatus, $telemetry, $resumeDecision, $now),
            );
        });
    }

    /**
     * @param array<string, mixed> $updatedStatus
     * @param array<string, mixed> $telemetry
     * @param array{action: string, reason: string} $resumeDecision
     * @return PromiseInterface<array<string, mixed>>
     */
    private function finalizeTick(array $updatedStatus, array $telemetry, array $resumeDecision, float $now): PromiseInterface
    {
        $provenance = $this->resolveProvenance($updatedStatus, $telemetry);
        $rawAlerts = $this->scheduler->evaluateAlerts($telemetry, $updatedStatus, $now);
        $alerts = [];
        foreach ($rawAlerts as $alert) {
            $enriched = PrivacySanitizer::sanitizeArray([
                ...$alert,
                'peer_id' => $this->localPeerId,
                'provenance' => $provenance,
                'os_env' => $this->osEnv->value,
            ]);
            $alerts[] = $enriched;
            $this->recordAlert($enriched);
        }

        $publishPromise = ($this->alertPublisher !== null && $alerts !== [])
            ? $this->alertPublisher->publishAlerts($alerts, $now)
            : resolve(0);

        return $publishPromise->then(function (int $publishedCount) use ($resumeDecision, $telemetry, $updatedStatus, $alerts, $provenance): array {
            $payload = [
                'ok' => true,
                'schema' => self::TICK_SCHEMA,
                'peer_id' => $this->localPeerId,
                'action' => $resumeDecision['action'],
                'reason' => $resumeDecision['reason'],
                'paused_by_rigmesh' => $this->scheduler->isPausedByRigmesh(),
                'active_workloads' => $this->scheduler->activeWorkloadIds(),
                'telemetry' => $telemetry,
                'fah_status' => $updatedStatus,
                'alerts' => $alerts,
                'alerts_emitted' => count($alerts),
                'alerts_published' => $publishedCount,
                'provenance' => $provenance,
                'os_env' => $this->osEnv->value,
            ];

            /** @var array<string, mixed> */
            return PrivacySanitizer::sanitizeArray($payload);
        });
    }

    /**
     * Serialize state-changing FAH operations strictly FIFO so async status/control round-trips
     * never interleave out of order.
     *
     * @template T
     * @param callable(): PromiseInterface<T> $fn
     * @return PromiseInterface<T>
     */
    private function enqueueOp(callable $fn): PromiseInterface
    {
        $run = static function () use ($fn): PromiseInterface {
            try {
                return $fn();
            } catch (Throwable $e) {
                return reject($e);
            }
        };

        $next = $this->opChain->then($run, $run);
        $this->opChain = $next->then(
            static fn (): mixed => null,
            static fn (): mixed => null,
        );

        return $next;
    }

    /**
     * @return array<string, mixed>
     */
    private function collectTelemetry(): array
    {
        $raw = $this->telemetryProvider !== null
            ? ($this->telemetryProvider)()
            : $this->telemetryCollector->collect();

        if (!isset($raw['os_env'])) {
            $raw['os_env'] = $this->osEnv->value;
        }

        /** @var array<string, mixed> */
        return PrivacySanitizer::sanitizeArray($raw);
    }

    /**
     * @param array{action: string, reason: string, workload_id: string} $decision
     * @param array<string, mixed> $fahStatus
     * @return array<string, mixed>
     */
    private function buildWorkloadStartResponse(string $workloadId, array $decision, array $fahStatus): array
    {
        $cleanStatus = $this->scrubWithProvenance($fahStatus, $this->localPeerId);

        /** @var array<string, mixed> */
        return PrivacySanitizer::sanitizeArray([
            'ok' => true,
            'workload_id' => $workloadId,
            'peer_id' => $this->localPeerId,
            'action' => $decision['action'],
            'reason' => $decision['reason'],
            'paused_by_rigmesh' => $this->scheduler->isPausedByRigmesh(),
            'active_workloads' => $this->scheduler->activeWorkloadIds(),
            'fah_status' => $cleanStatus,
            'provenance' => $cleanStatus['provenance'],
            'os_env' => $this->osEnv->value,
        ]);
    }

    private function isRemotePeerTarget(?string $peerId): bool
    {
        if ($peerId === null) {
            return false;
        }
        $trimmed = trim($peerId);

        return $trimmed !== '' && $trimmed !== 'local' && $trimmed !== $this->localPeerId;
    }

    /**
     * @param array<string, mixed> $params
     * @return PromiseInterface<array<string, mixed>>
     */
    private function dispatchRemote(string $peerId, string $op, array $params): PromiseInterface
    {
        $trimmed = trim($peerId);
        if (isset($this->peerDispatchers[$trimmed])) {
            try {
                return ($this->peerDispatchers[$trimmed])($op, $params);
            } catch (Throwable $e) {
                return reject(new RuntimeException(PrivacySanitizer::sanitizeString($e->getMessage()), 0, $e));
            }
        }

        if ($this->remoteDispatcher !== null) {
            try {
                return ($this->remoteDispatcher)($trimmed, $op, $params);
            } catch (Throwable $e) {
                return reject(new RuntimeException(PrivacySanitizer::sanitizeString($e->getMessage()), 0, $e));
            }
        }

        return reject(new RuntimeException("Unknown FAH peer '{$trimmed}'."));
    }

    /**
     * @param array<string, mixed> $params
     * @return PromiseInterface<array<string, array{ok: bool, result?: array<string, mixed>, error?: string}>>
     */
    private function fanOutRemote(string $op, array $params): PromiseInterface
    {
        if ($this->peerDispatchers === []) {
            return resolve([]);
        }

        $promises = [];
        foreach ($this->peerDispatchers as $peerId => $dispatcher) {
            try {
                $p = $dispatcher($op, $params)->then(
                    static fn (array $result): array => [
                        'peer_id' => $peerId,
                        'ok' => true,
                        'result' => $result,
                    ],
                    static fn (Throwable $e): array => [
                        'peer_id' => $peerId,
                        'ok' => false,
                        'error' => PrivacySanitizer::sanitizeString($e->getMessage()),
                    ],
                );
            } catch (Throwable $e) {
                $p = resolve([
                    'peer_id' => $peerId,
                    'ok' => false,
                    'error' => PrivacySanitizer::sanitizeString($e->getMessage()),
                ]);
            }
            $promises[] = $p;
        }

        return all($promises)->then(static function (array $items): array {
            $mapped = [];
            foreach ($items as $item) {
                $pid = (string) ($item['peer_id'] ?? '');
                if ($pid === '') {
                    continue;
                }
                unset($item['peer_id']);
                $mapped[$pid] = $item;
            }

            return $mapped;
        });
    }

    /**
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    private function scrubWithProvenance(array $payload, string $peerId): array
    {
        $payload['peer_id'] = (string) ($payload['peer_id'] ?? $peerId);
        if (!isset($payload['os_env']) || !is_string($payload['os_env']) || $payload['os_env'] === '') {
            $payload['os_env'] = $this->osEnv->value;
        }
        $payload['provenance'] = $this->resolveProvenance($payload);

        /** @var array<string, mixed> */
        return PrivacySanitizer::sanitizeArray($payload);
    }

    /**
     * @param array<string, mixed> $fahStatus
     * @param array<string, mixed> $telemetry
     */
    private function resolveProvenance(array $fahStatus, array $telemetry = []): string
    {
        if ($this->provenance !== null) {
            return $this->provenance->value;
        }

        $fahProv = is_string($fahStatus['provenance'] ?? null) ? $fahStatus['provenance'] : '';
        $telProv = is_string($telemetry['provenance'] ?? null) ? $telemetry['provenance'] : '';

        if ($fahProv === Provenance::Simulated->value || $telProv === Provenance::Simulated->value) {
            return Provenance::Simulated->value;
        }
        if ($fahProv === Provenance::Measured->value) {
            return Provenance::Measured->value;
        }
        if (($fahStatus['connected'] ?? false) === true) {
            return Provenance::Measured->value;
        }

        return Provenance::Untested->value;
    }

    /**
     * @param array<string, mixed> $alert
     */
    private function recordAlert(array $alert): void
    {
        if (count($this->recentAlerts) >= self::MAX_RECENT_ALERTS) {
            array_shift($this->recentAlerts);
        }
        $this->recentAlerts[] = $alert;
    }
}
