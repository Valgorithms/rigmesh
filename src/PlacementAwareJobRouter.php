<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh;

use Valgorithms\Rigmesh\Build\Policy\BuildPolicy;
use Valgorithms\Rigmesh\Ml\Policy\MlPolicy;
use Valgorithms\Rigmesh\Placement\CandidateMetrics;
use Valgorithms\Rigmesh\Placement\CapabilityDelegationPlanner;
use Valgorithms\Rigmesh\Placement\DelegationPlan;
use Valgorithms\Rigmesh\Placement\PlacementEngine;
use Valgorithms\Rigmesh\Protocol\Dto\CapabilityRequirement;
use Valgorithms\Rigmesh\Protocol\Dto\NodeCapabilityProfile;
use Valgorithms\Rigmesh\Protocol\Dto\PlacementVerdict;
use Valgorithms\Rigmesh\Protocol\Dto\WorkloadSpec;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\DeviceKind;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Enum\VerdictKind;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Video\Policy\VideoPolicy;

/**
 * Combines SharePolicy, domain policies (Video/ML/Build), CapabilityDelegationPlanner,
 * and PlacementEngine to decide whether a job executes locally, offloads to a capable
 * trusted peer, or fails closed as unroutable.
 */
final class PlacementAwareJobRouter
{
    /** @var list<string> */
    private const array HARDWARE_VIDEO_ENCODERS = [
        'h264_nvenc',
        'hevc_nvenc',
        'av1_nvenc',
        'h264_amf',
        'hevc_amf',
        'h264_qsv',
        'hevc_qsv',
        'h264_vaapi',
        'hevc_vaapi',
        'h264_videotoolbox',
        'hevc_videotoolbox',
    ];

    public function __construct(
        private readonly SharePolicy $policy,
        private readonly TrustStore $trustStore,
        private readonly PeerCapabilityDirectory $peerDirectory,
        private readonly CapabilityDelegationPlanner $delegationPlanner,
        private readonly PlacementEngine $placement,
    ) {
    }

    /**
     * Derive default capability requirements for video/ml/build workloads, merged with
     * any explicit `capability_requirement` array in `$params`.
     *
     * @param array<string, mixed> $params
     */
    public static function requirementForWorkload(string $workloadId, array $params = []): CapabilityRequirement
    {
        $base = isset($params['capability_requirement']) && is_array($params['capability_requirement'])
            ? CapabilityRequirement::fromArray($params['capability_requirement'])
            : new CapabilityRequirement();

        $requiredFeatures = $base->requiredFeatures;
        $preferredFeatures = $base->preferredFeatures;
        $requiredDeviceKinds = $base->requiredDeviceKinds;

        if (str_starts_with($workloadId, 'video.')) {
            self::addUniqueString($requiredFeatures, 'runner:video');

            if ($workloadId === 'video.transcode') {
                $spec = isset($params['spec']) && is_array($params['spec']) ? $params['spec'] : [];
                $codec = strtolower(trim((string) ($spec['video_codec'] ?? '')));
                if ($codec !== '' && in_array($codec, self::HARDWARE_VIDEO_ENCODERS, true)) {
                    self::addUniqueString($requiredFeatures, $codec);
                }
            }

            if ($workloadId === 'video.analyze') {
                $analyzer = strtolower(trim((string) ($params['analyzer'] ?? '')));
                if ($analyzer === 'optical_vibration') {
                    self::addUniqueString($requiredFeatures, 'runner:video:forensic');
                }
            }
        } elseif (str_starts_with($workloadId, 'ml.')) {
            self::addUniqueString($requiredFeatures, 'runner:ml');

            $preferredDevice = strtolower(trim((string) ($params['preferred_device'] ?? '')));
            if ($preferredDevice !== '') {
                if (str_contains($preferredDevice, 'npu')) {
                    self::addUniqueDeviceKind($requiredDeviceKinds, DeviceKind::Npu);
                } elseif (
                    str_contains($preferredDevice, 'dgpu')
                    || str_contains($preferredDevice, 'cuda')
                    || str_contains($preferredDevice, 'rocm')
                ) {
                    self::addUniqueDeviceKind($requiredDeviceKinds, DeviceKind::Dgpu);
                } elseif (str_contains($preferredDevice, 'igpu')) {
                    self::addUniqueDeviceKind($requiredDeviceKinds, DeviceKind::Igpu);
                } elseif (str_contains($preferredDevice, 'gpu') || str_contains($preferredDevice, 'vulkan')) {
                    self::addUniqueDeviceKind($requiredDeviceKinds, DeviceKind::Dgpu);
                    self::addUniqueDeviceKind($requiredDeviceKinds, DeviceKind::Igpu);
                } elseif (str_contains($preferredDevice, 'cpu')) {
                    self::addUniqueDeviceKind($requiredDeviceKinds, DeviceKind::Cpu);
                }
            }

            $preferredRuntime = strtolower(trim((string) ($params['preferred_runtime'] ?? '')));
            if ($preferredRuntime !== '') {
                self::addUniqueString($preferredFeatures, 'ml:' . $preferredRuntime);
            }
        } elseif (str_starts_with($workloadId, 'build.')) {
            self::addUniqueString($requiredFeatures, 'runner:build');

            $adapter = strtolower(trim((string) ($params['adapter'] ?? '')));
            if ($adapter !== '') {
                self::addUniqueString($requiredFeatures, 'toolchain:' . $adapter);
            }
        }

        return new CapabilityRequirement(
            requiredVendors: $base->requiredVendors,
            requiredDeviceKinds: $requiredDeviceKinds,
            requiredBackends: $base->requiredBackends,
            requiredFeatures: $requiredFeatures,
            requiredAnyFeatures: $base->requiredAnyFeatures,
            preferredFeatures: $preferredFeatures,
            preferredVendors: $base->preferredVendors,
            requiredOsEnvs: $base->requiredOsEnvs,
            minMemoryBytes: $base->minMemoryBytes,
            allowDegradedLocalFallback: $base->allowDegradedLocalFallback,
        );
    }

    /**
     * Enforce global SharePolicy and per-domain remote execution flags (default-closed).
     *
     * @return array{allowed: bool, reason: string}
     */
    public function isRemoteAllowedForWorkload(
        string $workloadId,
        ?VideoPolicy $videoPolicy = null,
        ?MlPolicy $mlPolicy = null,
        ?BuildPolicy $buildPolicy = null,
    ): array {
        if ($this->policy->isEmergencyStopped()) {
            return ['allowed' => false, 'reason' => 'Remote execution blocked: emergency stop is active.'];
        }
        if (!$this->policy->networkEnabled) {
            return ['allowed' => false, 'reason' => 'Remote execution disabled by SharePolicy (local-only mode).'];
        }

        if (str_starts_with($workloadId, 'video.')) {
            if ($videoPolicy === null || !$videoPolicy->allowRemoteProcessing) {
                return ['allowed' => false, 'reason' => 'Remote video processing disabled by VideoPolicy.'];
            }
        } elseif (str_starts_with($workloadId, 'ml.')) {
            if ($mlPolicy === null || !$mlPolicy->allowRemoteInference) {
                return ['allowed' => false, 'reason' => 'Remote ML inference disabled by MlPolicy.'];
            }
        } elseif (str_starts_with($workloadId, 'build.')) {
            if ($buildPolicy === null || !$buildPolicy->allowRemoteBuild) {
                return ['allowed' => false, 'reason' => 'Remote build execution disabled by BuildPolicy.'];
            }
        }

        return ['allowed' => true, 'reason' => 'Remote execution permitted by policy.'];
    }

    /**
     * Evaluate capability constraints, remote policy gates, and placement benchmarks
     * to choose local execution, a remote trusted peer, or unroutable failure.
     *
     * @param array<string, mixed> $params
     * @param list<CandidateMetrics> $remoteCandidates
     * @return array{
     *   target: string,
     *   target_peer_id: ?string,
     *   reason: string,
     *   verdict: PlacementVerdict,
     *   delegation_plan: DelegationPlan,
     *   remote_allowed: bool
     * }
     */
    public function decide(
        string $workloadId,
        array $params,
        NodeCapabilityProfile $localProfile,
        bool $hasLocalRunner,
        ?VideoPolicy $videoPolicy = null,
        ?MlPolicy $mlPolicy = null,
        ?BuildPolicy $buildPolicy = null,
        ?string $explicitTargetPeer = null,
        ?CandidateMetrics $localBaseline = null,
        array $remoteCandidates = [],
        ?float $nowSeconds = null,
    ): array {
        $req = self::requirementForWorkload($workloadId, $params);
        $spec = new WorkloadSpec(id: $workloadId, capabilityRequirement: $req);

        [$remotes, $excluded] = $this->collectEligiblePeers($nowSeconds);

        $plan = $this->delegationPlanner->plan(
            spec: $spec,
            localProfile: $localProfile,
            remoteProfiles: $remotes,
            excludedPeerIds: $excluded,
            localFailedAtRuntime: false,
            requiredScope: CapabilityScope::Compute,
        );

        $remoteGate = $this->isRemoteAllowedForWorkload($workloadId, $videoPolicy, $mlPolicy, $buildPolicy);

        // 1. Explicit remote target peer.
        if ($explicitTargetPeer !== null && $explicitTargetPeer !== '' && $explicitTargetPeer !== $localProfile->peerId) {
            if (!$remoteGate['allowed']) {
                return [
                    'target' => 'unroutable',
                    'target_peer_id' => null,
                    'reason' => $remoteGate['reason'],
                    'verdict' => new PlacementVerdict(
                        verdict: VerdictKind::DoesNotBenefit,
                        reason: $remoteGate['reason'],
                        targetPeerId: $explicitTargetPeer,
                        provenance: $localProfile->provenance,
                    ),
                    'delegation_plan' => $plan,
                    'remote_allowed' => false,
                ];
            }

            if (!$this->trustStore->isTrusted($explicitTargetPeer)) {
                $reason = "Target peer '{$explicitTargetPeer}' is not trusted, expired, or revoked.";

                return [
                    'target' => 'unroutable',
                    'target_peer_id' => null,
                    'reason' => $reason,
                    'verdict' => new PlacementVerdict(
                        verdict: VerdictKind::DoesNotBenefit,
                        reason: $reason,
                        targetPeerId: $explicitTargetPeer,
                        provenance: $localProfile->provenance,
                    ),
                    'delegation_plan' => $plan,
                    'remote_allowed' => true,
                ];
            }

            $reason = "Explicitly routed to trusted peer '{$explicitTargetPeer}'.";

            return [
                'target' => 'remote',
                'target_peer_id' => $explicitTargetPeer,
                'reason' => $reason,
                'verdict' => new PlacementVerdict(
                    verdict: VerdictKind::Benefits,
                    reason: $reason,
                    targetPeerId: $explicitTargetPeer,
                    provenance: $localProfile->provenance,
                ),
                'delegation_plan' => $plan,
                'remote_allowed' => true,
            ];
        }

        // 2. Remote execution blocked by policy.
        if (!$remoteGate['allowed']) {
            if ($hasLocalRunner && ($plan->localEvaluation->capable || $plan->degradedLocalFallback)) {
                $reason = $remoteGate['reason'] . ' Staying local.';

                return [
                    'target' => 'local',
                    'target_peer_id' => $localProfile->peerId,
                    'reason' => $reason,
                    'verdict' => new PlacementVerdict(
                        verdict: VerdictKind::Unknown,
                        reason: $reason,
                        targetPeerId: $localProfile->peerId,
                        provenance: $localProfile->provenance,
                    ),
                    'delegation_plan' => $plan,
                    'remote_allowed' => false,
                ];
            }

            $reason = $remoteGate['reason'] . ' Local runner unavailable or incapable.';

            return [
                'target' => 'unroutable',
                'target_peer_id' => null,
                'reason' => $reason,
                'verdict' => new PlacementVerdict(
                    verdict: VerdictKind::DoesNotBenefit,
                    reason: $reason,
                    provenance: $localProfile->provenance,
                ),
                'delegation_plan' => $plan,
                'remote_allowed' => false,
            ];
        }

        // 3. Remote execution permitted; local node has runner and satisfies required capabilities.
        if ($hasLocalRunner && $plan->localEvaluation->capable) {
            $rankedSet = array_fill_keys($plan->rankedPeerIds, true);
            $eligibleCandidates = array_values(array_filter(
                $remoteCandidates,
                static fn (CandidateMetrics $c): bool => $c->targetPeerId !== null && isset($rankedSet[$c->targetPeerId]),
            ));

            if ($localBaseline !== null && $eligibleCandidates !== []) {
                $verdict = $this->placement->chooseBest($spec, $localBaseline, $eligibleCandidates);
                if ($verdict->verdict === VerdictKind::Benefits && !$verdict->stayLocal && $verdict->targetPeerId !== null) {
                    return [
                        'target' => 'remote',
                        'target_peer_id' => $verdict->targetPeerId,
                        'reason' => $verdict->reason,
                        'verdict' => $verdict,
                        'delegation_plan' => $plan,
                        'remote_allowed' => true,
                    ];
                }

                return [
                    'target' => 'local',
                    'target_peer_id' => $localProfile->peerId,
                    'reason' => $verdict->reason,
                    'verdict' => $verdict,
                    'delegation_plan' => $plan,
                    'remote_allowed' => true,
                ];
            }

            $reason = 'No benchmarked remote candidate available; staying local.';

            return [
                'target' => 'local',
                'target_peer_id' => $localProfile->peerId,
                'reason' => $reason,
                'verdict' => new PlacementVerdict(
                    verdict: VerdictKind::Unknown,
                    reason: $reason,
                    targetPeerId: $localProfile->peerId,
                    provenance: Provenance::Untested,
                ),
                'delegation_plan' => $plan,
                'remote_allowed' => true,
            ];
        }

        // 4. Local runner missing or lacks required capability: delegate to best capable peer if available.
        if ($plan->rankedPeerIds !== []) {
            $targetPeer = $plan->rankedPeerIds[0];

            return [
                'target' => 'remote',
                'target_peer_id' => $targetPeer,
                'reason' => $plan->reason,
                'verdict' => new PlacementVerdict(
                    verdict: VerdictKind::Benefits,
                    reason: $plan->reason,
                    targetPeerId: $targetPeer,
                    provenance: $localProfile->provenance,
                ),
                'delegation_plan' => $plan,
                'remote_allowed' => true,
            ];
        }

        if ($hasLocalRunner && $plan->degradedLocalFallback) {
            return [
                'target' => 'local',
                'target_peer_id' => $localProfile->peerId,
                'reason' => $plan->reason,
                'verdict' => new PlacementVerdict(
                    verdict: VerdictKind::Unknown,
                    reason: $plan->reason,
                    targetPeerId: $localProfile->peerId,
                    provenance: $localProfile->provenance,
                ),
                'delegation_plan' => $plan,
                'remote_allowed' => true,
            ];
        }

        return [
            'target' => 'unroutable',
            'target_peer_id' => null,
            'reason' => $plan->reason,
            'verdict' => new PlacementVerdict(
                verdict: VerdictKind::DoesNotBenefit,
                reason: $plan->reason,
                provenance: $localProfile->provenance,
            ),
            'delegation_plan' => $plan,
            'remote_allowed' => true,
        ];
    }

    /**
     * Resolve peer IDs for `video.chunk_plan` when the caller did not specify `peer_ids`.
     * Returns only the local peer when remote video processing is disabled.
     *
     * @param array<string, mixed> $params
     * @return list<string>
     */
    public function resolveChunkPlanPeers(
        NodeCapabilityProfile $localProfile,
        ?VideoPolicy $videoPolicy,
        array $params = [],
        ?float $nowSeconds = null,
    ): array {
        $gate = $this->isRemoteAllowedForWorkload('video.chunk_plan', videoPolicy: $videoPolicy);
        if (!$gate['allowed']) {
            return [$localProfile->peerId];
        }

        $req = self::requirementForWorkload('video.transcode', $params);
        $spec = new WorkloadSpec(id: 'video.chunk_plan', capabilityRequirement: $req);
        [$remotes, $excluded] = $this->collectEligiblePeers($nowSeconds);

        $plan = $this->delegationPlanner->plan(
            spec: $spec,
            localProfile: $localProfile,
            remoteProfiles: $remotes,
            excludedPeerIds: $excluded,
            localFailedAtRuntime: false,
            requiredScope: CapabilityScope::Compute,
        );

        $peers = [$localProfile->peerId];
        foreach ($plan->rankedPeerIds as $peerId) {
            if ($peerId !== $localProfile->peerId) {
                $peers[] = $peerId;
            }
        }

        return $peers;
    }

    /**
     * @return array{0: list<NodeCapabilityProfile>, 1: list<string>}
     */
    public function collectEligiblePeers(?float $nowSeconds = null): array
    {
        $excluded = $this->peerDirectory->excludedPeerIds($nowSeconds);
        $remotes = [];
        foreach ($this->peerDirectory->profiles() as $profile) {
            if (!$this->trustStore->isTrusted($profile->peerId)) {
                $excluded[] = $profile->peerId;
            }
            $remotes[] = $profile;
        }

        return [$remotes, array_values(array_unique($excluded))];
    }

    /**
     * @param list<string> $list
     */
    private static function addUniqueString(array &$list, string $value): void
    {
        $norm = CapabilityRequirement::normalizeToken($value);
        if ($norm === '') {
            return;
        }
        foreach ($list as $existing) {
            if (CapabilityRequirement::normalizeToken($existing) === $norm) {
                return;
            }
        }
        $list[] = $norm;
    }

    /**
     * @param list<DeviceKind> $list
     */
    private static function addUniqueDeviceKind(array &$list, DeviceKind $kind): void
    {
        if (!in_array($kind, $list, true)) {
            $list[] = $kind;
        }
    }
}
