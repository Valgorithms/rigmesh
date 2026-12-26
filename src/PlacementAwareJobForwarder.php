<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh;

use Closure;
use React\Promise\PromiseInterface;
use RuntimeException;
use Valgorithms\Rigmesh\Build\Policy\BuildPolicy;
use Valgorithms\Rigmesh\Jobs\JobExecutionContext;
use Valgorithms\Rigmesh\Jobs\RemoteJobForwarderInterface;
use Valgorithms\Rigmesh\Ml\Policy\MlPolicy;
use Valgorithms\Rigmesh\Placement\CapabilityDelegationPlanner;
use Valgorithms\Rigmesh\Protocol\Dto\NodeCapabilityProfile;
use Valgorithms\Rigmesh\Protocol\Dto\WorkloadSpec;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Video\Policy\VideoPolicy;

use function React\Promise\reject;

/**
 * Decorates a RemoteJobForwarderInterface with default-closed domain remote policy gates
 * (Video/ML/Build), trust checks, capability-based peer ranking, and transient failure cooldowns.
 */
final class PlacementAwareJobForwarder implements RemoteJobForwarderInterface
{
    /** @var Closure(): array{video: ?VideoPolicy, ml: ?MlPolicy, build: ?BuildPolicy} */
    private readonly Closure $policyProvider;

    /** @var Closure(): NodeCapabilityProfile */
    private readonly Closure $localProfileProvider;

    /**
     * @param (callable(): array{video: ?VideoPolicy, ml: ?MlPolicy, build: ?BuildPolicy})|null $policyProvider
     * @param (callable(): NodeCapabilityProfile)|null $localProfileProvider
     */
    public function __construct(
        private readonly RemoteJobForwarderInterface $inner,
        private readonly PlacementAwareJobRouter $router,
        private readonly TrustStore $trustStore,
        private readonly PeerCapabilityDirectory $peerDirectory,
        private readonly CapabilityDelegationPlanner $delegationPlanner = new CapabilityDelegationPlanner(),
        ?callable $policyProvider = null,
        ?callable $localProfileProvider = null,
        private readonly float $failureCooldownSeconds = 30.0,
    ) {
        $this->policyProvider = $policyProvider !== null
            ? ($policyProvider instanceof Closure ? $policyProvider : Closure::fromCallable($policyProvider))
            : static fn (): array => ['video' => null, 'ml' => null, 'build' => null];
        $this->localProfileProvider = $localProfileProvider !== null
            ? ($localProfileProvider instanceof Closure ? $localProfileProvider : Closure::fromCallable($localProfileProvider))
            : static fn (): NodeCapabilityProfile => new NodeCapabilityProfile(
                peerId: 'local',
                label: 'local',
                osEnv: OsEnvironment::Unknown,
                devices: [],
                features: [],
                offeredScopes: [],
                healthy: true,
                isLocal: true,
                estimatedRttMs: 0.0,
                provenance: Provenance::Untested,
            );
    }

    public function canDispatch(string $workloadId, ?string $targetPeer = null): ?string
    {
        $policies = ($this->policyProvider)();
        $gate = $this->router->isRemoteAllowedForWorkload(
            $workloadId,
            $policies['video'] ?? null,
            $policies['ml'] ?? null,
            $policies['build'] ?? null,
        );
        if (!$gate['allowed']) {
            return null;
        }

        if ($targetPeer !== null && $targetPeer !== '') {
            if (!$this->trustStore->isTrusted($targetPeer)) {
                return null;
            }

            return $this->inner->canDispatch($workloadId, $targetPeer);
        }

        $profiles = $this->peerDirectory->profiles();
        if ($profiles === []) {
            return $this->inner->canDispatch($workloadId, null);
        }

        [$remotes, $excluded] = $this->router->collectEligiblePeers();
        $req = PlacementAwareJobRouter::requirementForWorkload($workloadId);
        $spec = new WorkloadSpec(id: $workloadId, capabilityRequirement: $req);
        $plan = $this->delegationPlanner->plan(
            spec: $spec,
            localProfile: ($this->localProfileProvider)(),
            remoteProfiles: $remotes,
            excludedPeerIds: $excluded,
            localFailedAtRuntime: false,
            requiredScope: CapabilityScope::Compute,
        );

        foreach ($plan->rankedPeerIds as $peerId) {
            $resolved = $this->inner->canDispatch($workloadId, $peerId);
            if ($resolved !== null) {
                return $resolved;
            }
        }

        return null;
    }

    public function dispatch(string $targetPeerId, JobExecutionContext $context): PromiseInterface
    {
        $policies = ($this->policyProvider)();
        $gate = $this->router->isRemoteAllowedForWorkload(
            $context->workloadId,
            $policies['video'] ?? null,
            $policies['ml'] ?? null,
            $policies['build'] ?? null,
        );
        if (!$gate['allowed']) {
            return reject(new RuntimeException($gate['reason']));
        }
        if (!$this->trustStore->isTrusted($targetPeerId)) {
            return reject(new RuntimeException("Peer '{$targetPeerId}' is not trusted, expired, or revoked."));
        }

        return $this->inner->dispatch($targetPeerId, $context)->then(
            function (array $result) use ($targetPeerId): array {
                $this->peerDirectory->clearPeerCooldown($targetPeerId);

                return $result;
            },
            function (\Throwable $e) use ($targetPeerId) {
                $this->peerDirectory->markPeerFailure($targetPeerId, $this->failureCooldownSeconds);

                throw $e;
            },
        );
    }
}
