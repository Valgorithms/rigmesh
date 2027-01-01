<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh;

use InvalidArgumentException;
use Monolog\Level;
use Monolog\Logger;
use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\EventLoop\TimerInterface;
use React\Promise\PromiseInterface;
use React\Socket\ConnectionInterface;
use React\Socket\SocketServer;
use ReflectionProperty;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Audio\AudioServer;
use Valgorithms\Rigmesh\Audio\Driver\AudioDriverInterface;
use Valgorithms\Rigmesh\Audio\Driver\NativeAudioBridgeDriver;
use Valgorithms\Rigmesh\Audio\Driver\VirtualAudioDriver;
use Valgorithms\Rigmesh\Audio\Dsp\AudioMixerEngine;
use Valgorithms\Rigmesh\Audio\Dsp\ImaAdpcmCodec;
use Valgorithms\Rigmesh\Audio\Dsp\PcmMath;
use Valgorithms\Rigmesh\Audio\Model\AudioBusState;
use Valgorithms\Rigmesh\Audio\Model\AudioChannelRole;
use Valgorithms\Rigmesh\Audio\Model\AudioSampleFormat;
use Valgorithms\Rigmesh\Audio\Model\AudioStripState;
use Valgorithms\Rigmesh\Audio\Recording\WavRecorder;
use Valgorithms\Rigmesh\Audio\Scene\AudioSceneManager;
use Valgorithms\Rigmesh\Audio\Voice\ProximityVoiceRouter;
use Valgorithms\Rigmesh\Audio\Voice\ProximityVoiceServer;
use Valgorithms\Rigmesh\Build\Builder\Adapter\ByondDreamMakerAdapter;
use Valgorithms\Rigmesh\Build\Builder\Adapter\CmakeToolchainAdapter;
use Valgorithms\Rigmesh\Build\Builder\Adapter\GenericCommandAdapter;
use Valgorithms\Rigmesh\Build\Builder\Adapter\GodotExportAdapter;
use Valgorithms\Rigmesh\Build\Builder\BuildToolchainAdapterInterface;
use Valgorithms\Rigmesh\Build\Builder\HermeticBuilder;
use Valgorithms\Rigmesh\Build\Cache\BuildArtifactCache;
use Valgorithms\Rigmesh\Build\Job\BuildJobRunner;
use Valgorithms\Rigmesh\Build\Policy\BuildPolicy;
use Valgorithms\Rigmesh\Discord\AuthorizationGate;
use Valgorithms\Rigmesh\Discord\CommandRouter;
use Valgorithms\Rigmesh\Discord\DiscordLogSink;
use Valgorithms\Rigmesh\Discord\MessagePublisherInterface;
use Valgorithms\Rigmesh\Doctor\DoctorRunner;
use Valgorithms\Rigmesh\Env\EnvDoctor;
use Valgorithms\Rigmesh\Env\HostOsDetector;
use Valgorithms\Rigmesh\Env\Updater\AutoUpdater;
use Valgorithms\Rigmesh\Fah\FahCoordinatorService;
use Valgorithms\Rigmesh\Hardware\Backend\PhpCpuBackend;
use Valgorithms\Rigmesh\Hardware\HardwareRegistry;
use Valgorithms\Rigmesh\Jobs\JobDispatcher;
use Valgorithms\Rigmesh\Jobs\JobManager;
use Valgorithms\Rigmesh\Jobs\RemoteJobForwarderInterface;
use Valgorithms\Rigmesh\Jobs\RunnerRegistry;
use Valgorithms\Rigmesh\Ml\Job\MlJobRunner;
use Valgorithms\Rigmesh\Ml\Model\ModelRegistry;
use Valgorithms\Rigmesh\Ml\Policy\MlPolicy;
use Valgorithms\Rigmesh\Ml\Runtime\InferenceBackendInterface;
use Valgorithms\Rigmesh\Network\NetworkClient;
use Valgorithms\Rigmesh\Network\NetworkServer;
use Valgorithms\Rigmesh\Network\Vpn\TunAdapterInterface;
use Valgorithms\Rigmesh\Peripherals\Driver\InputInjectorInterface;
use Valgorithms\Rigmesh\Peripherals\FocusRouter;
use Valgorithms\Rigmesh\Peripherals\Model\HidEvent;
use Valgorithms\Rigmesh\Peripherals\PeripheralServer;
use Valgorithms\Rigmesh\Placement\CandidateMetrics;
use Valgorithms\Rigmesh\Placement\CapabilityDelegationPlanner;
use Valgorithms\Rigmesh\Placement\CapabilityMatcher;
use Valgorithms\Rigmesh\Placement\MigrationPlanner;
use Valgorithms\Rigmesh\Placement\PlacementEngine;
use Valgorithms\Rigmesh\Protocol\Dto\AudioDeviceDescriptor;
use Valgorithms\Rigmesh\Protocol\Dto\CapabilityRequirement;
use Valgorithms\Rigmesh\Protocol\Dto\ControlAction;
use Valgorithms\Rigmesh\Protocol\Dto\FrameMigrationEvent;
use Valgorithms\Rigmesh\Protocol\Dto\GuestSessionDescriptor;
use Valgorithms\Rigmesh\Protocol\Dto\IceCandidate;
use Valgorithms\Rigmesh\Protocol\Dto\NodeCapabilityProfile;
use Valgorithms\Rigmesh\Protocol\Dto\PlacementVerdict;
use Valgorithms\Rigmesh\Protocol\Dto\RamPoolDescriptor;
use Valgorithms\Rigmesh\Protocol\Dto\StoragePoolDescriptor;
use Valgorithms\Rigmesh\Protocol\Dto\StorageShareDescriptor;
use Valgorithms\Rigmesh\Protocol\Dto\VirtualGpuPoolDescriptor;
use Valgorithms\Rigmesh\Protocol\Dto\WorkloadSpec;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkRouteKind;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\PeerTrustTier;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Enum\ProxyProtocol;
use Valgorithms\Rigmesh\Protocol\Enum\TrafficProfile;
use Valgorithms\Rigmesh\Protocol\Enum\VerdictKind;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Framing\FrameCodec;
use Valgorithms\Rigmesh\Protocol\HostDomain;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;
use Valgorithms\Rigmesh\Ram\Bridge\IscsiBlockServer;
use Valgorithms\Rigmesh\Ram\Bridge\NbdBlockServer;
use Valgorithms\Rigmesh\Ram\LocalRamSlab;
use Valgorithms\Rigmesh\Ram\RamServer;
use Valgorithms\Rigmesh\Ram\VirtualRamPool;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\GuestSessionGrant;
use Valgorithms\Rigmesh\Security\GuestSessionManager;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Storage\CheckpointSyncService;
use Valgorithms\Rigmesh\Storage\JailedFilesystemStore;
use Valgorithms\Rigmesh\Storage\LocalChunkStore;
use Valgorithms\Rigmesh\Storage\StorageServer;
use Valgorithms\Rigmesh\Storage\VirtualStoragePool;
use Valgorithms\Rigmesh\Stream\Capture\CaptureEncoderInterface;
use Valgorithms\Rigmesh\Stream\Model\ReceiverFeedback;
use Valgorithms\Rigmesh\Stream\Model\StreamProfile;
use Valgorithms\Rigmesh\Stream\StreamServer;
use Valgorithms\Rigmesh\StreamAvatar\StreamAvatarBridge;
use Valgorithms\Rigmesh\System\HostMetrics;
use Valgorithms\Rigmesh\Transport\Runtime\SignalController;
use Valgorithms\Rigmesh\Transport\TcpTransportServer;
use Valgorithms\Rigmesh\Transport\TransportInterface;
use Valgorithms\Rigmesh\Transport\Wan\BlindRelayServer;
use Valgorithms\Rigmesh\Transport\Wan\RelayPeerEndpoint;
use Valgorithms\Rigmesh\Transport\Wan\UdpTransportServer;
use Valgorithms\Rigmesh\Tunnel\TunnelServer;
use Valgorithms\Rigmesh\Vgpu\IcdBridgeServer;
use Valgorithms\Rigmesh\Vgpu\VirtualGpuPool;
use Valgorithms\Rigmesh\Video\Analysis\AnalyzerRegistry;
use Valgorithms\Rigmesh\Video\Job\VideoJobRunner;
use Valgorithms\Rigmesh\Video\Policy\VideoPolicy;

use function React\Promise\resolve;

/**
 * Top-level local-first rigmesh Node composing all modular components on a single shared ReactPHP EventLoop.
 * Nothing is exposed to the network by default (SharePolicy::localOnly()).
 */
final class Node
{
    public const array BUILTIN_IPC_OPS = [
        'status', 'inventory', 'metrics', 'doctor', 'explain', 'run', 'pool', 'vgpu-switch', 'update-check',
        'storage-shares', 'storage-list', 'storage-stat', 'storage-read', 'storage-write', 'storage-delete',
        'storage-pool', 'storage-pool-put', 'storage-pool-get',
        'ram-pool', 'ram-region-create', 'ram-write', 'ram-read', 'ram-region-destroy',
        'guest-invite', 'guest-list', 'guest-kick',
        'peripherals-status', 'peripherals-focus', 'peripherals-send', 'peripherals-release-all',
        'stream-status', 'stream-open', 'stream-feedback', 'stream-request-idr', 'stream-close',
        'audio-devices', 'audio-state', 'audio-meters', 'audio-strip-set', 'audio-bus-set',
        'audio-route-set', 'audio-mix-minus', 'audio-channel-create', 'audio-channel-delete',
        'audio-scene-list', 'audio-scene-save', 'audio-scene-load', 'audio-record-start',
        'audio-record-stop', 'audio-stream-open', 'audio-stream-close', 'audio-read',
        'audio-write', 'audio-panic-mute', 'audio-engine-start', 'audio-engine-stop',
        'audio-auto-bind',
        'voice_router_roster', 'voice_router_grant', 'voice_router_revoke', 'voice_router_status',
        'net-status', 'net-routes', 'net-tunnel-open', 'net-tunnel-close',
        'net-proxy-start', 'net-proxy-stop', 'net-vpn-start', 'net-vpn-stop',
        'net-peripheral-register', 'net-panic-close',
        'capabilities', 'delegate', 'shutdown',
    ];
    public const array BUILTIN_NETWORK_OPS = ['capabilities', 'pool_status', 'ping', 'metrics', 'run'];
    private const string IPC_OP_PATTERN = '/^[a-z][a-z0-9_.-]{0,63}$/D';

    public readonly LoopInterface $loop;
    public readonly OsEnvironment $osEnv;
    public readonly Logger $logger;
    public readonly CommandRouter $commands;
    public readonly DeviceIdentity $identity;
    public readonly TrustStore $trustStore;
    public readonly SharePolicy $policy;
    public readonly PlacementEngine $placement;
    public readonly MigrationPlanner $migration;
    public readonly SignalController $signals;
    public readonly GuestSessionManager $guestSessions;
    public readonly PeerCapabilityDirectory $peerDirectory;
    public readonly CapabilityDelegationPlanner $delegationPlanner;
    private readonly CapabilityMatcher $capabilityMatcher;
    /** @var list<string> */
    private array $localFeatures = [];
    private ?string $hostDomain = null;

    private bool $stopped = false;
    private ?TcpTransportServer $networkServer = null;
    private ?UdpTransportServer $udpServer = null;
    private ?BlindRelayServer $relayServer = null;
    private ?RelayPeerEndpoint $relayEndpoint = null;
    private ?SocketServer $ipcServer = null;
    /** @var array<int, ConnectionInterface> */
    private array $ipcConnections = [];
    private ?TunnelServer $tunnelServer = null;
    private ?NetworkServer $netShareServer = null;
    private ?NetworkClient $netShareClient = null;
    private ?TunAdapterInterface $clientVpnTunAdapter = null;
    /** @var array<string, callable(Frame): (Frame|PromiseInterface<Frame>)> */
    private array $ipcOps = [];
    /** @var array<string, array{scope: CapabilityScope|callable, handler: callable(Frame, string): (Frame|PromiseInterface<Frame>)}> */
    private array $networkOps = [];
    /** @var list<callable(): void> */
    private array $stopCallbacks = [];
    private ?IcdBridgeServer $vgpuBridgeServer = null;
    private ?StorageServer $storageServer = null;
    private ?CheckpointSyncService $checkpointSync = null;
    private bool $checkpointSyncOpsRegistered = false;
    private ?JobManager $jobManager = null;
    private bool $jobOpsRegistered = false;
    private ?JobDispatcher $jobDispatcher = null;
    private bool $jobWorkloadsOpRegistered = false;
    private ?VideoPolicy $videoPolicy = null;
    private ?VideoJobRunner $videoRunner = null;
    private ?MlPolicy $mlPolicy = null;
    private ?ModelRegistry $mlModels = null;
    private ?MlJobRunner $mlRunner = null;
    private ?BuildPolicy $buildPolicy = null;
    private ?BuildArtifactCache $buildCache = null;
    private ?BuildJobRunner $buildRunner = null;
    private ?PlacementAwareJobRouter $jobRouter = null;
    /** @var array<string, array{local: CandidateMetrics, candidates: list<CandidateMetrics>}> */
    private array $workloadPlacementMetrics = [];
    /** @var (callable(array<string, mixed>): void)|null */
    private $auditLogger = null;
    /** @var (callable(string, string, string, array<string, mixed>): (bool|array<string, mixed>))|null */
    private $guestQuotaChecker = null;
    private ?RamServer $ramServer = null;
    private ?NbdBlockServer $ramNbdServer = null;
    private ?IscsiBlockServer $ramIscsiServer = null;
    private ?PeripheralServer $peripheralServer = null;
    private ?StreamServer $streamServer = null;
    private ?AudioServer $audioServer = null;
    private ?AudioSceneManager $audioScenes = null;
    private ?TimerInterface $audioRecorderTimer = null;
    private ?ProximityVoiceRouter $voiceRouter = null;
    private ?ProximityVoiceServer $voiceRouterServer = null;
    private ?TimerInterface $voiceRouterTickTimer = null;
    private ?StreamAvatarBridge $streamAvatarBridge = null;
    private bool $streamAvatarOpsRegistered = false;
    private ?FahCoordinatorService $fahCoordinator = null;
    private bool $fahOpsRegistered = false;
    private bool $fahVgpuLifecycleSubscribed = false;
    /** @var array<int, array<string, mixed>> */
    private array $localAudioStreams = [];
    private int $nextLocalAudioStreamId = 1;
    public readonly ?FocusRouter $focusRouter;
    /** @var array<string, PlacementVerdict> */
    private array $lastVerdicts = [];

    /**
     * @param array<string, string> $componentVersions map of owner/repo => installed SemVer
     * @param list<string>|null $localFeatures
     */
    public function __construct(
        private readonly EnvDoctor $doctor,
        private readonly HardwareRegistry $hardware,
        ?AuthorizationGate $gate = null,
        ?MessagePublisherInterface $logPublisher = null,
        ?string $logChannelId = null,
        ?LoopInterface $loop = null,
        ?OsEnvironment $osEnv = null,
        private readonly Provenance $provenance = Provenance::Measured,
        ?DeviceIdentity $identity = null,
        ?TrustStore $trustStore = null,
        ?SharePolicy $policy = null,
        ?PlacementEngine $placement = null,
        ?MigrationPlanner $migration = null,
        private readonly ?VirtualGpuPool $vgpuPool = null,
        private readonly ?AutoUpdater $updater = null,
        private readonly array $componentVersions = [],
        private readonly ?JailedFilesystemStore $storageStore = null,
        private readonly ?VirtualStoragePool $storagePool = null,
        private readonly ?VirtualRamPool $ramPool = null,
        private readonly ?LocalRamSlab $ramSlab = null,
        ?GuestSessionManager $guestSessions = null,
        private readonly ?InputInjectorInterface $peripheralInjector = null,
        ?FocusRouter $focusRouter = null,
        ?PeripheralServer $peripheralServer = null,
        private readonly ?CaptureEncoderInterface $streamEncoder = null,
        ?StreamServer $streamServer = null,
        ?PeerCapabilityDirectory $peerDirectory = null,
        ?CapabilityDelegationPlanner $delegationPlanner = null,
        ?array $localFeatures = null,
        private readonly ?string $metricsDiskPath = null,
        ?JobManager $jobManager = null,
        ?AudioDriverInterface $audioDriver = null,
        ?AudioMixerEngine $audioMixer = null,
        ?AudioServer $audioServer = null,
        ?JobDispatcher $jobDispatcher = null,
        ?ProximityVoiceRouter $voiceRouter = null,
        private readonly ?DoctorRunner $doctorRunner = null,
    ) {
        $this->loop = $loop ?? Loop::get();
        $this->osEnv = $osEnv ?? HostOsDetector::detect();
        $this->identity = $identity ?? DeviceIdentity::generate();
        $this->trustStore = $trustStore ?? new TrustStore();
        $this->policy = $policy ?? SharePolicy::localOnly();
        $this->placement = $placement ?? new PlacementEngine();
        $this->migration = $migration ?? new MigrationPlanner();
        $this->guestSessions = $guestSessions ?? new GuestSessionManager();
        $this->peerDirectory = $peerDirectory ?? new PeerCapabilityDirectory();
        $this->capabilityMatcher = new CapabilityMatcher();
        $this->delegationPlanner = $delegationPlanner ?? new CapabilityDelegationPlanner($this->capabilityMatcher);
        $this->localFeatures = $localFeatures !== null ? array_values($localFeatures) : [];
        $this->focusRouter = $focusRouter;
        $this->peripheralServer = $peripheralServer ?? (
            $peripheralInjector !== null
                ? new PeripheralServer(
                    injector: $peripheralInjector,
                    policy: $this->policy,
                    trustStore: $this->trustStore,
                    localPeerId: $this->identity->peerId,
                )
                : null
        );
        $this->streamServer = $streamServer ?? (
            $streamEncoder !== null
                ? new StreamServer(
                    encoder: $streamEncoder,
                    policy: $this->policy,
                    trustStore: $this->trustStore,
                    osEnv: $this->osEnv,
                )
                : null
        );
        if ($audioServer !== null) {
            $this->audioServer = $audioServer;
        } elseif ($audioDriver !== null || $audioMixer !== null) {
            $defaultScenesDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-audio-scenes-' . substr(hash('sha256', $this->identity->peerId), 0, 12);
            $this->audioScenes = new AudioSceneManager($defaultScenesDir);
            $this->audioServer = new AudioServer(
                driver: $audioDriver ?? new VirtualAudioDriver($this->identity->peerId, $this->osEnv),
                mixer: $audioMixer ?? AudioMixerEngine::createDefaultStudio($this->identity->peerId),
                policy: $this->policy,
                trustStore: $this->trustStore,
                recorder: null,
                scenes: $this->audioScenes,
                localPeerId: $this->identity->peerId,
                osEnv: $this->osEnv,
            );
        }
        $this->signals = new SignalController();
        $this->voiceRouter = $voiceRouter;
        $this->signals->onShutdown(function (string $reason): void {
            $this->logger->info("Shutdown triggered ({$reason}).");
            $this->stop();
        });

        $this->logger = new Logger('rigmesh');
        if ($logPublisher !== null && $logChannelId !== null && $logChannelId !== '') {
            $this->logger->pushHandler(new DiscordLogSink($logPublisher, $logChannelId, Level::Info));
        }

        $this->commands = new CommandRouter($gate ?? new AuthorizationGate());
        $this->registerDefaultControlActions();
        if ($jobManager !== null) {
            $this->configureJobManager($jobManager);
        }
        if ($jobDispatcher !== null) {
            $this->configureJobDispatcher($jobDispatcher);
        }
    }

    public static function localOnly(EnvDoctor $doctor, ?LoopInterface $loop = null): self
    {
        $osEnv = HostOsDetector::detect();

        return new self(
            doctor: $doctor,
            hardware: new HardwareRegistry([new PhpCpuBackend($osEnv)]),
            gate: new AuthorizationGate(),
            loop: $loop,
            osEnv: $osEnv,
            policy: SharePolicy::localOnly(),
        );
    }

    public function isStopped(): bool
    {
        return $this->stopped;
    }

    public function isNetworkListening(): bool
    {
        return $this->networkServer !== null && $this->networkServer->address() !== null;
    }

    /**
     * Start the encrypted peer TCP listener ONLY when SharePolicy explicitly enables networking.
     *
     * @param callable(Frame, string): (Frame|PromiseInterface<Frame>) $workloadHandler
     */
    public function startNetworkListener(callable $workloadHandler, string $uri = '127.0.0.1:0'): string
    {
        if (!$this->policy->networkEnabled) {
            throw new RuntimeException('Cannot start network listener: SharePolicy disables network sharing.');
        }

        $guarded = fn (Frame $frame, string $remotePeerId): Frame|PromiseInterface =>
            $this->guardIncomingNetworkFrame($frame, $remotePeerId, $workloadHandler, NetworkScope::Lan, CapabilityScope::Compute);

        $server = new TcpTransportServer($this->identity, $this->trustStore, $guarded, $this->loop);
        $addr = $server->listen($uri);
        $this->networkServer = $server;

        return $addr;
    }

    /**
     * Start the local RM01 loopback IPC server (127.0.0.1 / localhost / ::1 only) for non-PHP consumers (e.g., stream-avatar Python client).
     *
     * @param (callable(string, string): (string|Frame|PromiseInterface<string|Frame>))|null $runHandler receives ($workloadId, $payload) and returns result bytes, Frame, or promise
     */
    public function startLocalIpcServer(string $authToken, string $uri = '127.0.0.1:0', ?callable $runHandler = null): string
    {
        if ($authToken === '') {
            throw new RuntimeException('Local IPC auth token must not be empty.');
        }

        $stripped = (string) preg_replace('#^tcp://#i', '', trim($uri));
        $ipcPortSuffix = ':0';
        if (str_starts_with($stripped, '[')) {
            $close = strpos($stripped, ']');
            $ipcHost = $close !== false ? strtolower(substr($stripped, 1, $close - 1)) : '';
            $ipcPortSuffix = $close !== false ? substr($stripped, $close + 1) : ':0';
        } else {
            $colon = strrpos($stripped, ':');
            $ipcHost = $colon !== false ? strtolower(substr($stripped, 0, $colon)) : strtolower($stripped);
            $ipcPortSuffix = $colon !== false ? substr($stripped, $colon) : ':0';
        }
        if (!in_array($ipcHost, ['127.0.0.1', 'localhost', '::1'], true)) {
            throw new RuntimeException('Local IPC server only allows loopback bind addresses.');
        }
        $bindUri = ($ipcHost === '::1' ? '[::1]' : '127.0.0.1') . ($ipcPortSuffix !== '' ? $ipcPortSuffix : ':0');

        $codec = new FrameCodec();
        $server = new SocketServer($bindUri, [], $this->loop);
        $server->on('connection', function (ConnectionInterface $conn) use ($codec, $authToken, $runHandler): void {
            if ($this->stopped) {
                $conn->close();

                return;
            }
            $connId = spl_object_id($conn);
            $this->ipcConnections[$connId] = $conn;
            $conn->on('close', function () use ($connId): void {
                unset($this->ipcConnections[$connId]);
            });

            $buffer = '';
            $queue = [];
            $inFlight = false;
            $ending = false;
            $pump = null;

            $handleFrame = function (Frame $req) use ($conn, $codec, $authToken, $runHandler, &$inFlight, &$ending, &$queue, &$pump): void {
                if ($ending || $this->stopped) {
                    $conn->close();

                    return;
                }
                $provided = (string) ($req->header['token'] ?? '');
                $op = (string) ($req->header['op'] ?? '');
                if (!hash_equals($authToken, $provided)) {
                    $ending = true;
                    $queue = [];
                    $this->emitAudit('ipc', $op, 'unauthorized', false, 'unauthorized');
                    $conn->end($codec->encode(new Frame(['error' => 'unauthorized'])));

                    return;
                }
                $keepAlive = (($req->header['keep_alive'] ?? false) === true) && $op !== 'shutdown';
                if (!$keepAlive) {
                    $ending = true;
                    $queue = [];
                }
                $inFlight = true;
                $send = static function (string $bytes) use ($conn, $keepAlive, &$inFlight, &$pump): void {
                    if ($keepAlive) {
                        $conn->write($bytes);
                        $inFlight = false;
                        if ($pump !== null) {
                            $pump();
                        }
                    } else {
                        $inFlight = false;
                        $conn->end($bytes);
                    }
                };

                $ipcQuotaClamp = [];
                if ($this->guestQuotaChecker !== null && ($op === 'guest-invite' || $op === 'guest-kick' || $op === 'job.cancel')) {
                    $quotaScope = $op === 'job.cancel' ? CapabilityScope::Control->value : 'guest';
                    $quotaResult = $this->checkGuestQuota('local-ipc', $op, $quotaScope, [
                        'network_scope' => NetworkScope::Loopback->value,
                        'active_guest_count' => count($this->guestSessions->activeSessions()),
                    ]);
                    if (!$quotaResult['allowed']) {
                        $this->emitAudit('ipc', $op, 'local-ipc', false, $quotaResult['reason'], ['quota_denied' => true]);
                        $errHeader = [
                            'error' => $quotaResult['reason'],
                            'quota_denied' => true,
                        ];
                        if ($quotaResult['clamp'] !== []) {
                            $errHeader['quota_clamp'] = $quotaResult['clamp'];
                        }
                        $send($codec->encode(new Frame($errHeader)));

                        return;
                    }
                    $ipcQuotaClamp = $quotaResult['clamp'];
                }

                $this->emitAudit('ipc', $op, 'local-ipc', true, 'authorized', $ipcQuotaClamp !== [] ? ['quota_clamp' => $ipcQuotaClamp] : []);
                if ($op === 'status') {
                    $this->status()->then(static function (array $s) use ($send, $codec): void {
                        $send($codec->encode(new Frame(['ok' => true, ...$s])));
                    });
                } elseif ($op === 'inventory') {
                    $this->inventory()->then(static function (array $inv) use ($send, $codec): void {
                        $send($codec->encode(new Frame(['ok' => true, ...$inv])));
                    });
                } elseif ($op === 'metrics') {
                    $send($codec->encode(new Frame(['ok' => true, ...$this->hostMetrics()])));
                } elseif ($op === 'doctor') {
                    $send($codec->encode(new Frame(['ok' => true, ...$this->doctorReport()])));
                } elseif ($op === 'explain') {
                    $wid = (string) ($req->header['workload_id'] ?? '');
                    $v = $this->explain($wid);
                    $send($codec->encode(new Frame(['ok' => true, 'verdict' => $v?->toArray()])));
                } elseif ($op === 'run') {
                    $wid = (string) ($req->header['workload_id'] ?? '');
                    if ($runHandler === null) {
                        $send($codec->encode(new Frame(['error' => 'no run handler configured'])));

                        return;
                    }
                    $sendResult = static function (mixed $resolved) use ($send, $codec): void {
                        if ($resolved instanceof Frame) {
                            $header = $resolved->header;
                            if (!isset($header['error'])) {
                                $header = ['ok' => true, 'executed_on' => 'rigmesh', ...$header];
                            }
                            $send($codec->encode(new Frame($header, $resolved->payload)));

                            return;
                        }
                        $send($codec->encode(new Frame(['ok' => true, 'executed_on' => 'rigmesh'], (string) $resolved)));
                    };
                    try {
                        $out = $runHandler($wid, $req->payload);
                        if ($out instanceof PromiseInterface) {
                            $out->then(
                                $sendResult,
                                static function (Throwable $e) use ($send, $codec): void {
                                    $send($codec->encode(new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())])));
                                },
                            );
                        } else {
                            $sendResult($out);
                        }
                    } catch (Throwable $e) {
                        $send($codec->encode(new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())])));
                    }
                } elseif ($op === 'pool') {
                    $desc = $this->poolDescriptor();
                    $send($codec->encode(new Frame(['ok' => true, 'pool' => $desc !== null ? $desc->toArray() : ['available' => false]])));
                } elseif ($op === 'vgpu-switch') {
                    if ($this->vgpuPool === null) {
                        $send($codec->encode(new Frame(['error' => 'no virtual gpu pool configured'])));

                        return;
                    }
                    try {
                        $sessionId = (string) ($req->header['session_id'] ?? '');
                        $target = (string) ($req->header['target_backend_key'] ?? '');
                        $reason = (string) ($req->header['reason'] ?? 'ipc_switch');
                        $event = $this->switchVirtualGpu($sessionId, $target, $reason);
                        $send($codec->encode(new Frame(['ok' => true, 'migration' => $event->toArray()])));
                    } catch (Throwable $e) {
                        $send($codec->encode(new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())])));
                    }
                } elseif ($op === 'update-check') {
                    $send($codec->encode(new Frame(['ok' => true, ...$this->checkForUpdates()])));
                } elseif ($op === 'storage-shares') {
                    $shares = array_map(static fn (StorageShareDescriptor $d): array => $d->toArray(), $this->storageShares());
                    $send($codec->encode(new Frame(['ok' => true, 'shares' => $shares])));
                } elseif ($op === 'storage-list') {
                    if ($this->storageStore === null) {
                        $send($codec->encode(new Frame(['error' => 'no storage store configured'])));

                        return;
                    }
                    try {
                        $shareId = (string) ($req->header['share_id'] ?? $req->header['share'] ?? '');
                        $entries = $this->storageStore->list($shareId, (string) ($req->header['path'] ?? ''));
                        $send($codec->encode(new Frame([
                            'ok' => true,
                            'entries' => array_map(static fn ($e): array => $e->toArray(), $entries),
                        ])));
                    } catch (Throwable $e) {
                        $send($codec->encode(new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())])));
                    }
                } elseif ($op === 'storage-stat') {
                    if ($this->storageStore === null) {
                        $send($codec->encode(new Frame(['error' => 'no storage store configured'])));

                        return;
                    }
                    try {
                        $entry = $this->storageStore->stat(
                            (string) ($req->header['share_id'] ?? $req->header['share'] ?? ''),
                            (string) ($req->header['path'] ?? ''),
                            (bool) ($req->header['include_hash'] ?? false),
                        );
                        $send($codec->encode(new Frame(['ok' => true, 'entry' => $entry->toArray()])));
                    } catch (Throwable $e) {
                        $send($codec->encode(new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())])));
                    }
                } elseif ($op === 'storage-read') {
                    if ($this->storageStore === null) {
                        $send($codec->encode(new Frame(['error' => 'no storage store configured'])));

                        return;
                    }
                    try {
                        $range = $this->storageStore->readRange(
                            (string) ($req->header['share_id'] ?? $req->header['share'] ?? ''),
                            (string) ($req->header['path'] ?? ''),
                            max(0, (int) ($req->header['offset'] ?? 0)),
                            max(0, (int) ($req->header['length'] ?? 1_048_576)),
                        );
                        $send($codec->encode(new Frame([
                            'ok' => true,
                            'offset' => $range['offset'],
                            'length' => $range['length'],
                            'total_size' => $range['total_size'],
                            'eof' => $range['eof'],
                            'chunk_sha256' => $range['chunk_sha256'],
                        ], $range['data'])));
                    } catch (Throwable $e) {
                        $send($codec->encode(new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())])));
                    }
                } elseif ($op === 'storage-write') {
                    if ($this->storageStore === null) {
                        $send($codec->encode(new Frame(['error' => 'no storage store configured'])));

                        return;
                    }
                    try {
                        $shareId = (string) ($req->header['share_id'] ?? $req->header['share'] ?? '');
                        $path = (string) ($req->header['path'] ?? '');
                        $payload = $req->payload;
                        $begin = $this->storageStore->beginUpload($shareId, $path, strlen($payload), hash('sha256', $payload));
                        $chunkSize = \Valgorithms\Rigmesh\Storage\JailedFilesystemStore::MAX_CHUNK_BYTES;
                        for ($pos = 0; $pos < strlen($payload); $pos += $chunkSize) {
                            $this->storageStore->writeUploadChunk($begin['upload_id'], $pos, substr($payload, $pos, $chunkSize));
                        }
                        $entry = $this->storageStore->commitUpload($begin['upload_id']);
                        $send($codec->encode(new Frame(['ok' => true, 'entry' => $entry->toArray()])));
                    } catch (Throwable $e) {
                        $send($codec->encode(new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())])));
                    }
                } elseif ($op === 'storage-delete') {
                    if ($this->storageStore === null) {
                        $send($codec->encode(new Frame(['error' => 'no storage store configured'])));

                        return;
                    }
                    try {
                        $deleted = $this->storageStore->delete(
                            (string) ($req->header['share_id'] ?? $req->header['share'] ?? ''),
                            (string) ($req->header['path'] ?? ''),
                            (bool) ($req->header['recursive'] ?? false),
                        );
                        $send($codec->encode(new Frame(['ok' => true, 'deleted' => $deleted])));
                    } catch (Throwable $e) {
                        $send($codec->encode(new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())])));
                    }
                } elseif ($op === 'storage-pool') {
                    $desc = $this->storagePoolDescriptor();
                    $send($codec->encode(new Frame(['ok' => true, 'pool' => $desc !== null ? $desc->toArray() : ['available' => false]])));
                } elseif ($op === 'storage-pool-put') {
                    if ($this->storagePool === null) {
                        $send($codec->encode(new Frame(['error' => 'no storage pool configured'])));

                        return;
                    }
                    try {
                        $key = (string) ($req->header['key'] ?? '');
                        $this->storagePool->putObject($key, $req->payload)->then(
                            static function (array $meta) use ($send, $codec): void {
                                $send($codec->encode(new Frame(['ok' => true, 'object' => $meta])));
                            },
                            static function (Throwable $e) use ($send, $codec): void {
                                $send($codec->encode(new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())])));
                            }
                        );
                    } catch (Throwable $e) {
                        $send($codec->encode(new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())])));
                    }
                } elseif ($op === 'storage-pool-get') {
                    if ($this->storagePool === null) {
                        $send($codec->encode(new Frame(['error' => 'no storage pool configured'])));

                        return;
                    }
                    try {
                        $key = (string) ($req->header['key'] ?? '');
                        $this->storagePool->getObject($key)->then(
                            static function (string $bytes) use ($send, $codec, $key): void {
                                $send($codec->encode(new Frame(['ok' => true, 'key' => $key, 'length' => strlen($bytes)], $bytes)));
                            },
                            static function (Throwable $e) use ($send, $codec): void {
                                $send($codec->encode(new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())])));
                            }
                        );
                    } catch (Throwable $e) {
                        $send($codec->encode(new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())])));
                    }
                } elseif ($op === 'ram-pool') {
                    $desc = $this->ramPoolDescriptor();
                    $send($codec->encode(new Frame(['ok' => true, 'pool' => $desc !== null ? $desc->toArray() : ['available' => false]])));
                } elseif ($op === 'ram-region-create') {
                    if ($this->ramPool === null) {
                        $send($codec->encode(new Frame(['error' => 'no ram pool configured'])));

                        return;
                    }
                    try {
                        $region = $this->ramPool->createRegion((string) ($req->header['region_id'] ?? ''), (int) ($req->header['size_bytes'] ?? 0));
                        $send($codec->encode(new Frame(['ok' => true, 'region' => $region])));
                    } catch (Throwable $e) {
                        $send($codec->encode(new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())])));
                    }
                } elseif ($op === 'ram-write') {
                    if ($this->ramPool === null) {
                        $send($codec->encode(new Frame(['error' => 'no ram pool configured'])));

                        return;
                    }
                    try {
                        $this->ramPool->writeRange(
                            (string) ($req->header['region_id'] ?? ''),
                            max(0, (int) ($req->header['offset'] ?? 0)),
                            $req->payload,
                        )->then(
                            static function (int $written) use ($send, $codec): void {
                                $send($codec->encode(new Frame(['ok' => true, 'bytes_written' => $written])));
                            },
                            static function (Throwable $e) use ($send, $codec): void {
                                $send($codec->encode(new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())])));
                            }
                        );
                    } catch (Throwable $e) {
                        $send($codec->encode(new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())])));
                    }
                } elseif ($op === 'ram-read') {
                    if ($this->ramPool === null) {
                        $send($codec->encode(new Frame(['error' => 'no ram pool configured'])));

                        return;
                    }
                    try {
                        $this->ramPool->readRange(
                            (string) ($req->header['region_id'] ?? ''),
                            max(0, (int) ($req->header['offset'] ?? 0)),
                            max(0, (int) ($req->header['length'] ?? 0)),
                        )->then(
                            static function (string $bytes) use ($send, $codec): void {
                                $send($codec->encode(new Frame(['ok' => true, 'length' => strlen($bytes)], $bytes)));
                            },
                            static function (Throwable $e) use ($send, $codec): void {
                                $send($codec->encode(new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())])));
                            }
                        );
                    } catch (Throwable $e) {
                        $send($codec->encode(new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())])));
                    }
                } elseif ($op === 'ram-region-destroy') {
                    if ($this->ramPool === null) {
                        $send($codec->encode(new Frame(['error' => 'no ram pool configured'])));

                        return;
                    }
                    try {
                        $this->ramPool->destroyRegion((string) ($req->header['region_id'] ?? ''))->then(
                            static function (bool $destroyed) use ($send, $codec): void {
                                $send($codec->encode(new Frame(['ok' => true, 'destroyed' => $destroyed])));
                            },
                            static function (Throwable $e) use ($send, $codec): void {
                                $send($codec->encode(new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())])));
                            }
                        );
                    } catch (Throwable $e) {
                        $send($codec->encode(new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())])));
                    }
                } elseif ($op === 'guest-invite') {
                    try {
                        $tier = PeerTrustTier::tryFrom((string) ($req->header['trust_tier'] ?? 'time_boxed_guest')) ?? PeerTrustTier::TimeBoxedGuest;
                        $scopes = [];
                        $rawScopes = $req->header['scopes'] ?? [CapabilityScope::StreamView->value, CapabilityScope::InputGamepad->value];
                        if (is_array($rawScopes)) {
                            foreach ($rawScopes as $sv) {
                                $parsed = CapabilityScope::tryFrom((string) $sv);
                                if ($parsed !== null) {
                                    $scopes[] = $parsed;
                                }
                            }
                        }
                        $apps = [];
                        if (isset($req->header['allowed_applications']) && is_array($req->header['allowed_applications'])) {
                            foreach ($req->header['allowed_applications'] as $app) {
                                $apps[] = (string) $app;
                            }
                        }
                        $reqTtl = (int) ($req->header['ttl_seconds'] ?? 3_600);
                        if (isset($ipcQuotaClamp['ttl_seconds']) && is_int($ipcQuotaClamp['ttl_seconds']) && $ipcQuotaClamp['ttl_seconds'] > 0) {
                            $reqTtl = min($reqTtl, $ipcQuotaClamp['ttl_seconds']);
                        }
                        $reqBitrate = (int) ($req->header['max_bitrate_kbps'] ?? $this->policy->maxWanBitrateKbps);
                        if (isset($ipcQuotaClamp['max_bitrate_kbps']) && is_int($ipcQuotaClamp['max_bitrate_kbps']) && $ipcQuotaClamp['max_bitrate_kbps'] > 0) {
                            $reqBitrate = min($reqBitrate, $ipcQuotaClamp['max_bitrate_kbps']);
                        }
                        $grant = $this->issueGuestInvite(
                            trustTier: $tier,
                            requestedScopes: $scopes,
                            allowedApplications: $apps,
                            ttlSeconds: $reqTtl,
                            idleTimeoutSeconds: (int) ($req->header['idle_timeout_seconds'] ?? 900),
                            maxBitrateKbps: $reqBitrate,
                            wanAllowed: (bool) ($req->header['wan_allowed'] ?? false),
                        );
                        $send($codec->encode(new Frame([
                            'ok' => true,
                            'grant' => [
                                'invite_code' => $grant->inviteCode,
                                'session_id' => $grant->sessionId,
                                'trust_tier' => $grant->trustTier->value,
                                'granted_scopes' => array_map(static fn (CapabilityScope $s): string => $s->value, $grant->grantedScopes),
                                'allowed_applications' => $grant->allowedApplications,
                                'issued_at_unix' => $grant->issuedAtUnix,
                                'expires_at_unix' => $grant->expiresAtUnix,
                                'idle_timeout_seconds' => $grant->idleTimeoutSeconds,
                                'max_bitrate_kbps' => $grant->maxBitrateKbps,
                                'wan_allowed' => $grant->wanAllowed,
                            ],
                        ])));
                    } catch (Throwable $e) {
                        $send($codec->encode(new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())])));
                    }
                } elseif ($op === 'guest-list') {
                    $guests = array_map(static fn (GuestSessionDescriptor $d): array => $d->toArray(), $this->guestSessions->activeSessions());
                    $send($codec->encode(new Frame(['ok' => true, 'guests' => $guests])));
                } elseif ($op === 'guest-kick') {
                    if ((bool) ($req->header['all'] ?? false)) {
                        $send($codec->encode(new Frame(['ok' => true, 'kicked_count' => $this->kickAllGuests()])));
                    } else {
                        $sid = (string) ($req->header['session_id'] ?? '');
                        $send($codec->encode(new Frame(['ok' => true, 'kicked' => $this->kickGuestSession($sid)])));
                    }
                } elseif ($op === 'peripherals-status') {
                    $send($codec->encode(new Frame(['ok' => true, ...$this->peripheralStatus()])));
                } elseif ($op === 'peripherals-focus') {
                    if ($this->focusRouter === null) {
                        $send($codec->encode(new Frame(['error' => 'no focus router configured'])));

                        return;
                    }
                    try {
                        $target = isset($req->header['target_peer_id']) ? (string) $req->header['target_peer_id'] : '';
                        $edge = isset($req->header['edge']) ? (string) $req->header['edge'] : '';
                        $active = $target !== ''
                            ? $this->focusRouter->switchFocus($target)
                            : ($edge !== '' ? $this->focusRouter->handleEdgeCrossing($edge) : $this->focusRouter->activePeerId());
                        $send($codec->encode(new Frame(['ok' => true, 'active_peer_id' => $active])));
                    } catch (Throwable $e) {
                        $send($codec->encode(new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())])));
                    }
                } elseif ($op === 'peripherals-send') {
                    if ($this->peripheralServer === null) {
                        $send($codec->encode(new Frame(['error' => 'no peripheral server configured'])));

                        return;
                    }
                    try {
                        $rawEvent = $req->header['event'] ?? null;
                        if (!is_array($rawEvent)) {
                            throw new RuntimeException('missing event object');
                        }
                        $event = HidEvent::fromArray($rawEvent);
                        $peerId = (string) ($req->header['peer_id'] ?? $this->identity->peerId);
                        $appId = isset($req->header['application_id']) ? (string) $req->header['application_id'] : null;
                        $result = $this->peripheralServer->processEvent($peerId, $event, NetworkScope::Loopback, $appId);
                        if (!$result['accepted'] && !$result['dropped_stale']) {
                            $send($codec->encode(new Frame(['error' => $result['reason']])));

                            return;
                        }
                        $send($codec->encode(new Frame(['ok' => true, ...$result, 'event' => $event->toSafeSummaryArray()])));
                    } catch (Throwable $e) {
                        $send($codec->encode(new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())])));
                    }
                } elseif ($op === 'peripherals-release-all') {
                    $send($codec->encode(new Frame(['ok' => true, 'released_events' => $this->releaseAllPeripherals()])));
                } elseif ($op === 'stream-status') {
                    $send($codec->encode(new Frame(['ok' => true, ...$this->streamStatus()])));
                } elseif ($op === 'stream-open') {
                    if ($this->streamServer === null) {
                        $send($codec->encode(new Frame(['error' => 'no stream server configured'])));

                        return;
                    }
                    try {
                        $appId = (string) ($req->header['application_id'] ?? '');
                        $peerId = (string) ($req->header['peer_id'] ?? $this->identity->peerId);
                        $profile = isset($req->header['profile']) && is_array($req->header['profile'])
                            ? StreamProfile::fromArray($req->header['profile'])
                            : null;
                        $desc = $this->streamServer->openSessionDirect($peerId, $appId, $profile, NetworkScope::Loopback);
                        $send($codec->encode(new Frame(['ok' => true, 'session' => $desc->toArray()])));
                    } catch (Throwable $e) {
                        $send($codec->encode(new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())])));
                    }
                } elseif ($op === 'stream-feedback') {
                    if ($this->streamServer === null) {
                        $send($codec->encode(new Frame(['error' => 'no stream server configured'])));

                        return;
                    }
                    try {
                        $rawFb = $req->header['feedback'] ?? null;
                        if (!is_array($rawFb)) {
                            throw new RuntimeException('missing feedback object');
                        }
                        $res = $this->streamServer->applyFeedbackDirect(ReceiverFeedback::fromArray($rawFb));
                        $send($codec->encode(new Frame([
                            'ok' => true,
                            'action' => $res['action'],
                            'idr_requested' => $res['idr_requested'],
                            'session' => $res['session']->toArray(),
                        ])));
                    } catch (Throwable $e) {
                        $send($codec->encode(new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())])));
                    }
                } elseif ($op === 'stream-request-idr') {
                    if ($this->streamServer === null) {
                        $send($codec->encode(new Frame(['error' => 'no stream server configured'])));

                        return;
                    }
                    try {
                        $desc = $this->streamServer->requestIdrDirect((string) ($req->header['session_id'] ?? ''));
                        $send($codec->encode(new Frame(['ok' => true, 'session' => $desc->toArray()])));
                    } catch (Throwable $e) {
                        $send($codec->encode(new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())])));
                    }
                } elseif ($op === 'stream-close') {
                    if ($this->streamServer === null) {
                        $send($codec->encode(new Frame(['error' => 'no stream server configured'])));

                        return;
                    }
                    $closed = $this->streamServer->closeSessionDirect((string) ($req->header['session_id'] ?? ''));
                    $send($codec->encode(new Frame(['ok' => true, 'closed' => $closed])));
                } elseif (in_array($op, [
                    'audio-devices', 'audio-state', 'audio-meters', 'audio-strip-set', 'audio-bus-set',
                    'audio-route-set', 'audio-mix-minus', 'audio-channel-create', 'audio-channel-delete',
                    'audio-scene-list', 'audio-scene-save', 'audio-scene-load', 'audio-record-start',
                    'audio-record-stop', 'audio-stream-open', 'audio-stream-close', 'audio-read',
                    'audio-write', 'audio-panic-mute', 'audio-engine-start', 'audio-engine-stop',
                    'audio-auto-bind',
                ], true)) {
                    $send($codec->encode($this->handleLocalAudioIpc($op, $req)));
                } elseif (in_array($op, [
                    'voice_router_roster', 'voice_router_grant', 'voice_router_revoke', 'voice_router_status',
                ], true)) {
                    $send($codec->encode($this->handleLocalVoiceRouterIpc($op, $req)));
                } elseif (in_array($op, [
                    'net-status', 'net-routes', 'net-tunnel-open', 'net-tunnel-close',
                    'net-proxy-start', 'net-proxy-stop', 'net-vpn-start', 'net-vpn-stop',
                    'net-peripheral-register', 'net-panic-close',
                ], true)) {
                    $send($codec->encode($this->handleLocalNetworkShareIpc($op, $req)));
                } elseif ($op === 'capabilities') {
                    $this->localCapabilityProfile()->then(function (NodeCapabilityProfile $profile) use ($send, $codec): void {
                        $send($codec->encode(new Frame([
                            'ok' => true,
                            'local' => $profile->toArray(),
                            'peers' => $this->peerDirectory->summary(),
                        ])));
                    });
                } elseif ($op === 'delegate') {
                    $wid = (string) ($req->header['workload_id'] ?? '');
                    $rawReq = $req->header['capability_requirement'] ?? null;
                    $capReq = is_array($rawReq) ? CapabilityRequirement::fromArray($rawReq) : new CapabilityRequirement();
                    $spec = new WorkloadSpec(id: $wid, capabilityRequirement: $capReq);
                    $localRunner = $runHandler !== null
                        ? static fn (string $bytes): string|Frame|PromiseInterface => $runHandler($wid, $bytes)
                        : null;
                    $preferScore = (bool) ($req->header['prefer_higher_score'] ?? false);
                    $this->delegateWorkload($spec, $req->payload, $localRunner, $capReq, null, $preferScore)->then(
                        static function (array $res) use ($send, $codec): void {
                            $header = [
                                'ok' => $res['ok'],
                                'executed_on' => $res['executed_on'],
                                'executed_peer_id' => $res['executed_peer_id'],
                                'delegated_due_to_local_incapability' => $res['delegated_due_to_local_incapability'],
                                'local_failed_at_runtime' => $res['local_failed_at_runtime'],
                                'degraded_local_fallback' => $res['degraded_local_fallback'],
                                'attempts' => $res['attempts'],
                                'plan' => $res['plan'],
                            ];
                            if (isset($res['error'])) {
                                $header['error'] = $res['error'];
                            }
                            $send($codec->encode(new Frame($header, (string) $res['result'])));
                        },
                        static function (Throwable $e) use ($send, $codec): void {
                            $send($codec->encode(new Frame(['ok' => false, 'error' => PrivacySanitizer::sanitizeString($e->getMessage())])));
                        }
                    );
                } elseif ($op === 'shutdown') {
                    $ending = true;
                    $queue = [];
                    $inFlight = false;
                    $conn->end($codec->encode(new Frame(['ok' => true, 'stopping' => true])));
                    $this->stop();
                } elseif (isset($this->ipcOps[$op])) {
                    $this->dispatchIpcOp($this->ipcOps[$op], $req, $conn, $codec, $keepAlive, static function () use (&$inFlight, &$pump): void {
                        $inFlight = false;
                        if ($pump !== null) {
                            $pump();
                        }
                    });
                } else {
                    $send($codec->encode(new Frame(['error' => "unknown op: {$op}"])));
                }
            };

            $pump = static function () use (&$queue, &$inFlight, &$ending, $handleFrame): void {
                if ($inFlight || $ending || $queue === []) {
                    return;
                }
                $next = array_shift($queue);
                if ($next instanceof Frame) {
                    $handleFrame($next);
                }
            };

            $conn->on('data', static function (string $chunk) use ($conn, &$buffer, $codec, &$queue, &$ending, &$pump): void {
                if ($ending) {
                    return;
                }
                $buffer .= $chunk;
                try {
                    $frames = $codec->drain($buffer);
                } catch (Throwable) {
                    $ending = true;
                    $queue = [];
                    $conn->close();

                    return;
                }
                foreach ($frames as $req) {
                    $queue[] = $req;
                }
                $pump();
            });
        });

        $this->ipcServer = $server;

        return (string) $server->getAddress();
    }

    /**
     * Register an application-defined local IPC operation. Built-in names and duplicates are rejected.
     *
     * @param callable(Frame): (Frame|PromiseInterface<Frame>) $handler
     */
    public function registerIpcOp(string $op, callable $handler): void
    {
        if (preg_match(self::IPC_OP_PATTERN, $op) !== 1) {
            throw new InvalidArgumentException('Invalid IPC op name; expected ' . self::IPC_OP_PATTERN . '.');
        }
        if (in_array($op, self::BUILTIN_IPC_OPS, true)) {
            throw new InvalidArgumentException("IPC op '{$op}' is built in and cannot be registered.");
        }
        if (isset($this->ipcOps[$op])) {
            throw new InvalidArgumentException("IPC op '{$op}' is already registered.");
        }
        $this->ipcOps[$op] = $handler;
    }

    /**
     * Register an application-defined network operation guarded by either a fixed CapabilityScope or a
     * per-frame callable resolver returning a CapabilityScope.
     *
     * @param CapabilityScope|(callable(Frame): CapabilityScope) $scope
     * @param callable(Frame, string): (Frame|PromiseInterface<Frame>) $handler
     */
    public function registerNetworkOp(string $op, CapabilityScope|callable $scope, callable $handler): void
    {
        if (preg_match(self::IPC_OP_PATTERN, $op) !== 1) {
            throw new InvalidArgumentException('Invalid network op name; expected ' . self::IPC_OP_PATTERN . '.');
        }
        if (in_array($op, self::BUILTIN_NETWORK_OPS, true)) {
            throw new InvalidArgumentException("Network op '{$op}' is built in and cannot be registered.");
        }
        if (isset($this->networkOps[$op])) {
            throw new InvalidArgumentException("Network op '{$op}' is already registered.");
        }
        $this->networkOps[$op] = ['scope' => $scope, 'handler' => $handler];
    }

    /**
     * Bound local IPC address (for example `tcp://127.0.0.1:12345`), or null when the IPC server is not running.
     */
    public function ipcAddress(): ?string
    {
        return $this->ipcServer?->getAddress();
    }

    /**
     * Bound encrypted peer TCP address, or null when the network listener is not running.
     */
    public function networkAddress(): ?string
    {
        return $this->networkServer?->address();
    }

    /**
     * Start the encrypted TCP stream tunnel server ONLY when SharePolicy enables networking.
     *
     * @param list<int> $allowedTargetPorts
     */
    public function startTunnelServer(array $allowedTargetPorts, string $uri = '127.0.0.1:0'): string
    {
        if (!$this->policy->networkEnabled) {
            throw new RuntimeException('Cannot start tunnel server: SharePolicy disables network sharing.');
        }
        $server = new TunnelServer($this->identity, $this->trustStore, $this->policy, $allowedTargetPorts, $this->loop);
        $addr = $server->listen($uri);
        $this->tunnelServer = $server;

        return $addr;
    }

    public function tunnelServerAddress(): ?string
    {
        return $this->tunnelServer?->address();
    }

    /**
     * Start the scoped multiplexed rigmesh-network server (port forwarding, LAN forwarding,
     * and SSRF-guarded exit proxy) ONLY when SharePolicy enables networking.
     *
     * @return array{tcp_address: string, tls_address: ?string}
     */
    public function startNetworkShareServer(
        string $uri = '127.0.0.1:0',
        bool $enableTls = false,
        string $tlsUri = '127.0.0.1:0',
        TrafficProfile $defaultProfile = TrafficProfile::Auto,
        NetworkScope $incomingScope = NetworkScope::Lan,
    ): array {
        if (!$this->policy->networkEnabled) {
            throw new RuntimeException('Cannot start network share server: SharePolicy disables network sharing.');
        }
        $server = $this->netShareServer ?? new NetworkServer(
            identity: $this->identity,
            trustStore: $this->trustStore,
            policy: $this->policy,
            loop: $this->loop,
            defaultProfile: $defaultProfile,
            incomingScope: $incomingScope,
            osEnv: $this->osEnv,
        );
        $this->netShareServer = $server;
        $tcpAddr = $server->listen($uri);
        $tlsAddr = $enableTls ? $server->listenTls($tlsUri) : $server->tlsAddress();

        return [
            'tcp_address' => $tcpAddr,
            'tls_address' => $tlsAddr,
        ];
    }

    public function networkShareServer(): ?NetworkServer
    {
        return $this->netShareServer;
    }

    public function networkShareClient(): NetworkClient
    {
        return $this->netShareClient ??= new NetworkClient(
            identity: $this->identity,
            trustStore: $this->trustStore,
            loop: $this->loop,
        );
    }

    public function attachVpnTunAdapter(TunAdapterInterface $adapter): void
    {
        if ($this->netShareServer === null) {
            throw new RuntimeException('Start network share server before attaching a VPN TUN adapter.');
        }
        $this->netShareServer->attachTunAdapter($adapter);
    }

    public function attachClientVpnTunAdapter(TunAdapterInterface $adapter): void
    {
        $this->clientVpnTunAdapter = $adapter;
    }

    public function registerPeripheralRoute(
        string $routeId,
        string $presetName,
        string $targetHost = '127.0.0.1',
        ?int $portOverride = null,
        ?string $displayName = null,
    ): \Valgorithms\Rigmesh\Protocol\Dto\NetworkRouteDescriptor {
        if ($this->netShareServer === null) {
            throw new RuntimeException('Start network share server before registering peripheral routes.');
        }

        return $this->netShareServer->registerPeripheralRoute(
            $routeId,
            $presetName,
            $targetHost,
            $portOverride,
            $displayName,
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function networkShareStatus(): array
    {
        return [
            'server' => $this->netShareServer?->status() ?? ['listening_tcp' => false, 'listening_tls' => false, 'active_peers' => 0, 'active_streams' => 0, 'routes' => []],
            'client' => $this->netShareClient?->status() ?? ['tunnels' => [], 'exit_pool' => ['active_peer_id' => null, 'failover_count' => 0, 'peer_count' => 0, 'peers' => [], 'history' => []]],
            'emergency_stopped' => $this->policy->isEmergencyStopped(),
        ];
    }

    public function panicCloseNetworkSharing(): void
    {
        $this->netShareServer?->panicCloseAllStreams();
        $this->netShareClient?->closeAll();
    }

    private function handleLocalNetworkShareIpc(string $op, Frame $req): Frame
    {
        try {
            return match ($op) {
                'net-status' => new Frame(['ok' => true, ...$this->networkShareStatus()]),
                'net-routes' => new Frame([
                    'ok' => true,
                    'routes' => $this->netShareServer !== null
                        ? array_map(static fn ($r): array => $r->toArray(), $this->netShareServer->routes())
                        : [],
                ]),
                'net-tunnel-open' => (function () use ($req): Frame {
                    $peerId = trim((string) ($req->header['peer_id'] ?? ''));
                    if ($peerId === '') {
                        return new Frame(['error' => 'peer_id is required']);
                    }
                    $rawKind = (string) ($req->header['kind'] ?? 'loopback');
                    $kind = NetworkRouteKind::tryFrom($rawKind);
                    if ($kind === null) {
                        return new Frame(['error' => "Invalid kind: {$rawKind}"]);
                    }
                    $rawProfile = (string) ($req->header['profile'] ?? 'auto');
                    $profile = TrafficProfile::tryFrom($rawProfile);
                    if ($profile === null) {
                        return new Frame(['error' => "Invalid profile: {$rawProfile}"]);
                    }
                    $desc = $this->networkShareClient()->openPortForward(
                        peerId: $peerId,
                        localPort: (int) ($req->header['local_port'] ?? 0),
                        kind: $kind,
                        remoteHost: (string) ($req->header['remote_host'] ?? '127.0.0.1'),
                        remotePort: (int) ($req->header['remote_port'] ?? 0),
                        routeId: isset($req->header['route_id']) ? (string) $req->header['route_id'] : null,
                        profile: $profile,
                    );

                    return new Frame(['ok' => true, 'tunnel' => $desc->toArray()]);
                })(),
                'net-tunnel-close', 'net-proxy-stop', 'net-vpn-stop' => new Frame([
                    'ok' => true,
                    'closed' => $this->networkShareClient()->closeListener((string) ($req->header['tunnel_id'] ?? '')),
                ]),
                'net-vpn-start' => (function () use ($req): Frame {
                    if ($this->clientVpnTunAdapter === null) {
                        return new Frame(['error' => 'No client VPN TUN adapter attached.']);
                    }
                    $rawProfile = (string) ($req->header['profile'] ?? 'auto');
                    $profile = TrafficProfile::tryFrom($rawProfile);
                    if ($profile === null) {
                        return new Frame(['error' => "Invalid profile: {$rawProfile}"]);
                    }
                    $pinned = isset($req->header['peer_id']) && trim((string) $req->header['peer_id']) !== ''
                        ? trim((string) $req->header['peer_id'])
                        : null;
                    $desc = null;
                    $err = null;
                    $this->networkShareClient()->startVpnTunnel($this->clientVpnTunAdapter, $pinned, $profile)->then(
                        static function ($d) use (&$desc): void {
                            $desc = $d;
                        },
                        static function (Throwable $e) use (&$err): void {
                            $err = $e;
                        },
                    );
                    if ($err !== null) {
                        return new Frame(['error' => PrivacySanitizer::sanitizeString($err->getMessage())]);
                    }
                    if ($desc === null) {
                        return new Frame(['ok' => true, 'pending' => true]);
                    }

                    return new Frame(['ok' => true, 'tunnel' => $desc->toArray()]);
                })(),
                'net-peripheral-register' => (function () use ($req): Frame {
                    if ($this->netShareServer === null) {
                        return new Frame(['error' => 'No network share server configured.']);
                    }
                    $routeId = trim((string) ($req->header['route_id'] ?? ''));
                    $preset = trim((string) ($req->header['preset'] ?? ''));
                    if ($routeId === '' || $preset === '') {
                        return new Frame(['error' => 'route_id and preset are required.']);
                    }
                    $targetHost = (string) ($req->header['target_host'] ?? '127.0.0.1');
                    $portOverride = isset($req->header['port']) ? (int) $req->header['port'] : null;
                    $displayName = isset($req->header['display_name']) ? (string) $req->header['display_name'] : null;
                    $desc = $this->netShareServer->registerPeripheralRoute(
                        $routeId,
                        $preset,
                        $targetHost,
                        $portOverride,
                        $displayName,
                    );

                    return new Frame(['ok' => true, 'route' => $desc->toArray()]);
                })(),
                'net-proxy-start' => (function () use ($req): Frame {
                    $rawProto = (string) ($req->header['protocol'] ?? 'socks5');
                    $proto = ProxyProtocol::tryFrom($rawProto);
                    if ($proto === null) {
                        return new Frame(['error' => "Invalid protocol: {$rawProto}"]);
                    }
                    $rawProfile = (string) ($req->header['profile'] ?? 'auto');
                    $profile = TrafficProfile::tryFrom($rawProfile);
                    if ($profile === null) {
                        return new Frame(['error' => "Invalid profile: {$rawProfile}"]);
                    }
                    $pinned = isset($req->header['peer_id']) && trim((string) $req->header['peer_id']) !== ''
                        ? trim((string) $req->header['peer_id'])
                        : null;
                    $desc = $this->networkShareClient()->startProxy(
                        protocol: $proto,
                        localPort: (int) ($req->header['local_port'] ?? 0),
                        pinnedPeerId: $pinned,
                        profile: $profile,
                    );

                    return new Frame(['ok' => true, 'tunnel' => $desc->toArray()]);
                })(),
                'net-panic-close' => (function (): Frame {
                    $this->panicCloseNetworkSharing();

                    return new Frame(['ok' => true, 'closed' => true]);
                })(),
                default => new Frame(['error' => "unsupported network IPC op: {$op}"]),
            };
        } catch (Throwable $e) {
            return new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())]);
        }
    }

    /**
     * Register a callback run once inside stop(), after the network, tunnel and IPC servers have closed.
     *
     * @param callable(): void $cb
     */
    public function onStop(callable $cb): void
    {
        $this->stopCallbacks[] = $cb;
    }

    /**
     * @param callable(Frame): (Frame|PromiseInterface<Frame>) $handler
     * @param (callable(): void)|null $onComplete
     */
    private function dispatchIpcOp(callable $handler, Frame $req, ConnectionInterface $conn, FrameCodec $codec, bool $keepAlive = false, ?callable $onComplete = null): void
    {
        $send = static function (string $bytes) use ($conn, $keepAlive, $onComplete): void {
            if ($keepAlive) {
                $conn->write($bytes);
                if ($onComplete !== null) {
                    $onComplete();
                }
            } else {
                $conn->end($bytes);
            }
        };
        $reply = static function (mixed $result) use ($send, $codec): void {
            if (!$result instanceof Frame) {
                $send($codec->encode(new Frame(['error' => 'invalid handler reply'])));

                return;
            }
            try {
                $bytes = $codec->encode($result);
            } catch (Throwable) {
                // Not JSON-encodable or over the frame size limits.
                $bytes = $codec->encode(new Frame(['error' => 'invalid handler reply']));
            }
            $send($bytes);
        };
        $fail = static function (Throwable $e) use ($send, $codec): void {
            $send($codec->encode(new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())])));
        };

        $header = $req->header;
        unset($header['token'], $header['keep_alive']);

        try {
            $result = $handler(new Frame($header, $req->payload));
        } catch (Throwable $e) {
            $fail($e);

            return;
        }

        if ($result instanceof PromiseInterface) {
            $result->then($reply, $fail);

            return;
        }
        $reply($result);
    }

    /**
     * Evaluate placement and run a workload remotely ONLY when verdict is `benefits`,
     * automatically falling back to `$localRunner` on unknown verdict, error, timeout, or disconnect.
     *
     * @param callable(string): string $localRunner
     * @return PromiseInterface<array{result: string, executed_on: string, verdict: array<string, mixed>}>
     */
    public function runWorkload(
        WorkloadSpec $spec,
        string $payload,
        callable $localRunner,
        ?TransportInterface $remoteTransport = null,
        ?CandidateMetrics $localBaseline = null,
        ?CandidateMetrics $remoteBaseline = null,
    ): PromiseInterface {
        if ($remoteTransport === null || $localBaseline === null || $remoteBaseline === null) {
            $verdict = new PlacementVerdict(
                verdict: VerdictKind::Unknown,
                reason: 'No remote baseline/transport provided; staying local.',
                provenance: Provenance::Untested,
            );
            $this->lastVerdicts[$spec->id] = $verdict;

            return resolve([
                'result' => $localRunner($payload),
                'executed_on' => 'local',
                'verdict' => $verdict->toArray(),
            ]);
        }

        $verdict = $this->placement->evaluate($spec, $localBaseline, $remoteBaseline);
        $this->lastVerdicts[$spec->id] = $verdict;

        if ($verdict->stayLocal || $verdict->verdict !== VerdictKind::Benefits) {
            return resolve([
                'result' => $localRunner($payload),
                'executed_on' => 'local',
                'verdict' => $verdict->toArray(),
            ]);
        }

        return $remoteTransport->sendFrame(new Frame(['op' => 'run', 'workload_id' => $spec->id], $payload))->then(
            static fn (Frame $reply): array => [
                'result' => $reply->payload,
                'executed_on' => 'remote',
                'verdict' => $verdict->toArray(),
            ],
            function (Throwable $e) use ($localRunner, $payload, $verdict): array {
                $this->migration->recordFailure(disconnected: true, nowSeconds: microtime(true));
                $this->logger->warning('Remote workload failed; fell back locally.', [
                    'reason' => PrivacySanitizer::sanitizeString($e->getMessage()),
                ]);

                return [
                    'result' => $localRunner($payload),
                    'executed_on' => 'local-fallback',
                    'verdict' => $verdict->toArray(),
                ];
            }
        );
    }

    public function explain(string $workloadId): ?PlacementVerdict
    {
        return $this->lastVerdicts[$workloadId] ?? null;
    }

    /**
     * @return array<string, mixed>
     */
    public function policySummary(): array
    {
        return [
            'network_enabled' => $this->policy->networkEnabled,
            'wan_enabled' => $this->policy->wanEnabled,
            'guest_sharing_enabled' => $this->policy->allowGuestSharing,
            'max_concurrent_guests' => $this->policy->maxConcurrentGuests,
            'max_wan_bitrate_kbps' => $this->policy->maxWanBitrateKbps,
            'emergency_stopped' => $this->policy->isEmergencyStopped(),
            'max_duty_cycle_percent' => $this->policy->maxDutyCyclePercent,
            'allow_on_battery' => $this->policy->allowOnBattery,
            'min_battery_percent' => $this->policy->minBatteryPercent,
            'enabled_scopes' => array_map(static fn (CapabilityScope $s): string => $s->value, $this->policy->enabledScopes),
        ];
    }

    /**
     * @return PromiseInterface<array<string, mixed>>
     */
    public function status(): PromiseInterface
    {
        return resolve([
            'schema' => 'rigmesh.node.status.v1',
            'peer_id' => $this->identity->peerId,
            'os_env' => $this->osEnv->value,
            'provenance' => $this->provenance->value,
            'network_exposed' => $this->isNetworkListening(),
            'udp_listening' => $this->udpServer !== null && $this->udpServer->address() !== null,
            'relay_listening' => $this->relayServer !== null && $this->relayServer->address() !== null,
            'wan_enabled' => $this->policy->wanEnabled,
            'guest_sharing_enabled' => $this->policy->allowGuestSharing,
            'active_guest_sessions' => count($this->guestSessions->activeSessions()),
            'stopped' => $this->stopped,
            'php_version' => PHP_VERSION,
            'vgpu_pool_attached' => $this->vgpuPool !== null,
            'fah_coordinator_attached' => $this->fahCoordinator !== null,
            'auto_updater_attached' => $this->updater !== null,
            'storage_attached' => $this->storageStore !== null,
            'storage_pool_attached' => $this->storagePool !== null,
            'checkpoint_sync_attached' => $this->checkpointSync !== null,
            'jobs_attached' => $this->jobManager !== null,
            'jobs_dispatcher_running' => $this->jobDispatcher?->isRunning() ?? false,
            'registered_job_workloads' => $this->jobDispatcher?->registeredWorkloads() ?? [],
            'video_runner_attached' => $this->videoRunner !== null,
            'ml_runner_attached' => $this->mlRunner !== null,
            'build_runner_attached' => $this->buildRunner !== null,
            'ram_pool_attached' => $this->ramPool !== null,
            'peripherals_attached' => $this->peripheralServer !== null,
            'peripherals_listening' => $this->peripheralServer !== null && $this->peripheralServer->isListening(),
            'stream_attached' => $this->streamServer !== null,
            'stream_listening' => $this->streamServer !== null && $this->streamServer->isListening(),
            'audio_attached' => $this->audioServer !== null,
            'audio_listening' => $this->audioServer !== null && $this->audioServer->isListening(),
            'audio_master_muted' => $this->audioServer !== null && $this->audioServer->mixer->isMasterMuted(),
            'host_domain' => $this->hostDomain,
            'host_metrics' => $this->hostMetrics(),
        ]);
    }

    /**
     * @return PromiseInterface<array<string, mixed>>
     */
    public function inventory(): PromiseInterface
    {
        return $this->hardware->inventoryReport($this->osEnv, $this->provenance)->then(
            function (array $report): array {
                $report['host_metrics'] = $this->hostMetrics();

                return $report;
            }
        );
    }

    /**
     * @return array{
     *   schema: string,
     *   logical_cores: ?int,
     *   free_memory_mb: ?float,
     *   total_memory_mb: ?float,
     *   free_disk_mb: ?float,
     *   cpu_utilization_pct: ?float,
     *   free_cores: ?float,
     *   thermal_celsius: ?float,
     *   os_env: string,
     *   provenance: string
     * }
     */
    public function hostMetrics(): array
    {
        return HostMetrics::collect(
            diskPath: $this->metricsDiskPath,
            osEnv: $this->osEnv,
        );
    }

    /**
     * @param list<string>|null $onlyIds
     * @return array<string, mixed>
     */
    public function doctorReport(?array $onlyIds = null): array
    {
        if ($this->doctorRunner !== null) {
            return $this->doctorRunner->diagnose($onlyIds)->toArray();
        }

        return $this->doctor->run();
    }

    /**
     * @param list<string>|null $checkIds
     * @return array<string, mixed>
     */
    public function doctorFix(?array $checkIds = null, bool $dryRun = false, bool $allowElevated = false): array
    {
        if ($this->doctorRunner === null) {
            throw new RuntimeException('DoctorRunner is not configured on this node.');
        }

        return $this->doctorRunner->fix($checkIds, $dryRun, $allowElevated)->toArray();
    }

    public function vgpuPool(): ?VirtualGpuPool
    {
        return $this->vgpuPool;
    }

    public function poolDescriptor(): ?VirtualGpuPoolDescriptor
    {
        return $this->vgpuPool?->descriptor();
    }

    public function switchVirtualGpu(string $sessionId, string $targetBackendKey, string $reason): FrameMigrationEvent
    {
        if ($this->vgpuPool === null) {
            throw new RuntimeException('No VirtualGpuPool is attached to this node.');
        }

        return $this->vgpuPool->switchBackendLive($sessionId, $targetBackendKey, $reason);
    }

    public function startVgpuBridgeServer(string $authToken, string $uri = '127.0.0.1:0'): string
    {
        if ($this->vgpuPool === null) {
            throw new RuntimeException('No VirtualGpuPool is attached to this node.');
        }
        if ($authToken === '') {
            throw new RuntimeException('vGPU bridge auth token must not be empty.');
        }

        $server = new IcdBridgeServer($this->vgpuPool, $authToken, $this->loop);
        $address = $server->listen($uri);
        $this->vgpuBridgeServer = $server;

        return $address;
    }

    /**
     * @return list<StorageShareDescriptor>
     */
    public function storageShares(): array
    {
        if ($this->storageStore === null) {
            return [];
        }

        return $this->storageStore->listShareDescriptors(
            peerId: $this->identity->peerId,
            provenance: $this->provenance,
            osEnv: $this->osEnv,
            allowedShareIds: $this->policy->allowedStorageShares,
        );
    }

    public function storagePoolDescriptor(): ?StoragePoolDescriptor
    {
        return $this->storagePool?->descriptor();
    }

    public function createStorageServer(?LocalChunkStore $chunkStore = null): StorageServer
    {
        if ($this->storageStore === null) {
            throw new RuntimeException('No JailedFilesystemStore is attached to this node.');
        }

        return new StorageServer(
            store: $this->storageStore,
            policy: $this->policy,
            trustStore: $this->trustStore,
            chunkStore: $chunkStore,
            localPeerId: $this->identity->peerId,
        );
    }

    public function startStorageNetworkListener(string $uri = '127.0.0.1:0', ?LocalChunkStore $chunkStore = null): string
    {
        if (!$this->policy->networkEnabled) {
            throw new RuntimeException('Cannot start storage network listener: SharePolicy disables network sharing.');
        }
        $server = $this->createStorageServer($chunkStore);
        $address = $server->listen($this->identity, $uri, $this->loop);
        $this->storageServer = $server;

        return $address;
    }

    public function streamAvatarBridge(): ?StreamAvatarBridge
    {
        return $this->streamAvatarBridge;
    }

    /**
     * Attach an opt-in loopback StreamAvatarBridge, registering:
     *   - R1 local IPC ops: avatar.status, avatar.diagnose, avatar.chip, avatar.move, avatar.preset, avatar.stop
     *   - R3 network ops: Observe (status/diagnose/chip) and Control (move/preset/stop)
     *   - Discord CommandRouter handlers via CommandRouter::registerAvatarBridge()
     */
    public function configureStreamAvatarBridge(StreamAvatarBridge $bridge): void
    {
        if ($this->streamAvatarBridge !== null && $this->streamAvatarBridge !== $bridge) {
            $this->streamAvatarBridge->close();
        }
        $this->streamAvatarBridge = $bridge;
        $bridge->registerOnRouter($this->commands);

        if ($this->streamAvatarOpsRegistered) {
            return;
        }

        $decodeParams = static function (Frame $frame): array {
            $params = [];
            if ($frame->payload !== '') {
                $decoded = json_decode($frame->payload, true, 16, JSON_THROW_ON_ERROR);
                if (is_array($decoded)) {
                    $params = $decoded;
                }
            }
            foreach (['command', 'mode', 'preset'] as $k) {
                if (array_key_exists($k, $frame->header)) {
                    $params[$k] = $frame->header[$k];
                }
            }

            return $params;
        };

        $wrap = static function (callable $fn): callable {
            return static function (Frame $frame) use ($fn): PromiseInterface {
                return $fn($frame)->then(
                    static fn (array $data): Frame => new Frame(['ok' => true, ...StreamAvatarBridge::scrub($data)]),
                    static fn (Throwable $e): Frame => new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())]),
                );
            };
        };

        $statusOp = $wrap(fn (Frame $frame): PromiseInterface => $this->streamAvatarBridge !== null
            ? $this->streamAvatarBridge->status()
            : resolve(['error' => 'no stream avatar bridge configured']));
        $diagnoseOp = $wrap(fn (Frame $frame): PromiseInterface => $this->streamAvatarBridge !== null
            ? $this->streamAvatarBridge->diagnose()
            : resolve(['error' => 'no stream avatar bridge configured']));
        $chipOp = $wrap(fn (Frame $frame): PromiseInterface => $this->streamAvatarBridge !== null
            ? $this->streamAvatarBridge->chip()
            : resolve(['error' => 'no stream avatar bridge configured']));
        $moveOp = $wrap(function (Frame $frame) use ($decodeParams): PromiseInterface {
            if ($this->streamAvatarBridge === null) {
                return resolve(['error' => 'no stream avatar bridge configured']);
            }
            $params = $decodeParams($frame);
            $command = is_string($params['command'] ?? null) ? $params['command'] : '';
            $mode = is_string($params['mode'] ?? null) ? $params['mode'] : null;

            return $this->streamAvatarBridge->move($command, $mode);
        });
        $presetOp = $wrap(function (Frame $frame) use ($decodeParams): PromiseInterface {
            if ($this->streamAvatarBridge === null) {
                return resolve(['error' => 'no stream avatar bridge configured']);
            }
            $params = $decodeParams($frame);
            $preset = is_string($params['preset'] ?? null) ? $params['preset'] : '';

            return $this->streamAvatarBridge->preset($preset);
        });
        $stopOp = $wrap(fn (Frame $frame): PromiseInterface => $this->streamAvatarBridge !== null
            ? $this->streamAvatarBridge->stop()
            : resolve(['error' => 'no stream avatar bridge configured']));

        $this->registerIpcOp(StreamAvatarBridge::OP_STATUS, $statusOp);
        $this->registerIpcOp(StreamAvatarBridge::OP_DIAGNOSE, $diagnoseOp);
        $this->registerIpcOp(StreamAvatarBridge::OP_CHIP, $chipOp);
        $this->registerIpcOp(StreamAvatarBridge::OP_MOVE, $moveOp);
        $this->registerIpcOp(StreamAvatarBridge::OP_PRESET, $presetOp);
        $this->registerIpcOp(StreamAvatarBridge::OP_STOP, $stopOp);

        $this->registerNetworkOp(StreamAvatarBridge::OP_STATUS, CapabilityScope::Observe, static fn (Frame $frame, string $peerId): PromiseInterface => $statusOp($frame));
        $this->registerNetworkOp(StreamAvatarBridge::OP_DIAGNOSE, CapabilityScope::Observe, static fn (Frame $frame, string $peerId): PromiseInterface => $diagnoseOp($frame));
        $this->registerNetworkOp(StreamAvatarBridge::OP_CHIP, CapabilityScope::Observe, static fn (Frame $frame, string $peerId): PromiseInterface => $chipOp($frame));
        $this->registerNetworkOp(StreamAvatarBridge::OP_MOVE, CapabilityScope::Control, static fn (Frame $frame, string $peerId): PromiseInterface => $moveOp($frame));
        $this->registerNetworkOp(StreamAvatarBridge::OP_PRESET, CapabilityScope::Control, static fn (Frame $frame, string $peerId): PromiseInterface => $presetOp($frame));
        $this->registerNetworkOp(StreamAvatarBridge::OP_STOP, CapabilityScope::Control, static fn (Frame $frame, string $peerId): PromiseInterface => $stopOp($frame));

        $this->streamAvatarOpsRegistered = true;
    }

    public function fahCoordinator(): ?FahCoordinatorService
    {
        return $this->fahCoordinator;
    }

    /**
     * Attach an opt-in Folding@home coordinator service, registering:
     *   - R1 local IPC ops: fah.status, fah.pause, fah.resume, fah.alerts
     *   - R3 scoped network ops: Observe (fah.status, fah.alerts) and Control (fah.pause, fah.resume)
     *   - Discord CommandRouter handlers via CommandRouter::registerFahBridge()
     *   - VirtualGpuPool::onWorkloadLifecycle() hook when a VirtualGpuPool is attached
     */
    public function configureFahCoordinator(FahCoordinatorService $coordinator): void
    {
        $this->fahCoordinator = $coordinator;

        $this->commands->registerFahBridge(
            statusHandler: fn (ControlAction $a): PromiseInterface => $this->fahCoordinator !== null
                ? $this->fahCoordinator->status(isset($a->params['peer_id']) && is_string($a->params['peer_id']) ? $a->params['peer_id'] : null)
                : resolve(['error' => 'no fah coordinator configured']),
            pauseHandler: fn (ControlAction $a): PromiseInterface => $this->fahCoordinator !== null
                ? $this->fahCoordinator->pause(
                    isset($a->params['peer_id']) && is_string($a->params['peer_id']) ? $a->params['peer_id'] : null,
                    isset($a->params['group']) && is_string($a->params['group']) ? $a->params['group'] : null,
                )
                : resolve(['error' => 'no fah coordinator configured']),
            resumeHandler: fn (ControlAction $a): PromiseInterface => $this->fahCoordinator !== null
                ? $this->fahCoordinator->resume(
                    isset($a->params['peer_id']) && is_string($a->params['peer_id']) ? $a->params['peer_id'] : null,
                    isset($a->params['group']) && is_string($a->params['group']) ? $a->params['group'] : null,
                )
                : resolve(['error' => 'no fah coordinator configured']),
            alertsHandler: fn (ControlAction $a): PromiseInterface => $this->fahCoordinator !== null
                ? $this->fahCoordinator->alerts(isset($a->params['peer_id']) && is_string($a->params['peer_id']) ? $a->params['peer_id'] : null)
                : resolve(['error' => 'no fah coordinator configured']),
        );

        if ($this->vgpuPool !== null && !$this->fahVgpuLifecycleSubscribed) {
            $this->fahVgpuLifecycleSubscribed = true;
            $this->vgpuPool->onWorkloadLifecycle(function (string $event, string $sessionId, string $applicationId): void {
                if ($this->fahCoordinator === null) {
                    return;
                }
                $workloadId = $applicationId !== '' ? ($applicationId . ':' . $sessionId) : $sessionId;
                if ($event === 'start') {
                    $this->fahCoordinator->onComputeWorkloadStarting($workloadId)->then(
                        null,
                        function (Throwable $e) use ($workloadId): void {
                            $this->logger->warning('FAH workload start coordination failed.', [
                                'workload_id' => PrivacySanitizer::sanitizeString($workloadId),
                                'reason' => PrivacySanitizer::sanitizeString($e->getMessage()),
                            ]);
                        },
                    );
                } elseif ($event === 'finish') {
                    $this->fahCoordinator->onComputeWorkloadFinished($workloadId)->then(
                        null,
                        function (Throwable $e) use ($workloadId): void {
                            $this->logger->warning('FAH workload finish coordination failed.', [
                                'workload_id' => PrivacySanitizer::sanitizeString($workloadId),
                                'reason' => PrivacySanitizer::sanitizeString($e->getMessage()),
                            ]);
                        },
                    );
                }
            });
        }

        if ($this->fahOpsRegistered) {
            return;
        }

        $decodeParams = static function (Frame $frame): array {
            $params = [];
            if ($frame->payload !== '') {
                $decoded = json_decode($frame->payload, true, 16, JSON_THROW_ON_ERROR);
                if (is_array($decoded)) {
                    $params = $decoded;
                }
            }
            foreach (['peer_id', 'group'] as $k) {
                if (array_key_exists($k, $frame->header)) {
                    $params[$k] = $frame->header[$k];
                }
            }

            return $params;
        };

        $wrap = static function (callable $fn): callable {
            return static function (Frame $frame) use ($fn): PromiseInterface {
                try {
                    return $fn($frame)->then(
                        static function (array $data): Frame {
                            /** @var array<string, mixed> $clean */
                            $clean = PrivacySanitizer::sanitizeArray($data);

                            return new Frame(['ok' => (bool) ($clean['ok'] ?? true), ...$clean]);
                        },
                        static fn (Throwable $e): Frame => new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())]),
                    );
                } catch (Throwable $e) {
                    return resolve(new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())]));
                }
            };
        };

        $validateFahPeerId = static function (array $params): ?string {
            if (!array_key_exists('peer_id', $params) || $params['peer_id'] === null) {
                return null;
            }
            $peerId = $params['peer_id'];
            if (
                !is_string($peerId)
                || preg_match(CommandRouter::PEER_ID_PATTERN, $peerId) !== 1
                || $peerId === '.'
                || $peerId === '..'
                || str_contains($peerId, '..')
                || filter_var($peerId, FILTER_VALIDATE_IP) !== false
            ) {
                throw new InvalidArgumentException('Invalid peer_id: must match ^[A-Za-z0-9._-]{1,64}$ without traversal or IP literals.');
            }

            return $peerId;
        };

        $validateFahGroup = static function (array $params): ?string {
            if (!array_key_exists('group', $params) || $params['group'] === null) {
                return null;
            }
            $group = $params['group'];
            if (
                !is_string($group)
                || trim($group) === ''
                || strlen($group) > 64
                || $group === '.'
                || str_contains($group, '..')
                || str_contains($group, '/')
                || str_contains($group, '\\')
                || preg_match('/[\x00-\x1F\x7F]/', $group) === 1
            ) {
                throw new InvalidArgumentException('Invalid group: must be a non-empty string up to 64 bytes without traversal or control characters.');
            }

            return $group;
        };

        $statusOp = $wrap(function (Frame $frame) use ($decodeParams, $validateFahPeerId): PromiseInterface {
            if ($this->fahCoordinator === null) {
                return resolve(['error' => 'no fah coordinator configured']);
            }
            $params = $decodeParams($frame);

            return $this->fahCoordinator->status($validateFahPeerId($params));
        });

        $pauseOp = $wrap(function (Frame $frame) use ($decodeParams, $validateFahPeerId, $validateFahGroup): PromiseInterface {
            if ($this->fahCoordinator === null) {
                return resolve(['error' => 'no fah coordinator configured']);
            }
            $params = $decodeParams($frame);

            return $this->fahCoordinator->pause($validateFahPeerId($params), $validateFahGroup($params));
        });

        $resumeOp = $wrap(function (Frame $frame) use ($decodeParams, $validateFahPeerId, $validateFahGroup): PromiseInterface {
            if ($this->fahCoordinator === null) {
                return resolve(['error' => 'no fah coordinator configured']);
            }
            $params = $decodeParams($frame);

            return $this->fahCoordinator->resume($validateFahPeerId($params), $validateFahGroup($params));
        });

        $alertsOp = $wrap(function (Frame $frame) use ($decodeParams, $validateFahPeerId): PromiseInterface {
            if ($this->fahCoordinator === null) {
                return resolve(['error' => 'no fah coordinator configured']);
            }
            $params = $decodeParams($frame);

            return $this->fahCoordinator->alerts($validateFahPeerId($params));
        });

        $this->registerIpcOp('fah.status', $statusOp);
        $this->registerIpcOp('fah.pause', $pauseOp);
        $this->registerIpcOp('fah.resume', $resumeOp);
        $this->registerIpcOp('fah.alerts', $alertsOp);

        $this->registerNetworkOp('fah.status', CapabilityScope::Observe, static fn (Frame $frame, string $peerId): PromiseInterface => $statusOp($frame));
        $this->registerNetworkOp('fah.alerts', CapabilityScope::Observe, static fn (Frame $frame, string $peerId): PromiseInterface => $alertsOp($frame));
        $this->registerNetworkOp('fah.pause', CapabilityScope::Control, static fn (Frame $frame, string $peerId): PromiseInterface => $pauseOp($frame));
        $this->registerNetworkOp('fah.resume', CapabilityScope::Control, static fn (Frame $frame, string $peerId): PromiseInterface => $resumeOp($frame));

        $this->fahOpsRegistered = true;
    }

    /**
     * Attach a CheckpointSyncService and register opt-in local IPC and scoped R3 network ops:
     *   - storage.sync_plan (Observe)
     *   - storage.pull_chunks (Observe)
     *   - storage.commit_checkpoint (Control)
     */
    public function configureCheckpointSync(CheckpointSyncService $service): void
    {
        $this->checkpointSync = $service;
        if ($this->checkpointSyncOpsRegistered) {
            return;
        }

        $this->registerIpcOp('storage.sync_plan', fn (Frame $frame): Frame => $this->handleCheckpointSyncPlan($frame));
        $this->registerIpcOp('storage.pull_chunks', fn (Frame $frame): Frame => $this->handleCheckpointPullChunks($frame));
        $this->registerIpcOp('storage.commit_checkpoint', fn (Frame $frame): Frame => $this->handleCheckpointCommit($frame));

        $this->registerNetworkOp('storage.sync_plan', CapabilityScope::Observe, fn (Frame $frame): Frame => $this->handleCheckpointSyncPlan($frame));
        $this->registerNetworkOp('storage.pull_chunks', CapabilityScope::Observe, fn (Frame $frame): Frame => $this->handleCheckpointPullChunks($frame));
        $this->registerNetworkOp('storage.commit_checkpoint', CapabilityScope::Control, fn (Frame $frame): Frame => $this->handleCheckpointCommit($frame));

        $this->checkpointSyncOpsRegistered = true;
    }

    private function handleCheckpointSyncPlan(Frame $frame): Frame
    {
        if ($this->checkpointSync === null) {
            return new Frame(['error' => 'no checkpoint sync service configured']);
        }
        $h = $frame->header;
        $rootName = (string) ($h['root'] ?? ($h['share_id'] ?? ''));
        $relPath = (string) ($h['rel_path'] ?? ($h['path'] ?? ''));
        $marker = isset($h['required_marker']) && $h['required_marker'] !== '' ? (string) $h['required_marker'] : null;
        $chunkSize = isset($h['chunk_size']) ? (int) $h['chunk_size'] : CheckpointSyncService::DEFAULT_CHUNK_BYTES;

        $plan = $this->checkpointSync->syncPlan($rootName, $relPath, $marker, $chunkSize);
        $encoded = json_encode($plan, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        if (strlen($encoded) > 200_000) {
            $filesJson = json_encode($plan['files'], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
            unset($plan['files']);
            $plan['files_in_payload'] = true;

            return new Frame($plan, $filesJson);
        }

        return new Frame($plan);
    }

    private function handleCheckpointPullChunks(Frame $frame): Frame
    {
        if ($this->checkpointSync === null) {
            return new Frame(['error' => 'no checkpoint sync service configured']);
        }
        $h = $frame->header;
        $rootName = (string) ($h['root'] ?? ($h['share_id'] ?? ''));
        $rawHashes = $h['hashes'] ?? ($frame->payload !== '' ? json_decode($frame->payload, true, 16, JSON_THROW_ON_ERROR) : []);
        if (!is_array($rawHashes) || !array_is_list($rawHashes)) {
            throw new InvalidArgumentException('hashes must be a list of 64-character lowercase SHA-256 digests.');
        }
        $maxBatchBytes = isset($h['max_batch_bytes']) ? (int) $h['max_batch_bytes'] : CheckpointSyncService::DEFAULT_MAX_BATCH_BYTES;

        $res = $this->checkpointSync->pullChunksRaw($rootName, $rawHashes, $maxBatchBytes);
        $payload = '';
        $index = [];
        $offset = 0;
        foreach ($res['chunks'] as $hash => $bytes) {
            $len = strlen($bytes);
            $index[] = ['hash' => $hash, 'offset' => $offset, 'length' => $len];
            $payload .= $bytes;
            $offset += $len;
        }

        return new Frame([
            'ok' => true,
            'encoding' => 'rm01.chunk_batch.v1',
            'chunks_index' => $index,
            'missing' => $res['missing'],
            'deferred' => $res['deferred'],
            'bytes_returned' => $res['bytes_returned'],
            'provenance' => $res['provenance'],
        ], $payload);
    }

    private function handleCheckpointCommit(Frame $frame): Frame
    {
        if ($this->checkpointSync === null) {
            return new Frame(['error' => 'no checkpoint sync service configured']);
        }
        $h = $frame->header;
        $rootName = (string) ($h['root'] ?? ($h['share_id'] ?? ''));
        $relPath = (string) ($h['rel_path'] ?? ($h['path'] ?? ''));
        $checkpointId = (string) ($h['checkpoint_id'] ?? '');
        $marker = isset($h['required_marker']) && $h['required_marker'] !== '' ? (string) $h['required_marker'] : null;
        $manifest = isset($h['manifest']) && is_array($h['manifest'])
            ? $h['manifest']
            : ($frame->payload !== '' ? json_decode($frame->payload, true, 64, JSON_THROW_ON_ERROR) : null);
        if (!is_array($manifest)) {
            throw new InvalidArgumentException('Checkpoint manifest is required.');
        }

        return new Frame($this->checkpointSync->commitCheckpoint($rootName, $relPath, $checkpointId, $manifest, $marker));
    }

    /**
     * Attach an optional audit sink invoked on IPC and network operations with sanitized metadata.
     *
     * @param (callable(array<string, mixed>): void)|null $logger
     */
    public function setAuditLogger(?callable $logger): void
    {
        $this->auditLogger = $logger;
    }

    /**
     * Attach an optional guest/control quota checker invoked on guest/control operations.
     * May return bool or array{allowed: bool, reason?: string, clamp?: array<string, mixed>}.
     *
     * @param (callable(string, string, string, array<string, mixed>): (bool|array<string, mixed>))|null $checker
     */
    public function setGuestQuotaChecker(?callable $checker): void
    {
        $this->guestQuotaChecker = $checker;
    }

    public function jobManager(): ?JobManager
    {
        return $this->jobManager;
    }

    public function jobDispatcher(): ?JobDispatcher
    {
        return $this->jobDispatcher;
    }

    public function videoPolicy(): ?VideoPolicy
    {
        return $this->videoPolicy;
    }

    public function mlPolicy(): ?MlPolicy
    {
        return $this->mlPolicy;
    }

    public function buildPolicy(): ?BuildPolicy
    {
        return $this->buildPolicy;
    }

    public function jobRouter(): PlacementAwareJobRouter
    {
        if ($this->jobRouter === null) {
            $this->jobRouter = new PlacementAwareJobRouter(
                policy: $this->policy,
                trustStore: $this->trustStore,
                peerDirectory: $this->peerDirectory,
                delegationPlanner: $this->delegationPlanner,
                placement: $this->placement,
            );
        }

        return $this->jobRouter;
    }

    public function createPlacementAwareForwarder(RemoteJobForwarderInterface $inner): PlacementAwareJobForwarder
    {
        return new PlacementAwareJobForwarder(
            inner: $inner,
            router: $this->jobRouter(),
            trustStore: $this->trustStore,
            peerDirectory: $this->peerDirectory,
            delegationPlanner: $this->delegationPlanner,
            policyProvider: fn (): array => [
                'video' => $this->videoPolicy,
                'ml' => $this->mlPolicy,
                'build' => $this->buildPolicy,
            ],
            localProfileProvider: fn (): NodeCapabilityProfile => $this->resolveLocalProfileSync(),
        );
    }

    /**
     * Opt in to registering all `video.*` workloads on this node's JobDispatcher.
     * Remains default-closed (local-only, forensic disabled) unless overridden by `$policy`.
     *
     * @param (callable(list<string>): array{exit_code: int, stdout: string, stderr: string})|null $executor
     */
    public function configureVideoRunner(
        ?VideoPolicy $policy = null,
        string $ffmpegBin = 'ffmpeg',
        string $ffprobeBin = 'ffprobe',
        ?AnalyzerRegistry $analyzers = null,
        ?callable $executor = null,
    ): VideoJobRunner {
        $effectivePolicy = $policy ?? VideoPolicy::default();
        $dispatcher = $this->ensureJobDispatcherForRunners();
        $runner = VideoJobRunner::registerAll(
            registry: $dispatcher->registry(),
            ffmpegBin: $ffmpegBin,
            ffprobeBin: $ffprobeBin,
            policy: $effectivePolicy,
            analyzers: $analyzers,
            osEnv: $this->osEnv,
            executor: $executor,
        );
        $this->videoPolicy = $effectivePolicy;
        $this->videoRunner = $runner;
        $this->addLocalFeature('runner:video');
        if ($effectivePolicy->allowForensicAnalysis) {
            $this->addLocalFeature('runner:video:forensic');
        }

        return $runner;
    }

    /**
     * Opt in to registering all `ml.*` workloads on this node's JobDispatcher.
     * Remains default-closed (local-only, SHA-256 required, pickle denied) unless overridden by `$policy`.
     */
    public function configureMlRunner(
        ModelRegistry $models,
        ?MlPolicy $policy = null,
        ?InferenceBackendInterface $backend = null,
    ): MlJobRunner {
        $effectivePolicy = $policy ?? MlPolicy::default();
        $dispatcher = $this->ensureJobDispatcherForRunners();
        $runner = MlJobRunner::registerAll(
            registry: $dispatcher->registry(),
            models: $models,
            policy: $effectivePolicy,
            backend: $backend,
        );
        $this->mlPolicy = $effectivePolicy;
        $this->mlModels = $models;
        $this->mlRunner = $runner;
        $this->addLocalFeature('runner:ml');

        return $runner;
    }

    /**
     * Opt in to registering all `build.*` workloads on this node's JobDispatcher.
     * Remains default-closed (local-only, network disabled, digest verification on) unless overridden by `$policy`.
     *
     * @param list<BuildToolchainAdapterInterface> $adapters
     */
    public function configureBuildRunner(
        BuildArtifactCache $cache,
        ?BuildPolicy $policy = null,
        ?HermeticBuilder $builder = null,
        array $adapters = [],
    ): BuildJobRunner {
        $effectivePolicy = $policy ?? BuildPolicy::default();
        $effectiveBuilder = $builder ?? new HermeticBuilder($cache);
        $effectiveAdapters = $adapters !== [] ? $adapters : [
            new GenericCommandAdapter(),
            new CmakeToolchainAdapter(),
            new GodotExportAdapter(),
            new ByondDreamMakerAdapter(),
        ];
        $dispatcher = $this->ensureJobDispatcherForRunners();
        $runner = BuildJobRunner::registerAll(
            registry: $dispatcher->registry(),
            builder: $effectiveBuilder,
            cache: $cache,
            policy: $effectivePolicy,
            adapters: $effectiveAdapters,
        );
        $this->buildPolicy = $effectivePolicy;
        $this->buildCache = $cache;
        $this->buildRunner = $runner;
        $this->addLocalFeature('runner:build');

        $allowedLower = array_map('strtolower', $effectivePolicy->allowedToolchains);
        foreach ($effectiveAdapters as $adapter) {
            $id = strtolower($adapter->id());
            if ($allowedLower === [] || in_array($id, $allowedLower, true)) {
                $this->addLocalFeature('toolchain:' . $id);
            }
        }

        return $runner;
    }

    /**
     * Record measured local baseline and remote candidate metrics for placement-aware job dispatch.
     *
     * @param list<CandidateMetrics> $remoteCandidates
     */
    public function recordWorkloadPlacementMetrics(
        string $workloadId,
        CandidateMetrics $localBaseline,
        array $remoteCandidates,
    ): void {
        $this->workloadPlacementMetrics[$workloadId] = [
            'local' => $localBaseline,
            'candidates' => array_values($remoteCandidates),
        ];
    }

    /**
     * Evaluate placement and capability delegation for a job workload without submitting it.
     *
     * @param array<string, mixed> $params
     * @return PromiseInterface<array<string, mixed>>
     */
    public function evaluateJobPlacement(
        string $workloadId,
        array $params = [],
        ?string $explicitTargetPeer = null,
        ?NodeCapabilityProfile $localProfileOverride = null,
    ): PromiseInterface {
        $localPromise = $localProfileOverride !== null
            ? resolve($localProfileOverride)
            : $this->localCapabilityProfile();

        return $localPromise->then(function (NodeCapabilityProfile $localProfile) use ($workloadId, $params, $explicitTargetPeer): array {
            $hasLocalRunner = $this->jobDispatcher?->registry()->has($workloadId) ?? false;
            $metrics = $this->workloadPlacementMetrics[$workloadId] ?? null;
            $decision = $this->jobRouter()->decide(
                workloadId: $workloadId,
                params: $params,
                localProfile: $localProfile,
                hasLocalRunner: $hasLocalRunner,
                videoPolicy: $this->videoPolicy,
                mlPolicy: $this->mlPolicy,
                buildPolicy: $this->buildPolicy,
                explicitTargetPeer: $explicitTargetPeer,
                localBaseline: $metrics['local'] ?? null,
                remoteCandidates: $metrics['candidates'] ?? [],
            );
            $this->lastVerdicts[$workloadId] = $decision['verdict'];

            return $decision;
        });
    }

    /**
     * Submit a job through policy enforcement and placement-aware routing.
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function submitJob(
        string $workloadId,
        array $params = [],
        ?string $jobId = null,
        ?int $timeoutSeconds = null,
        ?int $heartbeatTimeoutSeconds = null,
        string $submittedByPeer = 'local-ipc',
        ?string $initialLog = null,
        ?string $provenance = null,
        ?string $targetPeer = null,
    ): array {
        if ($this->jobManager === null) {
            throw new RuntimeException('No job manager configured.');
        }

        $isInboundRemote = $submittedByPeer !== 'local-ipc' && $submittedByPeer !== 'mcp-stdio';
        if ($isInboundRemote && $this->isDomainWorkload($workloadId)) {
            $inboundGate = $this->jobRouter()->isRemoteAllowedForWorkload(
                $workloadId,
                $this->videoPolicy,
                $this->mlPolicy,
                $this->buildPolicy,
            );
            if (!$inboundGate['allowed']) {
                throw new RuntimeException($inboundGate['reason']);
            }
        }

        if (!$isInboundRemote) {
            if ($targetPeer !== null && $targetPeer !== '' && $targetPeer !== $this->identity->peerId && $this->isDomainWorkload($workloadId)) {
                $outboundGate = $this->jobRouter()->isRemoteAllowedForWorkload(
                    $workloadId,
                    $this->videoPolicy,
                    $this->mlPolicy,
                    $this->buildPolicy,
                );
                if (!$outboundGate['allowed']) {
                    throw new RuntimeException($outboundGate['reason']);
                }
            } elseif (($targetPeer === null || $targetPeer === '') && $this->jobDispatcher !== null) {
                $localProfile = $this->resolveLocalProfileSync();

                if ($workloadId === 'video.chunk_plan' && (!isset($params['peer_ids']) || !is_array($params['peer_ids']) || $params['peer_ids'] === [])) {
                    $resolvedPeers = $this->jobRouter()->resolveChunkPlanPeers($localProfile, $this->videoPolicy, $params);
                    if (count($resolvedPeers) > 1) {
                        $params['peer_ids'] = $resolvedPeers;
                    }
                }

                $hasLocalRunner = $this->jobDispatcher->registry()->has($workloadId);
                $metrics = $this->workloadPlacementMetrics[$workloadId] ?? null;
                $decision = $this->jobRouter()->decide(
                    workloadId: $workloadId,
                    params: $params,
                    localProfile: $localProfile,
                    hasLocalRunner: $hasLocalRunner,
                    videoPolicy: $this->videoPolicy,
                    mlPolicy: $this->mlPolicy,
                    buildPolicy: $this->buildPolicy,
                    explicitTargetPeer: null,
                    localBaseline: $metrics['local'] ?? null,
                    remoteCandidates: $metrics['candidates'] ?? [],
                );
                $this->lastVerdicts[$workloadId] = $decision['verdict'];

                if ($decision['target'] === 'remote' && $decision['target_peer_id'] !== null) {
                    $targetPeer = $decision['target_peer_id'];
                    if ($initialLog === null || $initialLog === '') {
                        $initialLog = "Placement routed {$workloadId} to remote peer {$targetPeer}: {$decision['reason']}";
                    }
                }
            }
        }

        return $this->jobManager->submit(
            workloadId: $workloadId,
            params: $params,
            jobId: $jobId,
            timeoutSeconds: $timeoutSeconds,
            heartbeatTimeoutSeconds: $heartbeatTimeoutSeconds,
            submittedByPeer: $submittedByPeer,
            initialLog: $initialLog,
            provenance: $provenance,
            targetPeer: $targetPeer,
        );
    }

    private function ensureJobDispatcherForRunners(): JobDispatcher
    {
        if ($this->jobDispatcher !== null) {
            return $this->jobDispatcher;
        }
        $jobs = $this->jobManager ?? new JobManager();
        $dispatcher = new JobDispatcher(
            jobs: $jobs,
            registry: new RunnerRegistry(),
            loop: $this->loop,
            localPeerId: $this->identity->peerId,
        );
        $this->configureJobDispatcher($dispatcher);

        return $dispatcher;
    }

    private function resolveLocalProfileSync(): NodeCapabilityProfile
    {
        $resolved = null;
        $this->localCapabilityProfile()->then(static function (NodeCapabilityProfile $p) use (&$resolved): void {
            $resolved = $p;
        });
        if ($resolved instanceof NodeCapabilityProfile) {
            return $resolved;
        }

        return new NodeCapabilityProfile(
            peerId: $this->identity->peerId,
            label: 'local',
            osEnv: $this->osEnv,
            devices: [],
            features: array_values($this->localFeatures),
            offeredScopes: array_values($this->policy->enabledScopes),
            healthy: !$this->stopped && !$this->policy->isEmergencyStopped(),
            isLocal: true,
            estimatedRttMs: 0.0,
            provenance: $this->provenance,
            hostDomain: $this->hostDomain,
        );
    }

    private function isDomainWorkload(string $workloadId): bool
    {
        return str_starts_with($workloadId, 'video.')
            || str_starts_with($workloadId, 'ml.')
            || str_starts_with($workloadId, 'build.');
    }

    /**
     * Attach a JobDispatcher, ensure its JobManager is wired, and register `job.workloads`
     * over local IPC and R3 network ops (scope: Observe).
     */
    public function configureJobDispatcher(JobDispatcher $dispatcher): void
    {
        $this->jobDispatcher = $dispatcher;
        if ($this->jobManager !== $dispatcher->jobManager()) {
            $this->configureJobManager($dispatcher->jobManager());
        }
        if ($this->jobWorkloadsOpRegistered) {
            return;
        }

        $handler = fn (): Frame => new Frame([
            'ok' => true,
            'workloads' => $this->jobDispatcher?->registeredWorkloads() ?? [],
            'running' => $this->jobDispatcher?->isRunning() ?? false,
        ]);

        $this->registerIpcOp('job.workloads', $handler);
        $this->registerNetworkOp('job.workloads', CapabilityScope::Observe, $handler);
        $this->jobWorkloadsOpRegistered = true;
    }

    /**
     * Attach a JobManager and register opt-in local IPC and scoped R3 network ops:
     *   - job.submit (Compute)
     *   - job.status (Observe)
     *   - job.logs (Observe)
     *   - job.cancel (Control)
     *   - job.artifacts (Observe)
     */
    public function configureJobManager(JobManager $jobManager): void
    {
        $this->jobManager = $jobManager;
        if ($this->jobOpsRegistered) {
            return;
        }

        $this->registerIpcOp('job.submit', fn (Frame $frame): Frame => $this->handleJobSubmit($frame, 'local-ipc'));
        $this->registerIpcOp('job.status', fn (Frame $frame): Frame => $this->handleJobStatus($frame));
        $this->registerIpcOp('job.logs', fn (Frame $frame): Frame => $this->handleJobLogs($frame));
        $this->registerIpcOp('job.cancel', fn (Frame $frame): Frame => $this->handleJobCancel($frame));
        $this->registerIpcOp('job.artifacts', fn (Frame $frame): Frame => $this->handleJobArtifacts($frame));

        $this->registerNetworkOp('job.submit', CapabilityScope::Compute, fn (Frame $frame, string $peerId): Frame => $this->handleJobSubmit($frame, $peerId));
        $this->registerNetworkOp('job.status', CapabilityScope::Observe, fn (Frame $frame): Frame => $this->handleJobStatus($frame));
        $this->registerNetworkOp('job.logs', CapabilityScope::Observe, fn (Frame $frame): Frame => $this->handleJobLogs($frame));
        $this->registerNetworkOp('job.cancel', CapabilityScope::Control, fn (Frame $frame): Frame => $this->handleJobCancel($frame));
        $this->registerNetworkOp('job.artifacts', CapabilityScope::Observe, fn (Frame $frame): Frame => $this->handleJobArtifacts($frame));

        $this->jobOpsRegistered = true;
    }

    private function handleJobSubmit(Frame $frame, string $submittedByPeer): Frame
    {
        if ($this->jobManager === null) {
            return new Frame(['error' => 'no job manager configured']);
        }
        $h = $frame->header;
        $workloadId = (string) ($h['workload_id'] ?? '');
        $params = isset($h['params']) && is_array($h['params']) ? $h['params'] : [];
        $jobId = isset($h['job_id']) && is_string($h['job_id']) && $h['job_id'] !== '' ? $h['job_id'] : null;
        $timeout = isset($h['timeout_seconds']) && is_int($h['timeout_seconds']) ? $h['timeout_seconds'] : null;
        $hbTimeout = isset($h['heartbeat_timeout_seconds']) && is_int($h['heartbeat_timeout_seconds']) ? $h['heartbeat_timeout_seconds'] : null;
        $initialLog = isset($h['initial_log']) && is_string($h['initial_log']) ? $h['initial_log'] : null;
        $prov = isset($h['provenance']) && is_string($h['provenance']) ? $h['provenance'] : null;
        $targetPeer = isset($h['target_peer']) && is_string($h['target_peer']) && $h['target_peer'] !== '' ? $h['target_peer'] : null;

        try {
            $job = $this->submitJob(
                workloadId: $workloadId,
                params: $params,
                jobId: $jobId,
                timeoutSeconds: $timeout,
                heartbeatTimeoutSeconds: $hbTimeout,
                submittedByPeer: $submittedByPeer,
                initialLog: $initialLog,
                provenance: $prov,
                targetPeer: $targetPeer,
            );
        } catch (Throwable $e) {
            return new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())]);
        }

        return new Frame(['ok' => true, 'job' => $job]);
    }

    private function handleJobStatus(Frame $frame): Frame
    {
        if ($this->jobManager === null) {
            return new Frame(['error' => 'no job manager configured']);
        }
        $h = $frame->header;
        if (isset($h['job_id']) && is_string($h['job_id']) && $h['job_id'] !== '') {
            $job = $this->jobManager->status($h['job_id']);
            if ($job === null) {
                return new Frame(['error' => 'job not found']);
            }

            return new Frame(['ok' => true, 'job' => $job]);
        }

        $state = isset($h['state']) && is_string($h['state']) && $h['state'] !== '' ? $h['state'] : null;
        $limit = isset($h['limit']) && is_int($h['limit']) ? $h['limit'] : 100;
        $jobs = $this->jobManager->list($state, $limit);

        return new Frame(['ok' => true, 'jobs' => $jobs, 'count' => count($jobs)]);
    }

    private function handleJobLogs(Frame $frame): Frame
    {
        if ($this->jobManager === null) {
            return new Frame(['error' => 'no job manager configured']);
        }
        $h = $frame->header;
        $jobId = (string) ($h['job_id'] ?? '');
        $limit = isset($h['limit']) && is_int($h['limit']) ? $h['limit'] : JobManager::DEFAULT_MAX_LOG_LINES;
        $offset = isset($h['offset']) && is_int($h['offset']) ? $h['offset'] : 0;

        return new Frame($this->jobManager->logs($jobId, $limit, $offset));
    }

    private function handleJobCancel(Frame $frame): Frame
    {
        if ($this->jobManager === null) {
            return new Frame(['error' => 'no job manager configured']);
        }
        $h = $frame->header;
        $jobId = (string) ($h['job_id'] ?? '');
        $reason = isset($h['reason']) && is_string($h['reason']) ? $h['reason'] : 'canceled';

        return new Frame(['ok' => true, 'job' => $this->jobManager->cancel($jobId, $reason)]);
    }

    private function handleJobArtifacts(Frame $frame): Frame
    {
        if ($this->jobManager === null) {
            return new Frame(['error' => 'no job manager configured']);
        }
        $h = $frame->header;
        $jobId = (string) ($h['job_id'] ?? '');

        return new Frame($this->jobManager->artifacts($jobId));
    }

    public function ramPoolDescriptor(): ?RamPoolDescriptor
    {
        return $this->ramPool?->descriptor();
    }

    public function startRamNetworkListener(string $uri = '127.0.0.1:0'): string
    {
        if ($this->ramSlab === null) {
            throw new RuntimeException('No LocalRamSlab is attached to this node.');
        }
        if (!$this->policy->networkEnabled) {
            throw new RuntimeException('Cannot start RAM pool listener: SharePolicy disables network sharing.');
        }
        $server = new RamServer($this->ramSlab, $this->policy, $this->trustStore);
        $address = $server->listen($this->identity, $uri, $this->loop);
        $this->ramServer = $server;

        return $address;
    }

    public function startRamNbdBridge(string $regionId, string $uri = '127.0.0.1:0', string $exportName = 'rigmesh-ram0'): string
    {
        if ($this->ramPool === null) {
            throw new RuntimeException('No VirtualRamPool is attached to this node.');
        }
        $server = new NbdBlockServer($this->ramPool, $regionId, $exportName, $this->loop);
        $address = $server->listen($uri);
        $this->ramNbdServer = $server;

        return $address;
    }

    public function startRamIscsiBridge(
        string $regionId,
        string $uri = '127.0.0.1:0',
        string $targetIqn = 'iqn.2026-12.com.valgorithms:rigmesh-ram0',
    ): string {
        if ($this->ramPool === null) {
            throw new RuntimeException('No VirtualRamPool is attached to this node.');
        }
        $server = new IscsiBlockServer($this->ramPool, $regionId, $targetIqn, $this->loop);
        $address = $server->listen($uri);
        $this->ramIscsiServer = $server;

        return $address;
    }

    /**
     * @return array<string, mixed>
     */
    public function checkForUpdates(): array
    {
        if ($this->updater === null) {
            return [
                'schema' => 'rigmesh.update.report.v1',
                'updates_available' => 0,
                'repositories' => [],
                'message' => 'No AutoUpdater is configured on this node.',
                'provenance' => $this->provenance->value,
            ];
        }

        return $this->updater->checkMany($this->componentVersions);
    }

    /**
     * Download, SHA-256 verify, and atomically apply a GitHub Release update with rollback on health-check failure.
     *
     * @param (callable(string): bool)|null $healthCheck
     * @return array<string, mixed>
     */
    public function applyUpdate(
        string $repository,
        string $targetPath,
        ?string $assetPattern = null,
        ?callable $healthCheck = null,
        ?string $stagingDir = null,
    ): array {
        if ($this->updater === null) {
            throw new RuntimeException('No AutoUpdater is configured on this node.');
        }

        $currentVersion = $this->componentVersions[$repository] ?? '0.0.0';
        $check = $this->updater->check($repository, $currentVersion, $assetPattern);
        if (!$check->updateAvailable || $check->release === null) {
            return [
                'applied' => false,
                'rolled_back' => false,
                'status' => $check->status,
                'repository' => $repository,
                'current_version' => $check->currentVersion,
                'latest_version' => $check->latestVersion,
                'message' => $check->message,
            ];
        }

        $createdStaging = false;
        $staging = $stagingDir;
        if ($staging === null || $staging === '') {
            $staging = dirname($targetPath) . DIRECTORY_SEPARATOR . '.rigmesh-staging-' . bin2hex(random_bytes(4));
            $createdStaging = true;
        }

        try {
            $verifiedPath = $this->updater->downloadAndVerify($check->release, $staging);
            $checkFn = $healthCheck ?? static fn (string $path): bool => is_file($path) && (int) filesize($path) > 0;
            $result = $this->updater->applyAtomically($verifiedPath, $targetPath, $checkFn);
        } finally {
            if ($createdStaging && is_dir($staging)) {
                @rmdir($staging);
            }
        }

        return [
            'applied' => $result['applied'],
            'rolled_back' => $result['rolled_back'],
            'backup_path' => $result['backup_path'],
            'error' => $result['error'],
            'repository' => $repository,
            'tag_name' => $check->release->tagName,
            'version' => $check->release->version,
        ];
    }

    /**
     * @param list<CapabilityScope> $requestedScopes
     * @param list<string> $allowedApplications
     */
    public function issueGuestInvite(
        PeerTrustTier $trustTier = PeerTrustTier::TimeBoxedGuest,
        array $requestedScopes = [CapabilityScope::StreamView, CapabilityScope::InputGamepad],
        array $allowedApplications = [],
        int $ttlSeconds = 3_600,
        int $idleTimeoutSeconds = 900,
        int $maxBitrateKbps = 25_000,
        bool $wanAllowed = false,
        ?int $nowUnix = null,
    ): GuestSessionGrant {
        if (!$this->policy->allowGuestSharing) {
            throw new RuntimeException('Guest sharing is disabled by SharePolicy.');
        }
        if ($wanAllowed && !$this->policy->wanEnabled) {
            throw new RuntimeException('Cannot issue WAN guest invite: SharePolicy disables WAN sharing.');
        }

        return $this->guestSessions->issueInvite(
            trustTier: $trustTier,
            requestedScopes: $requestedScopes,
            allowedApplications: $allowedApplications,
            ttlSeconds: $ttlSeconds,
            idleTimeoutSeconds: $idleTimeoutSeconds,
            maxBitrateKbps: min($maxBitrateKbps, $this->policy->maxWanBitrateKbps),
            wanAllowed: $wanAllowed,
            nowUnix: $nowUnix,
        );
    }

    public function redeemGuestInvite(
        string $inviteCode,
        string $guestPublicKey,
        string $guestLabel,
        ?int $nowUnix = null,
    ): GuestSessionDescriptor {
        if (!$this->policy->allowGuestSharing) {
            throw new RuntimeException('Guest sharing is disabled by SharePolicy.');
        }
        if (count($this->guestSessions->activeSessions($nowUnix)) >= $this->policy->maxConcurrentGuests) {
            throw new RuntimeException('Maximum concurrent guest limit reached.');
        }

        return $this->guestSessions->redeemInvite($inviteCode, $guestPublicKey, $guestLabel, $this->trustStore, $nowUnix);
    }

    public function kickGuestSession(string $sessionId): bool
    {
        return $this->guestSessions->kickSession($sessionId, $this->trustStore);
    }

    public function kickAllGuests(): int
    {
        return $this->guestSessions->kickAllGuests($this->trustStore);
    }

    /**
     * @param callable(Frame, string): (Frame|PromiseInterface<Frame>) $workloadHandler
     * @param (callable(string, string): void)|null $datagramHandler
     */
    public function startUdpNetworkListener(
        callable $workloadHandler,
        string $uri = '127.0.0.1:0',
        ?callable $datagramHandler = null,
        bool $enableStunResponder = false,
        CapabilityScope $requiredScope = CapabilityScope::Compute,
    ): string {
        if (!$this->policy->networkEnabled || !$this->policy->wanEnabled) {
            throw new RuntimeException('Cannot start UDP listener: SharePolicy disables WAN/network sharing.');
        }

        $guarded = fn (Frame $frame, string $remotePeerId): Frame|PromiseInterface =>
            $this->guardIncomingNetworkFrame($frame, $remotePeerId, $workloadHandler, NetworkScope::WanDirect, $requiredScope);

        $server = new UdpTransportServer(
            identity: $this->identity,
            trustStore: $this->trustStore,
            handler: $guarded,
            loop: $this->loop,
            codec: null,
            datagramHandler: $datagramHandler,
            enableStunResponder: $enableStunResponder,
        );
        $addr = $server->listen($uri);
        $this->udpServer = $server;

        return $addr;
    }

    public function startBlindRelayServer(string $uri = '127.0.0.1:0'): string
    {
        if (!$this->policy->networkEnabled || !$this->policy->wanEnabled) {
            throw new RuntimeException('Cannot start blind relay server: SharePolicy disables WAN/network sharing.');
        }

        $relay = new BlindRelayServer($this->identity, $this->loop);
        $addr = $relay->listen($uri);
        $this->relayServer = $relay;

        return $addr;
    }

    /**
     * @param callable(Frame, string): (Frame|PromiseInterface<Frame>) $workloadHandler
     * @param list<IceCandidate> $candidates
     * @return PromiseInterface<void>
     */
    public function connectToBlindRelay(
        string $relayUri,
        callable $workloadHandler,
        array $candidates = [],
        CapabilityScope $requiredScope = CapabilityScope::Compute,
    ): PromiseInterface {
        if (!$this->policy->networkEnabled || !$this->policy->wanEnabled) {
            throw new RuntimeException('Cannot connect to blind relay: SharePolicy disables WAN/network sharing.');
        }

        $guarded = fn (Frame $frame, string $remotePeerId): Frame|PromiseInterface =>
            $this->guardIncomingNetworkFrame($frame, $remotePeerId, $workloadHandler, NetworkScope::WanRelayed, $requiredScope);

        $endpoint = new RelayPeerEndpoint($relayUri, $this->identity, $this->trustStore, $guarded, 5.0, $this->loop);
        $this->relayEndpoint = $endpoint;

        return $endpoint->connect($candidates);
    }

    public function addLocalFeature(string $feature): void
    {
        $norm = CapabilityRequirement::normalizeToken($feature);
        if ($norm === '') {
            return;
        }
        foreach ($this->localFeatures as $existing) {
            if (CapabilityRequirement::normalizeToken($existing) === $norm) {
                return;
            }
        }
        $this->localFeatures[] = $norm;
    }

    /**
     * @param list<string> $features
     */
    public function setLocalFeatures(array $features): void
    {
        $this->localFeatures = [];
        foreach ($features as $feature) {
            $this->addLocalFeature($feature);
        }
    }

    public function setHostDomain(?string $hostDomain): void
    {
        $this->hostDomain = HostDomain::normalize($hostDomain);
    }

    public function hostDomain(): ?string
    {
        return $this->hostDomain;
    }

    /**
     * Build a sanitized NodeCapabilityProfile representing this node's hardware and advertised features.
     *
     * @return PromiseInterface<NodeCapabilityProfile>
     */
    public function localCapabilityProfile(): PromiseInterface
    {
        return $this->hardware->discoverAll()->then(fn (array $devices): NodeCapabilityProfile => new NodeCapabilityProfile(
            peerId: $this->identity->peerId,
            label: 'local',
            osEnv: $this->osEnv,
            devices: $devices,
            features: array_values($this->localFeatures),
            offeredScopes: array_values($this->policy->enabledScopes),
            healthy: !$this->stopped && !$this->policy->isEmergencyStopped(),
            isLocal: true,
            estimatedRttMs: 0.0,
            provenance: $this->provenance,
            hostDomain: $this->hostDomain,
        ));
    }

    /**
     * Delegate a capability-constrained workload locally when capable or across ranked capable
     * trusted peers with deterministic multi-peer runtime failover.
     *
     * @param (callable(string): string)|null $localRunner
     * @return PromiseInterface<array<string, mixed>>
     */
    public function delegateWorkload(
        WorkloadSpec $spec,
        string $payload,
        ?callable $localRunner = null,
        ?CapabilityRequirement $requirement = null,
        ?NodeCapabilityProfile $localProfileOverride = null,
        bool $preferHigherCapabilityScore = false,
        ?float $nowSeconds = null,
    ): PromiseInterface {
        $now = $nowSeconds ?? microtime(true);
        $req = $requirement ?? $spec->capabilityRequirement ?? new CapabilityRequirement();
        $effectiveSpec = $spec->capabilityRequirement === $req
            ? $spec
            : new WorkloadSpec(
                id: $spec->id,
                version: $spec->version,
                inputCodec: $spec->inputCodec,
                outputCodec: $spec->outputCodec,
                maxP95Ms: $spec->maxP95Ms,
                maxMissRate: $spec->maxMissRate,
                stateful: $spec->stateful,
                requiresLocalFallback: $spec->requiresLocalFallback,
                accuracyTolerance: $spec->accuracyTolerance,
                capabilityRequirement: $req,
            );

        $localPromise = $localProfileOverride !== null
            ? resolve($localProfileOverride)
            : $this->localCapabilityProfile();

        return $localPromise->then(function (NodeCapabilityProfile $localProfile) use (
            $effectiveSpec,
            $payload,
            $localRunner,
            $req,
            $preferHigherCapabilityScore,
            $now
        ): PromiseInterface {
            $excluded = $this->peerDirectory->excludedPeerIds($now);
            $trustedRemotes = [];
            foreach ($this->peerDirectory->profiles() as $profile) {
                if (!$this->trustStore->isTrusted($profile->peerId)) {
                    $excluded[] = $profile->peerId;
                }
                $trustedRemotes[] = $profile;
            }
            $excluded = array_values(array_unique($excluded));

            $plan = $this->delegationPlanner->plan(
                spec: $effectiveSpec,
                localProfile: $localProfile,
                remoteProfiles: $trustedRemotes,
                excludedPeerIds: $excluded,
                localFailedAtRuntime: false,
                requiredScope: CapabilityScope::Compute,
                preferHigherCapabilityScore: $preferHigherCapabilityScore,
            );

            $attempts = [];
            $localFailed = false;
            $activePlan = $plan;

            $invokeLocal = static function () use ($localRunner, $payload): PromiseInterface {
                if ($localRunner === null) {
                    return reject(new RuntimeException('no local runner configured'));
                }
                try {
                    $raw = $localRunner($payload);
                } catch (Throwable $e) {
                    return reject($e);
                }
                $promise = $raw instanceof PromiseInterface ? $raw : resolve($raw);

                return $promise->then(static function (mixed $val): string {
                    if ($val instanceof Frame) {
                        if (isset($val->header['error']) || ($val->header['ok'] ?? true) === false) {
                            throw new RuntimeException((string) ($val->header['error'] ?? 'local worker returned error frame'));
                        }

                        return $val->payload;
                    }

                    return (string) $val;
                });
            };

            $runRemoteChain = function (\Valgorithms\Rigmesh\Placement\DelegationPlan $activePlan, bool $localFailed) use (
                &$attempts,
                $effectiveSpec,
                $req,
                $payload,
                $localRunner,
                $invokeLocal,
                $localProfile,
                $plan,
                $now
            ): PromiseInterface {
                $targets = $activePlan->rankedPeerIds;
                $tryNext = function (int $idx) use (
                    &$tryNext,
                    &$attempts,
                    $targets,
                    $effectiveSpec,
                    $req,
                    $payload,
                    $localRunner,
                    $invokeLocal,
                    $localProfile,
                    $plan,
                    $activePlan,
                    $localFailed,
                    $now
                ): PromiseInterface {
                    if ($idx >= count($targets)) {
                        $buildFailure = static fn (): array => [
                            'ok' => false,
                            'result' => '',
                            'executed_on' => 'none',
                            'executed_peer_id' => null,
                            'delegated_due_to_local_incapability' => !$plan->localEvaluation->capable,
                            'local_failed_at_runtime' => $localFailed,
                            'degraded_local_fallback' => false,
                            'error' => PrivacySanitizer::sanitizeString(
                                $targets === [] ? $activePlan->reason : 'All capable remote peers failed during execution.'
                            ),
                            'attempts' => $attempts,
                            'plan' => $activePlan->toArray(),
                        ];

                        if ($req->allowDegradedLocalFallback && $localRunner !== null && !$localFailed) {
                            return $invokeLocal()->then(
                                static function (string $out) use (&$attempts, $localProfile, $plan, $activePlan): array {
                                    $attempts[] = [
                                        'peer_id' => $localProfile->peerId,
                                        'target' => 'degraded-local-fallback',
                                        'ok' => true,
                                    ];

                                    return [
                                        'ok' => true,
                                        'result' => $out,
                                        'executed_on' => 'degraded-local-fallback',
                                        'executed_peer_id' => $localProfile->peerId,
                                        'delegated_due_to_local_incapability' => !$plan->localEvaluation->capable,
                                        'local_failed_at_runtime' => false,
                                        'degraded_local_fallback' => true,
                                        'attempts' => $attempts,
                                        'plan' => $activePlan->toArray(),
                                    ];
                                },
                                static function (Throwable $e) use (&$attempts, $localProfile, $buildFailure): array {
                                    $attempts[] = [
                                        'peer_id' => $localProfile->peerId,
                                        'target' => 'degraded-local-fallback',
                                        'ok' => false,
                                        'error' => PrivacySanitizer::sanitizeString($e->getMessage()),
                                    ];

                                    return $buildFailure();
                                },
                            );
                        }

                        return resolve($buildFailure());
                    }

                    $peerId = $targets[$idx];
                    if (!$this->trustStore->isTrusted($peerId)) {
                        $attempts[] = [
                            'peer_id' => $peerId,
                            'target' => 'remote',
                            'ok' => false,
                            'error' => 'peer untrusted or revoked',
                        ];

                        return $tryNext($idx + 1);
                    }

                    $transport = $this->peerDirectory->transportFor($peerId);
                    if ($transport === null) {
                        $attempts[] = [
                            'peer_id' => $peerId,
                            'target' => 'remote',
                            'ok' => false,
                            'error' => 'missing peer transport',
                        ];

                        return $tryNext($idx + 1);
                    }

                    $header = [
                        'op' => 'run',
                        'workload_id' => $effectiveSpec->id,
                    ];
                    if (!$req->isEmpty()) {
                        $header['capability_requirement'] = $req->toArray();
                    }

                    return $transport->sendFrame(new Frame($header, $payload))->then(
                        function (Frame $reply) use (
                            &$attempts,
                            $tryNext,
                            $idx,
                            $peerId,
                            $plan,
                            $activePlan,
                            $localFailed,
                            $now
                        ): PromiseInterface {
                            if (isset($reply->header['error'])) {
                                $err = PrivacySanitizer::sanitizeString((string) $reply->header['error']);
                                $attempts[] = [
                                    'peer_id' => $peerId,
                                    'target' => 'remote',
                                    'ok' => false,
                                    'error' => $err,
                                ];
                                $this->peerDirectory->markPeerFailure($peerId, 30.0, $now);

                                return $tryNext($idx + 1);
                            }

                            $this->peerDirectory->clearPeerCooldown($peerId);
                            $attempts[] = [
                                'peer_id' => $peerId,
                                'target' => 'remote',
                                'ok' => true,
                            ];

                            return resolve([
                                'ok' => true,
                                'result' => $reply->payload,
                                'executed_on' => 'remote',
                                'executed_peer_id' => $peerId,
                                'delegated_due_to_local_incapability' => $plan->delegatedDueToLocalIncapability,
                                'local_failed_at_runtime' => $localFailed,
                                'degraded_local_fallback' => false,
                                'attempts' => $attempts,
                                'plan' => $activePlan->toArray(),
                            ]);
                        },
                        function (Throwable $e) use (&$attempts, $tryNext, $idx, $peerId, $now): PromiseInterface {
                            $attempts[] = [
                                'peer_id' => $peerId,
                                'target' => 'remote',
                                'ok' => false,
                                'error' => PrivacySanitizer::sanitizeString($e->getMessage()),
                            ];
                            $this->peerDirectory->markPeerFailure($peerId, 30.0, $now);

                            return $tryNext($idx + 1);
                        }
                    );
                };

                return $tryNext(0);
            };

            if ($plan->executeLocally && !$plan->degradedLocalFallback && $localRunner !== null) {
                return $invokeLocal()->then(
                    static function (string $out) use (&$attempts, $localProfile, $plan): array {
                        $attempts[] = [
                            'peer_id' => $localProfile->peerId,
                            'target' => 'local',
                            'ok' => true,
                        ];

                        return [
                            'ok' => true,
                            'result' => $out,
                            'executed_on' => 'local',
                            'executed_peer_id' => $localProfile->peerId,
                            'delegated_due_to_local_incapability' => false,
                            'local_failed_at_runtime' => false,
                            'degraded_local_fallback' => false,
                            'attempts' => $attempts,
                            'plan' => $plan->toArray(),
                        ];
                    },
                    function (Throwable $e) use (
                        &$attempts,
                        $localProfile,
                        $effectiveSpec,
                        $trustedRemotes,
                        $excluded,
                        $preferHigherCapabilityScore,
                        $runRemoteChain
                    ): PromiseInterface {
                        $attempts[] = [
                            'peer_id' => $localProfile->peerId,
                            'target' => 'local',
                            'ok' => false,
                            'error' => PrivacySanitizer::sanitizeString($e->getMessage()),
                        ];
                        $fallbackPlan = $this->delegationPlanner->plan(
                            spec: $effectiveSpec,
                            localProfile: $localProfile,
                            remoteProfiles: $trustedRemotes,
                            excludedPeerIds: $excluded,
                            localFailedAtRuntime: true,
                            requiredScope: CapabilityScope::Compute,
                            preferHigherCapabilityScore: $preferHigherCapabilityScore,
                        );

                        return $runRemoteChain($fallbackPlan, true);
                    },
                );
            }

            return $runRemoteChain($plan, false);
        });
    }

    /**
     * @param callable(Frame, string): (Frame|PromiseInterface<Frame>) $workloadHandler
     * @return Frame|PromiseInterface<Frame>
     */
    private function guardIncomingNetworkFrame(
        Frame $frame,
        string $remotePeerId,
        callable $workloadHandler,
        NetworkScope $networkScope,
        CapabilityScope $requiredScope,
    ): Frame|PromiseInterface {
        $op = (string) ($frame->header['op'] ?? '');
        $peer = $this->trustStore->get($remotePeerId);
        if ($peer === null) {
            $this->emitAudit('network', $op, $remotePeerId, false, 'untrusted peer', ['network_scope' => $networkScope->value]);

            return new Frame(['error' => 'untrusted peer']);
        }

        if (str_starts_with($op, 'audio_') && $this->audioServer !== null) {
            $reply = $this->audioServer->handleFrame($frame, $remotePeerId, $networkScope);
            $allowed = !isset($reply->header['error']);
            $reason = $allowed ? 'audio_server_authorized' : PrivacySanitizer::sanitizeString((string) $reply->header['error']);
            $this->emitAudit('network', $op, $remotePeerId, $allowed, $reason, ['network_scope' => $networkScope->value]);

            return $reply;
        }

        if (in_array($op, ['capabilities', 'pool_status', 'ping', 'metrics'], true)) {
            $effectiveScope = CapabilityScope::Observe;
        } elseif (isset($this->networkOps[$op])) {
            $spec = $this->networkOps[$op]['scope'];
            try {
                $effectiveScope = $spec instanceof CapabilityScope ? $spec : $spec($frame);
            } catch (Throwable $e) {
                $err = PrivacySanitizer::sanitizeString($e->getMessage());
                $this->emitAudit('network', $op, $remotePeerId, false, $err, ['network_scope' => $networkScope->value]);

                return new Frame(['error' => $err]);
            }
            if (!$effectiveScope instanceof CapabilityScope) {
                $this->emitAudit('network', $op, $remotePeerId, false, 'invalid scope resolver', ['network_scope' => $networkScope->value]);

                return new Frame(['error' => 'invalid scope resolver']);
            }
        } else {
            $effectiveScope = $requiredScope;
        }
        $context = [
            'network_scope' => $networkScope,
            'active_guest_count' => count($this->guestSessions->activeSessions()),
        ];
        if (isset($frame->header['workload_id'])) {
            $context['workload_id'] = (string) $frame->header['workload_id'];
        }
        if (isset($frame->header['application_id'])) {
            $context['application_id'] = (string) $frame->header['application_id'];
        }
        $decision = $this->policy->authorize($peer, $effectiveScope, $context);
        if (!$decision->allowed) {
            $this->emitAudit('network', $op, $remotePeerId, false, $decision->reason, [
                'scope' => $effectiveScope->value,
                'network_scope' => $networkScope->value,
            ]);

            return new Frame(['error' => $decision->reason]);
        }

        $quotaClamp = [];
        if (
            $this->guestQuotaChecker !== null
            && ($peer->trustTier !== PeerTrustTier::OwnerDevice || $effectiveScope === CapabilityScope::Control)
        ) {
            $quotaResult = $this->checkGuestQuota($remotePeerId, $op, $effectiveScope->value, [
                'trust_tier' => $peer->trustTier->value,
                'network_scope' => $networkScope->value,
                'active_guest_count' => $context['active_guest_count'],
                ...array_intersect_key($context, ['workload_id' => true, 'application_id' => true]),
            ]);
            if (!$quotaResult['allowed']) {
                $this->emitAudit('network', $op, $remotePeerId, false, $quotaResult['reason'], [
                    'scope' => $effectiveScope->value,
                    'network_scope' => $networkScope->value,
                    'quota_denied' => true,
                ]);
                $errHeader = [
                    'error' => $quotaResult['reason'],
                    'quota_denied' => true,
                ];
                if ($quotaResult['clamp'] !== []) {
                    $errHeader['quota_clamp'] = $quotaResult['clamp'];
                }

                return new Frame($errHeader);
            }
            $quotaClamp = $quotaResult['clamp'];
        }

        $this->emitAudit('network', $op, $remotePeerId, true, $decision->reason, [
            'scope' => $effectiveScope->value,
            'network_scope' => $networkScope->value,
            ...($quotaClamp !== [] ? ['quota_clamp' => $quotaClamp] : []),
        ]);

        if (isset($this->networkOps[$op])) {
            try {
                return ($this->networkOps[$op]['handler'])($frame, $remotePeerId);
            } catch (Throwable $e) {
                return new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())]);
            }
        }

        if ($op === 'capabilities') {
            return $this->localCapabilityProfile()->then(
                fn (NodeCapabilityProfile $profile): Frame => new Frame([
                    'ok' => true,
                    'profile' => $profile->toArray(),
                    'host_metrics' => $this->hostMetrics(),
                ])
            );
        }

        if ($op === 'metrics') {
            return new Frame(['ok' => true, ...$this->hostMetrics()]);
        }

        if ($op === 'run' && isset($frame->header['capability_requirement']) && is_array($frame->header['capability_requirement'])) {
            $req = CapabilityRequirement::fromArray($frame->header['capability_requirement']);
            if (!$req->isEmpty()) {
                return $this->localCapabilityProfile()->then(
                    function (NodeCapabilityProfile $profile) use ($req, $workloadHandler, $frame, $remotePeerId): Frame|PromiseInterface {
                        $match = $this->capabilityMatcher->evaluate($profile, $req, CapabilityScope::Compute);
                        if (!$match->capable) {
                            return new Frame([
                                'error' => 'capability_unsupported',
                                'missing_requirements' => $match->missingRequirements,
                            ]);
                        }

                        return $workloadHandler($frame, $remotePeerId);
                    }
                );
            }
        }

        return $workloadHandler($frame, $remotePeerId);
    }

    public function startPeripheralNetworkListener(string $uri = '127.0.0.1:0'): string
    {
        if ($this->peripheralServer === null) {
            throw new RuntimeException('No PeripheralServer is attached to this node.');
        }

        return $this->peripheralServer->listenTcp($this->identity, $uri, $this->loop);
    }

    public function startPeripheralUdpListener(string $uri = '127.0.0.1:0', bool $enableStunResponder = false): string
    {
        if ($this->peripheralServer === null) {
            throw new RuntimeException('No PeripheralServer is attached to this node.');
        }

        return $this->peripheralServer->listenUdp($this->identity, $uri, $this->loop, $enableStunResponder);
    }

    /**
     * @param list<IceCandidate> $candidates
     * @return PromiseInterface<void>
     */
    public function connectPeripheralToBlindRelay(string $relayUri, array $candidates = []): PromiseInterface
    {
        if ($this->peripheralServer === null) {
            throw new RuntimeException('No PeripheralServer is attached to this node.');
        }

        return $this->peripheralServer->connectRelay($relayUri, $this->identity, $candidates, $this->loop);
    }

    /**
     * @return array<string, mixed>
     */
    public function peripheralStatus(): array
    {
        return [
            'attached' => $this->peripheralServer !== null,
            'server' => $this->peripheralServer?->status(),
            'topology' => $this->focusRouter?->topologySummary(),
        ];
    }

    public function releaseAllPeripherals(): int
    {
        return $this->peripheralServer?->releaseAllPeers() ?? 0;
    }

    public function startStreamNetworkListener(string $uri = '127.0.0.1:0'): string
    {
        if ($this->streamServer === null) {
            throw new RuntimeException('No StreamServer is attached to this node.');
        }

        return $this->streamServer->listenTcp($this->identity, $uri, $this->loop);
    }

    public function startStreamUdpListener(string $uri = '127.0.0.1:0', bool $enableStunResponder = false): string
    {
        if ($this->streamServer === null) {
            throw new RuntimeException('No StreamServer is attached to this node.');
        }

        return $this->streamServer->listenUdp($this->identity, $uri, $this->loop, $enableStunResponder);
    }

    /**
     * @param list<IceCandidate> $candidates
     * @return PromiseInterface<void>
     */
    public function connectStreamToBlindRelay(string $relayUri, array $candidates = []): PromiseInterface
    {
        if ($this->streamServer === null) {
            throw new RuntimeException('No StreamServer is attached to this node.');
        }

        return $this->streamServer->connectRelay($relayUri, $this->identity, $candidates, $this->loop);
    }

    /**
     * @return array<string, mixed>
     */
    public function streamStatus(): array
    {
        return [
            'attached' => $this->streamServer !== null,
            'server' => $this->streamServer?->status(),
        ];
    }

    public function audioServer(): ?AudioServer
    {
        return $this->audioServer;
    }

    public function voiceRouter(): ProximityVoiceRouter
    {
        if ($this->voiceRouter === null) {
            $this->voiceRouter = new ProximityVoiceRouter();
        }
        if ($this->voiceRouterTickTimer === null && $this->voiceRouterServer === null && !$this->stopped) {
            $this->voiceRouterTickTimer = $this->loop->addPeriodicTimer(
                ProximityVoiceServer::TICK_INTERVAL_SECONDS,
                function (): void {
                    $this->voiceRouter?->tick();
                },
            );
        }

        return $this->voiceRouter;
    }

    public function startVoiceRouterServer(string $uri = '127.0.0.1:0'): string
    {
        $bare = str_starts_with($uri, 'tcp://') ? substr($uri, 6) : $uri;
        $isLoopback = str_starts_with($bare, '127.0.0.1:') || str_starts_with($bare, '[::1]:');
        if (!$isLoopback && !$this->policy->networkEnabled) {
            throw new RuntimeException('Cannot start non-loopback voice router listener: SharePolicy disables network sharing.');
        }
        if ($this->voiceRouterServer === null) {
            if ($this->voiceRouterTickTimer !== null) {
                $this->loop->cancelTimer($this->voiceRouterTickTimer);
                $this->voiceRouterTickTimer = null;
            }
            $this->voiceRouterServer = new ProximityVoiceServer($this->voiceRouter(), $this->loop);
        }

        return $this->voiceRouterServer->listen($uri);
    }

    private function handleLocalVoiceRouterIpc(string $op, Frame $req): Frame
    {
        $router = $this->voiceRouter();
        $h = $req->header;

        try {
            return match ($op) {
                'voice_router_roster' => (function () use ($router, $h): Frame {
                    $world = (string) ($h['world'] ?? '');
                    $members = is_array($h['members'] ?? null) ? array_values($h['members']) : [];
                    $matrix = is_array($h['matrix'] ?? null) ? array_values($h['matrix']) : [];
                    $gen = (int) ($h['gen'] ?? 0);
                    $res = $router->applyRoster($world, $members, $matrix, $gen);
                    if ($this->voiceRouterServer !== null) {
                        foreach ($res['revoked'] as $revokedUser) {
                            $this->voiceRouterServer->disconnectUser($world, $revokedUser);
                        }
                    }

                    return new Frame(['ok' => true, ...$res]);
                })(),
                'voice_router_grant' => (static function () use ($router, $h): Frame {
                    $res = $router->grantSession(
                        world: (string) ($h['world'] ?? ''),
                        ckey: (string) ($h['ckey'] ?? ''),
                        userId: (string) ($h['user_id'] ?? ''),
                        sessionToken: (string) ($h['session_token'] ?? ''),
                        ttlSeconds: (int) ($h['ttl_seconds'] ?? 300),
                    );

                    return new Frame(['ok' => true, ...$res]);
                })(),
                'voice_router_revoke' => (function () use ($router, $h): Frame {
                    $world = (string) ($h['world'] ?? '');
                    $userId = (string) ($h['user_id'] ?? '');
                    $revoked = $router->revokeMember($world, $userId);
                    $disconnected = $this->voiceRouterServer?->disconnectUser($world, $userId) ?? 0;

                    return new Frame([
                        'ok' => true,
                        'world' => $world,
                        'user_id' => $userId,
                        'revoked' => $revoked,
                        'disconnected' => $disconnected,
                    ]);
                })(),
                'voice_router_status' => new Frame([
                    ...$router->status(),
                    'listening' => $this->voiceRouterServer !== null && $this->voiceRouterServer->address() !== null,
                    'address' => $this->voiceRouterServer?->address(),
                ]),
                default => new Frame(['ok' => false, 'error' => "Unsupported voice router op '{$op}'."]),
            };
        } catch (Throwable $e) {
            return new Frame([
                'ok' => false,
                'error' => PrivacySanitizer::sanitizeString($e->getMessage()),
            ]);
        }
    }

    /**
     * @return array<string, mixed>
     */
    public function audioStatus(): array
    {
        return [
            'attached' => $this->audioServer !== null,
            'server' => $this->audioServer?->status(),
        ];
    }

    public function startAudioNetworkListener(string $uri = '127.0.0.1:0'): string
    {
        if ($this->audioServer === null) {
            throw new RuntimeException('No AudioServer is attached to this node.');
        }

        return $this->audioServer->listenTcp($this->identity, $uri, $this->loop);
    }

    public function startAudioUdpListener(string $uri = '127.0.0.1:0', bool $enableStunResponder = false): string
    {
        if ($this->audioServer === null) {
            throw new RuntimeException('No AudioServer is attached to this node.');
        }

        return $this->audioServer->listenUdp($this->identity, $uri, $this->loop, $enableStunResponder);
    }

    private function handleLocalAudioIpc(string $op, Frame $req): Frame
    {
        $server = $this->audioServer;
        if ($server === null) {
            return new Frame(['error' => 'no audio server configured']);
        }
        if ($this->policy->isEmergencyStopped()) {
            return new Frame(['error' => 'Emergency stop is active on this machine.']);
        }

        $driver = $server->driver;
        $mixer = $server->mixer;
        $h = $req->header;

        try {
            return match ($op) {
                'audio-devices' => new Frame([
                    'ok' => true,
                    'driver' => $driver->driverName(),
                    'provenance' => $driver->provenance()->value,
                    'devices' => array_map(
                        static fn (AudioDeviceDescriptor $d): array => $d->toArray(),
                        $driver->listDevices(),
                    ),
                ]),
                'audio-state' => new Frame([
                    'ok' => true,
                    'state' => $mixer->stateDescriptor(
                        devices: $driver->listDevices(),
                        recorderState: $this->resolveAudioRecorder($server)?->status() ?? ['active' => false],
                        networkStreams: array_values($this->localAudioStreams),
                        provenance: $driver->provenance(),
                        osEnv: $this->osEnv,
                    )->toArray(),
                ]),
                'audio-meters' => (static function () use ($server): Frame {
                    $liveMeters = $server->liveMeters();

                    return new Frame([
                        ...$liveMeters,
                        'ok' => true,
                        'meters' => $liveMeters,
                    ]);
                })(),
                'audio-engine-start' => new Frame([
                    'ok' => true,
                    'engine' => $server->startNativeEngine(),
                ]),
                'audio-engine-stop' => new Frame([
                    'ok' => true,
                    'engine' => $server->stopNativeEngine(),
                ]),
                'audio-auto-bind' => (function () use ($server, $driver, $mixer): Frame {
                    $devices = $driver->listDevices();
                    $updated = $mixer->autoBindHardwareDefaults($devices);
                    $sync = $server->syncNativeEngine();

                    return new Frame([
                        'ok' => true,
                        'updated' => $updated,
                        'engine' => $sync,
                        'state' => $mixer->stateDescriptor(
                            devices: $devices,
                            recorderState: $this->resolveAudioRecorder($server)?->status() ?? ['active' => false],
                            networkStreams: array_values($this->localAudioStreams),
                            provenance: $driver->provenance(),
                            osEnv: $this->osEnv,
                        )->toArray(),
                    ]);
                })(),
                'audio-strip-set' => (static function () use ($server, $mixer, $h): Frame {
                    $channelId = (string) ($h['channel_id'] ?? $h['strip_id'] ?? '');
                    if ($mixer->getStrip($channelId) === null) {
                        return new Frame(['error' => "Unknown strip '{$channelId}'."]);
                    }
                    $updates = is_array($h['updates'] ?? null) ? $h['updates'] : [];
                    $updated = $mixer->updateStrip($channelId, $updates);
                    $server->syncNativeEngine();

                    return new Frame(['ok' => true, 'strip' => $updated->toArray()]);
                })(),
                'audio-bus-set' => (static function () use ($server, $mixer, $h): Frame {
                    $busId = (string) ($h['bus_id'] ?? '');
                    if ($mixer->getBus($busId) === null) {
                        return new Frame(['error' => "Unknown bus '{$busId}'."]);
                    }
                    $updates = is_array($h['updates'] ?? null) ? $h['updates'] : [];
                    $updated = $mixer->updateBus($busId, $updates);
                    $server->syncNativeEngine();

                    return new Frame(['ok' => true, 'bus' => $updated->toArray()]);
                })(),
                'audio-route-set' => (static function () use ($server, $mixer, $h): Frame {
                    $route = $mixer->setRoute(
                        (string) ($h['strip_id'] ?? ''),
                        (string) ($h['bus_id'] ?? ''),
                        (bool) ($h['enabled'] ?? true),
                        (float) ($h['send_gain_db'] ?? 0.0),
                        (bool) ($h['pre_fader'] ?? false),
                    );
                    $server->syncNativeEngine();

                    return new Frame(['ok' => true, 'route' => $route->toArray()]);
                })(),
                'audio-mix-minus' => (static function () use ($server, $mixer, $h): Frame {
                    $busId = (string) ($h['bus_id'] ?? '');
                    $exclude = isset($h['exclude_strip_id']) && is_string($h['exclude_strip_id'])
                        ? $h['exclude_strip_id']
                        : null;
                    $mixer->applyMixMinus($busId, $exclude);
                    $server->syncNativeEngine();

                    return new Frame(['ok' => true, 'bus' => $mixer->getBus($busId)?->toArray()]);
                })(),
                'audio-channel-create' => (static function () use ($server, $mixer, $driver, $h): Frame {
                    $kind = strtolower((string) ($h['kind'] ?? 'strip'));
                    $config = is_array($h['config'] ?? null) ? $h['config'] : [];
                    if ($kind === 'bus') {
                        $bus = AudioBusState::fromArray($config);
                        if ($bus->busId === '') {
                            return new Frame(['error' => 'bus_id is required.']);
                        }
                        $mixer->addBus($bus);
                        $server->syncNativeEngine();

                        return new Frame(['ok' => true, 'kind' => 'bus', 'channel' => $bus->toArray()]);
                    }
                    if ($kind === 'virtual_device') {
                        $name = (string) ($config['name'] ?? '');
                        $direction = (string) ($config['direction'] ?? 'duplex');
                        $channels = (int) ($config['channels'] ?? 2);
                        $dev = $driver->createVirtualDevice($name, $direction, $channels);

                        return new Frame(['ok' => true, 'kind' => 'virtual_device', 'device' => $dev->toArray()]);
                    }
                    if (!isset($config['role'])) {
                        $config['role'] = AudioChannelRole::HardwareInput->value;
                    }
                    $strip = AudioStripState::fromArray($config);
                    if ($strip->channelId === '') {
                        return new Frame(['error' => 'channel_id is required.']);
                    }
                    $mixer->addStrip($strip);
                    $server->syncNativeEngine();

                    return new Frame(['ok' => true, 'kind' => 'strip', 'channel' => $strip->toArray()]);
                })(),
                'audio-channel-delete' => (static function () use ($server, $mixer, $h): Frame {
                    $kind = strtolower((string) ($h['kind'] ?? 'strip'));
                    $channelId = (string) ($h['channel_id'] ?? '');
                    $deleted = $kind === 'bus'
                        ? $mixer->removeBus($channelId)
                        : $mixer->removeStrip($channelId);
                    if ($deleted) {
                        $server->syncNativeEngine();
                    }

                    return new Frame(['ok' => true, 'kind' => $kind, 'channel_id' => $channelId, 'deleted' => $deleted]);
                })(),
                'audio-scene-list' => (function () use ($server, $mixer): Frame {
                    $scenes = $this->resolveAudioSceneManager($server);
                    $list = $scenes !== null
                        ? $scenes->listScenes()
                        : array_map(static fn (string $n): array => ['name' => $n, 'builtin' => true], AudioSceneManager::BUILTIN_SCENES);

                    return new Frame([
                        'ok' => true,
                        'active_scene' => $mixer->activeScene(),
                        'scenes' => $list,
                    ]);
                })(),
                'audio-scene-save' => (function () use ($server, $mixer, $h): Frame {
                    $scenes = $this->resolveAudioSceneManager($server);
                    if ($scenes === null) {
                        return new Frame(['error' => 'Scene storage is not configured on this host.']);
                    }
                    $saved = $scenes->saveScene((string) ($h['name'] ?? $h['scene'] ?? ''), $mixer);

                    return new Frame(['ok' => true, 'scene' => $saved]);
                })(),
                'audio-scene-load' => (function () use ($server, $mixer, $h): Frame {
                    $scenes = $this->resolveAudioSceneManager($server);
                    if ($scenes === null) {
                        return new Frame(['error' => 'Scene storage is not configured on this host.']);
                    }
                    $applied = $scenes->applyScene((string) ($h['name'] ?? $h['scene'] ?? ''), $mixer);
                    $server->syncNativeEngine();

                    return new Frame(['ok' => true, 'applied' => $applied]);
                })(),
                'audio-record-start' => (function () use ($server, $mixer, $h): Frame {
                    $recorder = $this->resolveAudioRecorder($server);
                    if ($recorder === null) {
                        return new Frame(['error' => 'Audio recorder is not configured on this host.']);
                    }
                    $session = (string) ($h['session_name'] ?? 'session');
                    $rawTracks = is_array($h['tracks'] ?? null) ? $h['tracks'] : ['B3'];
                    $tracks = array_values(array_map('strval', $rawTracks));
                    $sampleRate = (int) ($h['sample_rate_hz'] ?? $mixer->sampleRateHz());
                    $channels = (int) ($h['channels'] ?? 2);
                    $format = AudioSampleFormat::tryFrom((string) ($h['format'] ?? 's16le')) ?? AudioSampleFormat::S16le;
                    $status = $recorder->start($session, $tracks, $sampleRate, $channels, $format);
                    if ($recorder->isActive()) {
                        $this->startAudioRecorderTimer($server, $recorder);
                    }

                    return new Frame(['ok' => true, 'recorder' => $status]);
                })(),
                'audio-record-stop' => (function () use ($server): Frame {
                    $recorder = $this->resolveAudioRecorder($server);
                    if ($recorder === null) {
                        return new Frame(['error' => 'Audio recorder is not configured on this host.']);
                    }
                    $this->cancelAudioRecorderTimer();

                    return new Frame(['ok' => true, 'recorder' => $recorder->stop()]);
                })(),
                'audio-stream-open' => (function () use ($driver, $h): Frame {
                    $deviceId = (string) ($h['device_id'] ?? '');
                    $device = self::findAudioDevice($driver, $deviceId);
                    if ($device === null) {
                        return new Frame(['error' => "Unknown audio device '{$deviceId}'."]);
                    }
                    $direction = strtolower((string) ($h['direction'] ?? 'read'));
                    if ($direction !== 'read' && $direction !== 'write') {
                        return new Frame(['error' => "Invalid stream direction '{$direction}' (expected 'read' or 'write')."]);
                    }
                    $codec = AudioSampleFormat::tryFrom((string) ($h['codec'] ?? 's16le')) ?? AudioSampleFormat::S16le;
                    $sampleRate = max(8_000, min(384_000, (int) ($h['sample_rate_hz'] ?? $device->sampleRateHz)));
                    $channels = max(1, min(16, (int) ($h['channels'] ?? $device->channels)));
                    $streamId = $this->nextLocalAudioStreamId++;
                    $stream = [
                        'stream_id' => $streamId,
                        'peer_id' => 'local-ipc',
                        'device_id' => $device->deviceId,
                        'device_kind' => $device->kind,
                        'direction' => $direction,
                        'codec' => $codec->value,
                        'sample_rate_hz' => $sampleRate,
                        'channels' => $channels,
                        'created_unix' => time(),
                    ];
                    $this->localAudioStreams[$streamId] = $stream;

                    return new Frame(['ok' => true, 'stream' => $stream]);
                })(),
                'audio-stream-close' => (function () use ($h): Frame {
                    $streamId = (int) ($h['stream_id'] ?? 0);
                    $closed = isset($this->localAudioStreams[$streamId]);
                    unset($this->localAudioStreams[$streamId]);

                    return new Frame(['ok' => true, 'closed' => $closed, 'stream_id' => $streamId]);
                })(),
                'audio-read' => (static function () use ($driver, $mixer, $h): Frame {
                    $deviceId = (string) ($h['device_id'] ?? '');
                    if (str_starts_with($deviceId, 'bus:')) {
                        $busId = substr($deviceId, 4);
                        if ($mixer->getBus($busId) === null) {
                            return new Frame(['error' => "Unknown audio bus '{$busId}'."]);
                        }
                        $frameCount = max(1, min(16_384, (int) ($h['frame_count'] ?? 480)));
                        $sampleRate = max(8_000, min(384_000, (int) ($h['sample_rate_hz'] ?? $mixer->sampleRateHz())));
                        $channels = max(1, min(16, (int) ($h['channels'] ?? 2)));
                        $codec = AudioSampleFormat::tryFrom((string) ($h['codec'] ?? 's16le')) ?? AudioSampleFormat::S16le;
                        $pcm16 = ($driver instanceof NativeAudioBridgeDriver && !$driver->isUsingFallback())
                            ? $driver->readBusPcm($busId, $frameCount, $sampleRate, $channels)
                            : str_repeat("\x00", $frameCount * $channels * 2);
                        $payload = self::encodeAudioFromS16le($codec, $pcm16, $channels);

                        return new Frame([
                            'ok' => true,
                            'device_id' => $deviceId,
                            'codec' => $codec->value,
                            'frame_count' => $frameCount,
                            'sample_rate_hz' => $sampleRate,
                            'channels' => $channels,
                            'payload_bytes' => strlen($payload),
                        ], $payload);
                    }
                    $device = self::findAudioDevice($driver, $deviceId);
                    if ($device === null) {
                        return new Frame(['error' => "Unknown audio device '{$deviceId}'."]);
                    }
                    $frameCount = max(1, min(16_384, (int) ($h['frame_count'] ?? 480)));
                    $sampleRate = max(8_000, min(384_000, (int) ($h['sample_rate_hz'] ?? $device->sampleRateHz)));
                    $channels = max(1, min(16, (int) ($h['channels'] ?? $device->channels)));
                    $codec = AudioSampleFormat::tryFrom((string) ($h['codec'] ?? 's16le')) ?? AudioSampleFormat::S16le;
                    $pcm16 = $driver->readPcm($device->deviceId, $frameCount, $sampleRate, $channels);
                    $payload = self::encodeAudioFromS16le($codec, $pcm16, $channels);

                    return new Frame([
                        'ok' => true,
                        'device_id' => $device->deviceId,
                        'codec' => $codec->value,
                        'frame_count' => $frameCount,
                        'sample_rate_hz' => $sampleRate,
                        'channels' => $channels,
                        'payload_bytes' => strlen($payload),
                    ], $payload);
                })(),
                'audio-write' => (static function () use ($driver, $req, $h): Frame {
                    $deviceId = (string) ($h['device_id'] ?? '');
                    $device = self::findAudioDevice($driver, $deviceId);
                    if ($device === null) {
                        return new Frame(['error' => "Unknown audio device '{$deviceId}'."]);
                    }
                    $sampleRate = max(8_000, min(384_000, (int) ($h['sample_rate_hz'] ?? $device->sampleRateHz)));
                    $channels = max(1, min(16, (int) ($h['channels'] ?? $device->channels)));
                    $codec = AudioSampleFormat::tryFrom((string) ($h['codec'] ?? 's16le')) ?? AudioSampleFormat::S16le;
                    $frameCount = max(0, (int) ($h['frame_count'] ?? 0));
                    $rawPayload = $req->payload;
                    if ($rawPayload === '' && isset($h['pcm_b64']) && is_string($h['pcm_b64']) && $h['pcm_b64'] !== '') {
                        $decoded = base64_decode($h['pcm_b64'], true);
                        if ($decoded === false) {
                            throw new InvalidArgumentException('Invalid base64 pcm_b64 payload.');
                        }
                        $rawPayload = $decoded;
                    }
                    $pcm16 = self::decodeAudioToS16le($codec, $rawPayload, $channels, $frameCount);
                    $ok = $driver->writePcm($device->deviceId, $pcm16, $sampleRate, $channels);

                    return new Frame([
                        'ok' => $ok,
                        'device_id' => $device->deviceId,
                        'written_bytes' => strlen($pcm16),
                    ]);
                })(),
                'audio-panic-mute' => (function () use ($server, $driver, $mixer): Frame {
                    $this->cancelAudioRecorderTimer();
                    if ($driver instanceof NativeAudioBridgeDriver) {
                        $driver->panicMuteNative();
                    }
                    $mixer->panicMuteAll();
                    $recorder = $this->resolveAudioRecorder($server);
                    if ($recorder !== null && $recorder->isActive()) {
                        $recorder->stop();
                    }
                    $this->localAudioStreams = [];
                    $this->policy->triggerEmergencyStop();

                    return new Frame([
                        'ok' => true,
                        'master_muted' => true,
                        'emergency_stopped' => true,
                    ]);
                })(),
                default => new Frame(['error' => "unsupported audio op: {$op}"]),
            };
        } catch (Throwable $e) {
            return new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())]);
        }
    }

    private function startAudioRecorderTimer(AudioServer $server, WavRecorder $recorder): void
    {
        $this->cancelAudioRecorderTimer();
        $this->audioRecorderTimer = $this->loop->addPeriodicTimer(0.02, function () use ($server, $recorder): void {
            if (!$recorder->isActive()) {
                $this->cancelAudioRecorderTimer();

                return;
            }
            $status = $recorder->status();
            $tracks = is_array($status['tracks'] ?? null) ? array_keys($status['tracks']) : [];
            if ($tracks === []) {
                return;
            }
            $sampleRate = max(8_000, min(384_000, (int) ($status['sample_rate_hz'] ?? $server->mixer->sampleRateHz())));
            $channels = max(1, min(16, (int) ($status['channels'] ?? 2)));
            $format = AudioSampleFormat::tryFrom((string) ($status['format'] ?? 's16le')) ?? AudioSampleFormat::S16le;
            $frameCount = max(1, (int) round($sampleRate * 0.02));
            $driver = $server->driver;
            $useNative = $driver instanceof NativeAudioBridgeDriver && !$driver->isUsingFallback();
            $bytesPerSample = $format === AudioSampleFormat::F32le ? 4 : 2;
            $silence = str_repeat("\x00", $frameCount * $channels * $bytesPerSample);

            try {
                foreach ($tracks as $trackId) {
                    $trackKey = (string) $trackId;
                    if ($useNative) {
                        $pcm16 = $driver->readBusPcm($trackKey, $frameCount, $sampleRate, $channels);
                        $payload = $format === AudioSampleFormat::F32le
                            ? PcmMath::floatsToF32le(PcmMath::s16leToFloats($pcm16))
                            : $pcm16;
                    } else {
                        $payload = $silence;
                    }
                    $recorder->writeTrack($trackKey, $payload);
                }
            } catch (Throwable) {
                $this->cancelAudioRecorderTimer();
            }
        });
    }

    private function cancelAudioRecorderTimer(): void
    {
        if ($this->audioRecorderTimer !== null) {
            $this->loop->cancelTimer($this->audioRecorderTimer);
            $this->audioRecorderTimer = null;
        }
    }

    private function resolveAudioSceneManager(AudioServer $server): ?AudioSceneManager
    {
        if ($this->audioScenes !== null) {
            return $this->audioScenes;
        }
        $prop = new ReflectionProperty(AudioServer::class, 'scenes');
        $value = $prop->getValue($server);

        return $value instanceof AudioSceneManager ? $value : null;
    }

    private function resolveAudioRecorder(AudioServer $server): ?WavRecorder
    {
        $prop = new ReflectionProperty(AudioServer::class, 'recorder');
        $value = $prop->getValue($server);

        return $value instanceof WavRecorder ? $value : null;
    }

    private static function findAudioDevice(AudioDriverInterface $driver, string $deviceId): ?AudioDeviceDescriptor
    {
        foreach ($driver->listDevices() as $dev) {
            if ($dev->deviceId === $deviceId) {
                return $dev;
            }
        }

        return null;
    }

    private static function encodeAudioFromS16le(AudioSampleFormat $codec, string $pcm16, int $channels): string
    {
        return match ($codec) {
            AudioSampleFormat::S16le => $pcm16,
            AudioSampleFormat::F32le => PcmMath::floatsToF32le(PcmMath::s16leToFloats($pcm16)),
            AudioSampleFormat::ImaAdpcm => $channels === 2
                ? (new ImaAdpcmCodec())->encodeStereoBlock($pcm16)
                : ($channels === 1
                    ? (new ImaAdpcmCodec())->encodeMonoBlock($pcm16)
                    : throw new InvalidArgumentException("IMA-ADPCM encoding supports 1 or 2 channels, got {$channels}.")),
            AudioSampleFormat::Opus => throw new RuntimeException('Opus encoding requires an external libopus binding; use ima_adpcm, s16le, or f32le.'),
        };
    }

    private static function decodeAudioToS16le(AudioSampleFormat $codec, string $payload, int $channels, int $frameCount): string
    {
        if ($payload === '') {
            return '';
        }

        return match ($codec) {
            AudioSampleFormat::S16le => $payload,
            AudioSampleFormat::F32le => PcmMath::floatsToS16le(PcmMath::f32leToFloats($payload)),
            AudioSampleFormat::ImaAdpcm => $channels === 2
                ? ImaAdpcmCodec::decodeStereoBlock($payload)
                : ($channels === 1
                    ? ImaAdpcmCodec::decodeMonoBlock($payload, $frameCount > 0 ? $frameCount : null)
                    : throw new InvalidArgumentException("IMA-ADPCM decoding supports 1 or 2 channels, got {$channels}.")),
            AudioSampleFormat::Opus => throw new RuntimeException('Opus decoding requires an external libopus binding; use ima_adpcm, s16le, or f32le.'),
        };
    }

    public function stop(): void
    {
        if ($this->stopped) {
            return;
        }
        $this->stopped = true;
        $this->jobDispatcher?->stop('node stopped');
        $this->policy->triggerEmergencyStop();
        $this->guestSessions->kickAllGuests($this->trustStore);
        $this->localAudioStreams = [];
        $this->cancelAudioRecorderTimer();
        if ($this->voiceRouterTickTimer !== null) {
            $this->loop->cancelTimer($this->voiceRouterTickTimer);
            $this->voiceRouterTickTimer = null;
        }
        if ($this->voiceRouterServer !== null) {
            $this->voiceRouterServer->close();
            $this->voiceRouterServer = null;
        }
        if ($this->streamAvatarBridge !== null) {
            $this->streamAvatarBridge->close();
            $this->streamAvatarBridge = null;
        }
        if ($this->fahCoordinator !== null) {
            $this->fahCoordinator->close();
            $this->fahCoordinator = null;
        }
        if ($this->audioServer !== null) {
            $this->audioServer->close();
            $this->audioServer->driver->close();
            $this->audioServer = null;
        }
        if ($this->streamServer !== null) {
            $this->streamServer->close();
            $this->streamServer = null;
        }
        $this->streamEncoder?->close();
        if ($this->peripheralServer !== null) {
            $this->peripheralServer->close();
            $this->peripheralServer = null;
        }
        if ($this->networkServer !== null) {
            $this->networkServer->close();
            $this->networkServer = null;
        }
        if ($this->udpServer !== null) {
            $this->udpServer->close();
            $this->udpServer = null;
        }
        if ($this->relayEndpoint !== null) {
            $this->relayEndpoint->close();
            $this->relayEndpoint = null;
        }
        if ($this->relayServer !== null) {
            $this->relayServer->close();
            $this->relayServer = null;
        }
        if ($this->ipcServer !== null) {
            $this->ipcServer->close();
            $this->ipcServer = null;
        }
        $ipcConns = $this->ipcConnections;
        $this->ipcConnections = [];
        foreach ($ipcConns as $ipcConn) {
            $ipcConn->end();
        }
        if ($this->tunnelServer !== null) {
            $this->tunnelServer->close();
            $this->tunnelServer = null;
        }
        if ($this->netShareServer !== null) {
            $this->netShareServer->close();
            $this->netShareServer = null;
        }
        if ($this->netShareClient !== null) {
            $this->netShareClient->closeAll();
            $this->netShareClient = null;
        }
        if ($this->clientVpnTunAdapter !== null) {
            $this->clientVpnTunAdapter->close();
            $this->clientVpnTunAdapter = null;
        }
        if ($this->vgpuBridgeServer !== null) {
            $this->vgpuBridgeServer->close();
            $this->vgpuBridgeServer = null;
        }
        if ($this->storageServer !== null) {
            $this->storageServer->close();
            $this->storageServer = null;
        }
        $this->storageStore?->abortAllUploads();
        if ($this->ramNbdServer !== null) {
            $this->ramNbdServer->close();
            $this->ramNbdServer = null;
        }
        if ($this->ramIscsiServer !== null) {
            $this->ramIscsiServer->close();
            $this->ramIscsiServer = null;
        }
        if ($this->ramServer !== null) {
            $this->ramServer->close();
            $this->ramServer = null;
        }
        $this->ramPool?->zeroizeAll();
        $this->ramSlab?->zeroizeAll();
        $callbacks = $this->stopCallbacks;
        $this->stopCallbacks = [];
        foreach ($callbacks as $cb) {
            try {
                $cb();
            } catch (Throwable $e) {
                $this->logger->warning('Node stop callback failed.', [
                    'reason' => PrivacySanitizer::sanitizeString($e->getMessage()),
                ]);
            }
        }
        $this->logger->info('Node graceful stop triggered.');
    }

    /**
     * Immediate emergency stop: halt policy, release all held HID inputs, close active streams,
     * and revoke/kick all guest sessions.
     *
     * @return array{emergency_stopped: bool, released_inputs: int, closed_streams: int, kicked_guests: int}
     */
    public function panicKill(): array
    {
        $this->policy->triggerEmergencyStop();
        $this->panicCloseNetworkSharing();
        $releasedInputs = $this->releaseAllPeripherals();
        $closedStreams = 0;
        if ($this->streamServer !== null) {
            $status = $this->streamServer->status();
            /** @var list<array<string, mixed>> $sessions */
            $sessions = is_array($status['sessions'] ?? null) ? $status['sessions'] : [];
            foreach ($sessions as $sess) {
                $sid = (string) ($sess['session_id'] ?? '');
                if ($sid !== '' && $this->streamServer->closeSessionDirect($sid)) {
                    $closedStreams++;
                }
            }
        }
        $kickedGuests = $this->kickAllGuests();
        $this->logger->warning('Panic-kill triggered: inputs released, streams closed, guests kicked.', [
            'released_inputs' => $releasedInputs,
            'closed_streams' => $closedStreams,
            'kicked_guests' => $kickedGuests,
        ]);

        return [
            'emergency_stopped' => true,
            'released_inputs' => $releasedInputs,
            'closed_streams' => $closedStreams,
            'kicked_guests' => $kickedGuests,
        ];
    }

    private function registerDefaultControlActions(): void
    {
        $this->commands->registerHandler('node.status', fn (ControlAction $a): PromiseInterface => $this->status());
        $this->commands->registerHandler('node.inventory', fn (ControlAction $a): PromiseInterface => $this->inventory());
        $this->commands->registerHandler('node.doctor', fn (ControlAction $a): PromiseInterface => resolve($this->doctorReport()));
        $this->commands->registerHandler('node.policy', fn (ControlAction $a): PromiseInterface => resolve($this->policySummary()));
        $this->commands->registerHandler('node.pool', function (ControlAction $a): PromiseInterface {
            $desc = $this->poolDescriptor();

            return resolve($desc !== null ? $desc->toArray() : ['available' => false]);
        });
        $this->commands->registerHandler('node.vgpu-switch', function (ControlAction $a): PromiseInterface {
            $sessionId = (string) ($a->params['session_id'] ?? '');
            $target = (string) ($a->params['target_backend_key'] ?? '');
            $reason = (string) ($a->params['reason'] ?? 'control_plane_switch');

            return resolve($this->switchVirtualGpu($sessionId, $target, $reason)->toArray());
        });
        $this->commands->registerHandler('node.update-check', fn (ControlAction $a): PromiseInterface => resolve($this->checkForUpdates()));
        $this->commands->registerHandler('node.update-apply', function (ControlAction $a): PromiseInterface {
            $repository = (string) ($a->params['repository'] ?? '');
            $targetPath = (string) ($a->params['target_path'] ?? '');
            if ($repository !== '' && $targetPath !== '') {
                $assetPattern = isset($a->params['asset_pattern']) ? (string) $a->params['asset_pattern'] : null;

                return resolve($this->applyUpdate($repository, $targetPath, $assetPattern));
            }
            $report = $this->checkForUpdates();

            return resolve([
                'applied' => false,
                'dry_run' => true,
                'updates_available' => $report['updates_available'] ?? 0,
                'message' => 'Verified artifact staging requires explicit release asset selection and target path.',
            ]);
        });
        $this->commands->registerHandler('node.invite-create', function (ControlAction $a): PromiseInterface {
            $rawScopes = $a->params['scopes'] ?? 'stream_view,input_gamepad';
            $scopeList = is_array($rawScopes)
                ? $rawScopes
                : array_filter(array_map('trim', explode(',', (string) $rawScopes)));
            $scopes = [];
            foreach ($scopeList as $sv) {
                $parsed = CapabilityScope::tryFrom((string) $sv);
                if ($parsed !== null) {
                    $scopes[] = $parsed;
                }
            }
            if ($scopes === []) {
                $scopes = [CapabilityScope::StreamView, CapabilityScope::InputGamepad];
            }

            $rawApps = $a->params['apps'] ?? '';
            $apps = is_array($rawApps)
                ? array_values(array_filter(array_map('strval', $rawApps)))
                : array_values(array_filter(array_map('trim', explode(',', (string) $rawApps))));

            $grant = $this->issueGuestInvite(
                trustTier: PeerTrustTier::TimeBoxedGuest,
                requestedScopes: $scopes,
                allowedApplications: $apps,
                ttlSeconds: isset($a->params['ttl_seconds']) ? (int) $a->params['ttl_seconds'] : 3_600,
                idleTimeoutSeconds: isset($a->params['idle_timeout_seconds']) ? (int) $a->params['idle_timeout_seconds'] : 900,
                maxBitrateKbps: isset($a->params['max_bitrate_kbps']) ? (int) $a->params['max_bitrate_kbps'] : $this->policy->maxWanBitrateKbps,
                wanAllowed: (bool) ($a->params['wan'] ?? false),
            );

            return resolve([
                'invite_code' => $grant->inviteCode,
                'session_id' => $grant->sessionId,
                'trust_tier' => $grant->trustTier->value,
                'granted_scopes' => array_map(static fn (CapabilityScope $s): string => $s->value, $grant->grantedScopes),
                'allowed_applications' => $grant->allowedApplications,
                'expires_at_unix' => $grant->expiresAtUnix,
                'max_bitrate_kbps' => $grant->maxBitrateKbps,
                'wan_allowed' => $grant->wanAllowed,
                'ephemeral_only' => true,
            ]);
        });
        $this->commands->registerHandler('node.invite-list', function (ControlAction $a): PromiseInterface {
            $guests = array_map(
                static fn (GuestSessionDescriptor $d): array => $d->toArray(),
                $this->guestSessions->activeSessions(),
            );

            return resolve(['guests' => $guests, 'count' => count($guests)]);
        });
        $this->commands->registerHandler('node.guest-kick', function (ControlAction $a): PromiseInterface {
            if ((bool) ($a->params['all'] ?? false)) {
                return resolve(['kicked_count' => $this->kickAllGuests()]);
            }
            $sid = (string) ($a->params['session_id'] ?? '');
            if ($sid === '') {
                throw new RuntimeException('Provide session_id or set all=true.');
            }

            return resolve(['kicked' => $this->kickGuestSession($sid), 'session_id' => $sid]);
        });
        $this->commands->registerHandler('node.stream-status', fn (ControlAction $a): PromiseInterface => resolve($this->streamStatus()));
        $this->commands->registerHandler('node.stream-control', function (ControlAction $a): PromiseInterface {
            if ($this->streamServer === null) {
                throw new RuntimeException('No StreamServer is attached to this node.');
            }
            $verb = strtolower(trim((string) ($a->params['action'] ?? '')));
            if ($verb === 'open') {
                $appId = (string) ($a->params['application_id'] ?? '');
                $peerId = (string) ($a->params['peer_id'] ?? $this->identity->peerId);
                $presetName = (string) ($a->params['profile'] ?? '');
                $presets = StreamProfile::presets();
                $profile = ($presetName !== '' && isset($presets[$presetName])) ? $presets[$presetName] : null;
                $desc = $this->streamServer->openSessionDirect($peerId, $appId, $profile, NetworkScope::Loopback);

                return resolve(['action' => 'open', 'session' => $desc->toArray()]);
            }
            if ($verb === 'close') {
                $sid = (string) ($a->params['session_id'] ?? '');
                if ($sid === '') {
                    throw new RuntimeException('session_id is required to close a stream.');
                }

                return resolve(['action' => 'close', 'closed' => $this->streamServer->closeSessionDirect($sid)]);
            }
            if ($verb === 'request_idr') {
                $sid = (string) ($a->params['session_id'] ?? '');
                if ($sid === '') {
                    throw new RuntimeException('session_id is required to request an IDR frame.');
                }

                return resolve(['action' => 'request_idr', 'session' => $this->streamServer->requestIdrDirect($sid)->toArray()]);
            }

            throw new RuntimeException("Unsupported stream-control action: '{$verb}'.");
        });
        $this->commands->registerHandler('node.input-lease', function (ControlAction $a): PromiseInterface {
            $verb = strtolower(trim((string) ($a->params['action'] ?? 'status')));
            if ($verb === 'status') {
                return resolve(['action' => 'status', ...$this->peripheralStatus()]);
            }
            if ($verb === 'release_all') {
                return resolve(['action' => 'release_all', 'released_events' => $this->releaseAllPeripherals()]);
            }
            if ($verb === 'focus') {
                if ($this->focusRouter === null) {
                    throw new RuntimeException('No FocusRouter is attached to this node.');
                }
                $target = (string) ($a->params['target_peer_id'] ?? '');
                if ($target === '') {
                    throw new RuntimeException('target_peer_id is required for focus action.');
                }

                return resolve(['action' => 'focus', 'active_peer_id' => $this->focusRouter->switchFocus($target)]);
            }

            throw new RuntimeException("Unsupported input-lease action: '{$verb}'.");
        });
        $this->commands->registerHandler('node.panic-kill', fn (ControlAction $a): PromiseInterface => resolve($this->panicKill()));
        $this->commands->registerHandler('node.net-status', fn (ControlAction $a): PromiseInterface => resolve($this->networkShareStatus()));
        $this->commands->registerHandler('node.stop', function (ControlAction $a): PromiseInterface {
            $this->stop();

            return resolve(['stopped' => true]);
        });
    }

    /**
     * @param array<string, mixed> $meta
     */
    private function emitAudit(string $channel, string $op, string $actor, bool $allowed, string $reason = '', array $meta = []): void
    {
        if ($this->auditLogger === null) {
            return;
        }
        $entry = PrivacySanitizer::sanitizeArray([
            'schema' => 'rigmesh.audit.entry.v1',
            'timestamp_unix' => time(),
            'channel' => $channel,
            'op' => $op,
            'actor' => $actor,
            'allowed' => $allowed,
            'reason' => $reason,
            'meta' => $meta,
        ]);
        try {
            ($this->auditLogger)($entry);
        } catch (Throwable $e) {
            $this->logger->warning('Audit logger callback failed.', [
                'reason' => PrivacySanitizer::sanitizeString($e->getMessage()),
            ]);
        }
    }

    /**
     * @param array<string, mixed> $context
     * @return array{allowed: bool, reason: string, clamp: array<string, mixed>}
     */
    private function checkGuestQuota(string $peerId, string $op, string $scope, array $context): array
    {
        if ($this->guestQuotaChecker === null) {
            return ['allowed' => true, 'reason' => 'no quota checker', 'clamp' => []];
        }
        try {
            $res = ($this->guestQuotaChecker)($peerId, $op, $scope, PrivacySanitizer::sanitizeArray($context));
        } catch (Throwable $e) {
            return [
                'allowed' => false,
                'reason' => PrivacySanitizer::sanitizeString($e->getMessage()),
                'clamp' => [],
            ];
        }

        if (is_bool($res)) {
            return [
                'allowed' => $res,
                'reason' => $res ? 'quota allowed' : 'guest quota exceeded',
                'clamp' => [],
            ];
        }

        $allowed = (bool) ($res['allowed'] ?? false);
        $reason = isset($res['reason']) && is_string($res['reason']) && $res['reason'] !== ''
            ? PrivacySanitizer::sanitizeString($res['reason'])
            : ($allowed ? 'quota allowed' : 'guest quota exceeded');
        $clamp = isset($res['clamp']) && is_array($res['clamp'])
            ? PrivacySanitizer::sanitizeArray($res['clamp'])
            : [];

        return [
            'allowed' => $allowed,
            'reason' => $reason,
            'clamp' => $clamp,
        ];
    }
}
