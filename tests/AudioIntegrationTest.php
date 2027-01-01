<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use PHPUnit\Framework\TestCase;
use React\EventLoop\LoopInterface;
use React\EventLoop\StreamSelectLoop;
use React\Socket\ConnectionInterface;
use React\Socket\Connector;
use Valgorithms\Rigmesh\Audio\AudioClient;
use Valgorithms\Rigmesh\Audio\AudioServer;
use Valgorithms\Rigmesh\Audio\Driver\VirtualAudioDriver;
use Valgorithms\Rigmesh\Audio\Dsp\AudioMixerEngine;
use Valgorithms\Rigmesh\Audio\Dsp\PcmMath;
use Valgorithms\Rigmesh\Audio\Recording\WavRecorder;
use Valgorithms\Rigmesh\Audio\Scene\AudioSceneManager;
use Valgorithms\Rigmesh\Env\EnvDoctor;
use Valgorithms\Rigmesh\Env\PhpVersionPolicy;
use Valgorithms\Rigmesh\Env\Toolchain\PhpToolchainProvider;
use Valgorithms\Rigmesh\Env\Updater\AutoUpdater;
use Valgorithms\Rigmesh\Env\Updater\ReleaseFetcherInterface;
use Valgorithms\Rigmesh\Hardware\Backend\PhpCpuBackend;
use Valgorithms\Rigmesh\Hardware\HardwareRegistry;
use Valgorithms\Rigmesh\NativeBinaryUpdater;
use Valgorithms\Rigmesh\Node;
use Valgorithms\Rigmesh\Protocol\Dto\ReleaseInfo;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Framing\FrameCodec;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Transport\TcpTransportClient;

use function React\Promise\all;

final class AudioIntegrationTest extends TestCase
{
    private const string TOKEN = 'test-audio-ipc-token';

    public function testNodeStatusDefaultsWithoutAudio(): void
    {
        $loop = new StreamSelectLoop();
        $node = self::makeNode($loop);
        $status = null;
        $node->status()->then(static function (array $s) use (&$status): void {
            $status = $s;
        });
        $loop->run();

        self::assertIsArray($status);
        self::assertFalse($status['audio_attached']);
        self::assertFalse($status['audio_listening']);
        self::assertFalse($status['audio_master_muted']);
        self::assertNull($node->audioServer());
        $node->stop();
    }

    public function testNodeAudioLoopbackIpcWorkflowAndPanicMute(): void
    {
        $loop = new StreamSelectLoop();
        $identity = DeviceIdentity::generate();
        $driver = new VirtualAudioDriver($identity->peerId, OsEnvironment::LinuxNative);
        $mixer = AudioMixerEngine::createDefaultStudio($identity->peerId);
        $node = self::makeNode(
            loop: $loop,
            identity: $identity,
            audioDriver: $driver,
            audioMixer: $mixer,
        );

        self::assertNotNull($node->audioServer());
        $addr = $node->startLocalIpcServer(self::TOKEN, '127.0.0.1:0');
        $port = self::extractPort($addr);

        try {
            $statusBefore = self::ipcRequest($loop, $port, new Frame(['op' => 'status', 'token' => self::TOKEN]));
            self::assertTrue($statusBefore?->header['audio_attached'] ?? false);
            self::assertFalse($statusBefore?->header['audio_listening'] ?? true);
            self::assertFalse($statusBefore?->header['audio_master_muted'] ?? true);

            // 1. Devices
            $devices = self::ipcRequest($loop, $port, new Frame(['op' => 'audio-devices', 'token' => self::TOKEN]));
            self::assertTrue($devices?->header['ok'] ?? false);
            self::assertSame('virtual-audio', $devices?->header['driver'] ?? null);
            self::assertSame('simulated', $devices?->header['provenance'] ?? null);
            self::assertNotEmpty($devices?->header['devices'] ?? []);

            // 2. State
            $state = self::ipcRequest($loop, $port, new Frame(['op' => 'audio-state', 'token' => self::TOKEN]));
            self::assertTrue($state?->header['ok'] ?? false);
            self::assertIsArray($state?->header['state']['inputs'] ?? null);
            self::assertIsArray($state?->header['state']['buses'] ?? null);

            // 3. Strip / Bus / Route / Mix-minus
            $strip = self::ipcRequest($loop, $port, new Frame([
                'op' => 'audio-strip-set',
                'token' => self::TOKEN,
                'channel_id' => 'IN1',
                'updates' => ['gain_db' => 3.5, 'muted' => false],
            ]));
            self::assertTrue($strip?->header['ok'] ?? false);
            self::assertSame(3.5, (float) ($strip?->header['strip']['gain_db'] ?? 0.0));

            $bus = self::ipcRequest($loop, $port, new Frame([
                'op' => 'audio-bus-set',
                'token' => self::TOKEN,
                'bus_id' => 'B1',
                'updates' => ['gain_db' => -2.0],
            ]));
            self::assertTrue($bus?->header['ok'] ?? false);
            self::assertSame(-2.0, (float) ($bus?->header['bus']['gain_db'] ?? 0.0));

            $route = self::ipcRequest($loop, $port, new Frame([
                'op' => 'audio-route-set',
                'token' => self::TOKEN,
                'strip_id' => 'IN1',
                'bus_id' => 'A2',
                'enabled' => true,
                'send_gain_db' => -1.5,
            ]));
            self::assertTrue($route?->header['ok'] ?? false);
            self::assertTrue($route?->header['route']['enabled'] ?? false);

            $mixMinus = self::ipcRequest($loop, $port, new Frame([
                'op' => 'audio-mix-minus',
                'token' => self::TOKEN,
                'bus_id' => 'B2',
                'exclude_strip_id' => 'VIRT3',
            ]));
            self::assertTrue($mixMinus?->header['ok'] ?? false);
            self::assertSame('VIRT3', $mixMinus?->header['bus']['mix_minus_exclude_strip_id'] ?? null);

            // 4. Channel create / delete & stream open / close
            $created = self::ipcRequest($loop, $port, new Frame([
                'op' => 'audio-channel-create',
                'token' => self::TOKEN,
                'kind' => 'strip',
                'config' => ['channel_id' => 'AUX9', 'label' => 'Temp Aux'],
            ]));
            self::assertTrue($created?->header['ok'] ?? false);
            $deleted = self::ipcRequest($loop, $port, new Frame([
                'op' => 'audio-channel-delete',
                'token' => self::TOKEN,
                'kind' => 'strip',
                'channel_id' => 'AUX9',
            ]));
            self::assertTrue($deleted?->header['deleted'] ?? false);

            $streamOpen = self::ipcRequest($loop, $port, new Frame([
                'op' => 'audio-stream-open',
                'token' => self::TOKEN,
                'device_id' => 'virt-system',
                'direction' => 'read',
            ]));
            self::assertTrue($streamOpen?->header['ok'] ?? false);
            $streamId = (int) ($streamOpen?->header['stream']['stream_id'] ?? 0);
            self::assertGreaterThan(0, $streamId);

            $streamClose = self::ipcRequest($loop, $port, new Frame([
                'op' => 'audio-stream-close',
                'token' => self::TOKEN,
                'stream_id' => $streamId,
            ]));
            self::assertTrue($streamClose?->header['closed'] ?? false);

            // 5. Scene list, save & load
            $sceneList = self::ipcRequest($loop, $port, new Frame(['op' => 'audio-scene-list', 'token' => self::TOKEN]));
            self::assertTrue($sceneList?->header['ok'] ?? false);
            $sceneNames = array_column($sceneList?->header['scenes'] ?? [], 'name');
            self::assertContains('streaming', $sceneNames);
            self::assertContains('privacy-mute', $sceneNames);

            $sceneSave = self::ipcRequest($loop, $port, new Frame([
                'op' => 'audio-scene-save',
                'token' => self::TOKEN,
                'name' => 'custom-test',
            ]));
            self::assertTrue($sceneSave?->header['ok'] ?? false);

            $sceneLoad = self::ipcRequest($loop, $port, new Frame([
                'op' => 'audio-scene-load',
                'token' => self::TOKEN,
                'name' => 'gaming',
            ]));
            self::assertTrue($sceneLoad?->header['ok'] ?? false);
            self::assertSame('gaming', $sceneLoad?->header['applied']['scene'] ?? null);

            // 6. Binary audio-write & audio-read round-trip (plus pcm_b64)
            $samples = [];
            for ($i = 0; $i < 16; $i++) {
                $v = 0.25 * sin(2.0 * M_PI * $i / 16.0);
                $samples[] = $v;
                $samples[] = -$v;
            }
            $pcm16 = PcmMath::floatsToS16le($samples);

            $writeRes = self::ipcRequest($loop, $port, new Frame([
                'op' => 'audio-write',
                'token' => self::TOKEN,
                'device_id' => 'virt-system',
                'sample_rate_hz' => 48_000,
                'channels' => 2,
            ], $pcm16));
            self::assertTrue($writeRes?->header['ok'] ?? false);
            self::assertSame(strlen($pcm16), $writeRes?->header['written_bytes'] ?? 0);

            $readRes = self::ipcRequest($loop, $port, new Frame([
                'op' => 'audio-read',
                'token' => self::TOKEN,
                'device_id' => 'virt-system',
                'frame_count' => 16,
                'sample_rate_hz' => 48_000,
                'channels' => 2,
            ]));
            self::assertTrue($readRes?->header['ok'] ?? false);
            self::assertSame('virt-system', $readRes?->header['device_id'] ?? null);
            self::assertSame(16, $readRes?->header['frame_count'] ?? null);
            self::assertSame(48_000, $readRes?->header['sample_rate_hz'] ?? null);
            self::assertSame(2, $readRes?->header['channels'] ?? null);
            self::assertSame($pcm16, $readRes?->payload);

            $writeB64 = self::ipcRequest($loop, $port, new Frame([
                'op' => 'audio-write',
                'token' => self::TOKEN,
                'device_id' => 'virt-system',
                'sample_rate_hz' => 48_000,
                'channels' => 2,
                'pcm_b64' => base64_encode($pcm16),
            ]));
            self::assertTrue($writeB64?->header['ok'] ?? false);
            self::assertSame(strlen($pcm16), $writeB64?->header['written_bytes'] ?? 0);

            // 7. Meters
            $meters = self::ipcRequest($loop, $port, new Frame(['op' => 'audio-meters', 'token' => self::TOKEN]));
            self::assertTrue($meters?->header['ok'] ?? false);
            self::assertArrayHasKey('IN1', $meters?->header['meters']['strips'] ?? []);
            self::assertArrayHasKey('B1', $meters?->header['meters']['buses'] ?? []);
            self::assertArrayHasKey('running', $meters?->header ?? []);
            self::assertArrayHasKey('blocks_processed', $meters?->header ?? []);
            self::assertArrayHasKey('underruns', $meters?->header ?? []);
            self::assertArrayHasKey('feedback_blocked', $meters?->header ?? []);
            self::assertFalse($meters?->header['running'] ?? true);

            // 8. Panic mute sets master_muted and triggers emergency stop
            $panic = self::ipcRequest($loop, $port, new Frame(['op' => 'audio-panic-mute', 'token' => self::TOKEN]));
            self::assertTrue($panic?->header['ok'] ?? false);
            self::assertTrue($panic?->header['master_muted'] ?? false);
            self::assertTrue($panic?->header['emergency_stopped'] ?? false);

            $statusAfter = self::ipcRequest($loop, $port, new Frame(['op' => 'status', 'token' => self::TOKEN]));
            self::assertTrue($statusAfter?->header['audio_master_muted'] ?? false);

            $blocked = self::ipcRequest($loop, $port, new Frame([
                'op' => 'audio-read',
                'token' => self::TOKEN,
                'device_id' => 'virt-system',
                'frame_count' => 8,
            ]));
            self::assertStringContainsString('Emergency stop', (string) ($blocked?->header['error'] ?? ''));
        } finally {
            $node->stop();
        }
    }

    public function testNodeAudioEngineAutoBindAndBusReadIpc(): void
    {
        $loop = new StreamSelectLoop();
        $identity = DeviceIdentity::generate();
        $driver = new VirtualAudioDriver($identity->peerId, OsEnvironment::LinuxNative);
        $mixer = AudioMixerEngine::createDefaultStudio($identity->peerId);
        $node = self::makeNode(
            loop: $loop,
            identity: $identity,
            audioDriver: $driver,
            audioMixer: $mixer,
        );
        $port = self::extractPort($node->startLocalIpcServer(self::TOKEN, '127.0.0.1:0'));

        try {
            $autoBind = self::ipcRequest($loop, $port, new Frame([
                'op' => 'audio-auto-bind',
                'token' => self::TOKEN,
            ]));
            self::assertTrue($autoBind?->header['ok'] ?? false);
            self::assertIsArray($autoBind?->header['updated'] ?? null);
            self::assertArrayHasKey('updated_strips', $autoBind?->header['updated'] ?? []);
            self::assertArrayHasKey('updated_buses', $autoBind?->header['updated'] ?? []);
            self::assertIsArray($autoBind?->header['engine'] ?? null);
            self::assertIsArray($autoBind?->header['state'] ?? null);
            self::assertIsArray($autoBind?->header['state']['inputs'] ?? null);
            self::assertIsArray($autoBind?->header['state']['buses'] ?? null);

            $start = self::ipcRequest($loop, $port, new Frame([
                'op' => 'audio-engine-start',
                'token' => self::TOKEN,
            ]));
            self::assertTrue($start?->header['ok'] ?? false);
            self::assertFalse($start?->header['engine']['running'] ?? true);

            $stop = self::ipcRequest($loop, $port, new Frame([
                'op' => 'audio-engine-stop',
                'token' => self::TOKEN,
            ]));
            self::assertTrue($stop?->header['ok'] ?? false);
            self::assertFalse($stop?->header['engine']['running'] ?? true);

            $busRead = self::ipcRequest($loop, $port, new Frame([
                'op' => 'audio-read',
                'token' => self::TOKEN,
                'device_id' => 'bus:B1',
                'frame_count' => 32,
                'sample_rate_hz' => 48_000,
                'channels' => 2,
            ]));
            self::assertTrue($busRead?->header['ok'] ?? false);
            self::assertSame('bus:B1', $busRead?->header['device_id'] ?? null);
            self::assertSame('s16le', $busRead?->header['codec'] ?? null);
            $expectedBytes = 32 * 2 * 2;
            self::assertSame($expectedBytes, $busRead?->header['payload_bytes'] ?? null);
            self::assertSame(str_repeat("\x00", $expectedBytes), $busRead?->payload);

            $missingBus = self::ipcRequest($loop, $port, new Frame([
                'op' => 'audio-read',
                'token' => self::TOKEN,
                'device_id' => 'bus:MISSING',
                'frame_count' => 32,
                'sample_rate_hz' => 48_000,
                'channels' => 2,
            ]));
            self::assertFalse($missingBus?->header['ok'] ?? false);
            self::assertStringContainsString("Unknown audio bus 'MISSING'", (string) ($missingBus?->header['error'] ?? ''));
        } finally {
            $node->stop();
        }
    }

    public function testNodeAudioExternalServerRecorderIpc(): void
    {
        $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-audio-rec-ipc-' . bin2hex(random_bytes(4));
        $loop = new StreamSelectLoop();
        $identity = DeviceIdentity::generate();
        $trust = new TrustStore();
        $policy = SharePolicy::localOnly();
        $server = new AudioServer(
            driver: new VirtualAudioDriver($identity->peerId, OsEnvironment::LinuxNative),
            mixer: AudioMixerEngine::createDefaultStudio($identity->peerId),
            policy: $policy,
            trustStore: $trust,
            recorder: new WavRecorder($tmpDir . DIRECTORY_SEPARATOR . 'rec'),
            scenes: new AudioSceneManager($tmpDir . DIRECTORY_SEPARATOR . 'scenes'),
            localPeerId: $identity->peerId,
            osEnv: OsEnvironment::LinuxNative,
        );
        $node = self::makeNode(
            loop: $loop,
            identity: $identity,
            trustStore: $trust,
            policy: $policy,
            audioServer: $server,
        );
        $port = self::extractPort($node->startLocalIpcServer(self::TOKEN, '127.0.0.1:0'));

        try {
            $started = self::ipcRequest($loop, $port, new Frame([
                'op' => 'audio-record-start',
                'token' => self::TOKEN,
                'session_name' => 'ipc-check',
                'tracks' => ['B3'],
            ]));
            self::assertTrue($started?->header['ok'] ?? false);
            self::assertTrue($started?->header['recorder']['active'] ?? false);

            $stopped = self::ipcRequest($loop, $port, new Frame([
                'op' => 'audio-record-stop',
                'token' => self::TOKEN,
            ]));
            self::assertTrue($stopped?->header['ok'] ?? false);
            self::assertFalse($stopped?->header['recorder']['active'] ?? true);
            self::assertArrayHasKey('B3', $stopped?->header['recorder']['tracks'] ?? []);
        } finally {
            $node->stop();
            self::removeDir($tmpDir);
        }
    }

    public function testEncryptedLanTcpAudioScopesAndDefaultDenyMicCapture(): void
    {
        $loop = new StreamSelectLoop();
        $hostId = DeviceIdentity::generate();
        $observerId = DeviceIdentity::generate();
        $controllerId = DeviceIdentity::generate();

        $hostTrust = new TrustStore();
        $hostTrust->trust($observerId->publicKey, 'observer', [CapabilityScope::AudioObserve]);
        $hostTrust->trust($controllerId->publicKey, 'controller', [
            CapabilityScope::AudioObserve,
            CapabilityScope::AudioRead,
            CapabilityScope::AudioControl,
        ]);

        // allowRemoteMicCapture intentionally omitted (defaults to false).
        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [
                CapabilityScope::AudioObserve,
                CapabilityScope::AudioRead,
                CapabilityScope::AudioControl,
            ],
        );

        $hostNode = self::makeNode(
            loop: $loop,
            identity: $hostId,
            trustStore: $hostTrust,
            policy: $policy,
            audioDriver: new VirtualAudioDriver($hostId->peerId, OsEnvironment::LinuxNative),
            audioMixer: AudioMixerEngine::createDefaultStudio($hostId->peerId),
        );

        $tcpAddr = $hostNode->startNetworkListener(
            static fn (Frame $f): Frame => new Frame(['error' => 'unsupported']),
            '127.0.0.1:0',
        );
        $audioTcpAddr = $hostNode->startAudioNetworkListener('127.0.0.1:0');

        $status = null;
        $hostNode->status()->then(static function (array $s) use (&$status): void {
            $status = $s;
        });

        $obsTrust = new TrustStore();
        $obsTrust->trust($hostId->publicKey, 'host', [CapabilityScope::AudioObserve]);
        $obsClient = new AudioClient(new TcpTransportClient($tcpAddr, $observerId, $obsTrust, 3.0, $loop));

        $ctrlTrust = new TrustStore();
        $ctrlTrust->trust($hostId->publicKey, 'host', [CapabilityScope::AudioObserve, CapabilityScope::AudioRead, CapabilityScope::AudioControl]);
        $ctrlClient = new AudioClient(new TcpTransportClient($tcpAddr, $controllerId, $ctrlTrust, 3.0, $loop));

        $obsDevices = null;
        $obsStripDenied = null;
        $ctrlStripOk = null;
        $ctrlMicDenied = null;
        $ctrlLoopbackOk = null;

        try {
            $timeout = $loop->addTimer(5.0, static fn () => $loop->stop());
            all([
                $obsClient->listDevices()->then(static function (array $r) use (&$obsDevices): void {
                    $obsDevices = $r;
                }),
                $obsClient->setStrip('IN1', ['muted' => true])->then(
                    static function (array $r) use (&$obsStripDenied): void {
                        $obsStripDenied = (string) ($r['error'] ?? '');
                    },
                    static function (\Throwable $e) use (&$obsStripDenied): void {
                        $obsStripDenied = $e->getMessage();
                    },
                ),
                $ctrlClient->setStrip('IN1', ['gain_db' => 1.5])->then(static function (array $r) use (&$ctrlStripOk): void {
                    $ctrlStripOk = $r;
                }),
                $ctrlClient->readAudio('mic-1', 16, 48_000, 2)->then(
                    static function (Frame $r) use (&$ctrlMicDenied): void {
                        $ctrlMicDenied = (string) ($r->header['error'] ?? '');
                    },
                    static function (\Throwable $e) use (&$ctrlMicDenied): void {
                        $ctrlMicDenied = $e->getMessage();
                    },
                ),
                $ctrlClient->readAudio('virt-system', 16, 48_000, 2)->then(static function (Frame $r) use (&$ctrlLoopbackOk): void {
                    $ctrlLoopbackOk = $r;
                }),
            ])->finally(static function () use ($loop, $timeout): void {
                $loop->cancelTimer($timeout);
                $loop->stop();
            });

            $loop->run();

            self::assertNotEmpty($audioTcpAddr);
            self::assertTrue($status['audio_listening'] ?? false);

            self::assertTrue($obsDevices['ok'] ?? false);
            self::assertNotEmpty($obsDevices['devices'] ?? []);
            self::assertStringContainsString('audio_control', (string) $obsStripDenied);

            self::assertTrue($ctrlStripOk['ok'] ?? false);
            self::assertSame(1.5, (float) ($ctrlStripOk['strip']['gain_db'] ?? 0.0));

            self::assertStringContainsString('Remote microphone capture is disabled', (string) $ctrlMicDenied);

            self::assertInstanceOf(Frame::class, $ctrlLoopbackOk);
            self::assertTrue($ctrlLoopbackOk->header['ok'] ?? false);
        } finally {
            $hostNode->stop();
        }
    }

    public function testPersistentAudioMixerStateAndDefaultIdleEnginePref(): void
    {
        $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-audio-state-' . bin2hex(random_bytes(4));
        mkdir($tmpDir, 0750, true);
        try {
            $state = new \Valgorithms\Rigmesh\PersistentNodeState($tmpDir);
            $prefs = $state->loadDesktopPrefs();
            self::assertFalse($prefs['audio_engine_enabled']);
            self::assertNull($state->loadAudioMixerState());

            $state->saveDesktopPrefs(['audio_engine_enabled' => true]);
            self::assertTrue($state->loadDesktopPrefs()['audio_engine_enabled']);

            $mixer = AudioMixerEngine::createDefaultStudio('persist-peer');
            $mixer->updateStrip('VIRT1', ['muted' => true, 'source_device_id' => null]);
            $mixer->updateBus('A1', ['muted' => true, 'output_device_id' => 'wasapi:render:custom-headphones']);
            $mixer->updateBus('A2', ['muted' => true, 'output_device_id' => null]);
            $mixer->setRoute('VIRT1', 'A1', false);
            $state->saveAudioMixerState($mixer->exportSnapshot());

            $loaded = $state->loadAudioMixerState();
            self::assertIsArray($loaded);

            $restored = AudioMixerEngine::createDefaultStudio('persist-peer');
            $restored->importSnapshot($loaded);
            self::assertTrue($restored->getStrip('VIRT1')?->muted ?? false);
            self::assertNull($restored->getStrip('VIRT1')?->sourceDeviceId);
            self::assertTrue($restored->getBus('A1')?->muted ?? false);
            self::assertSame('wasapi:render:custom-headphones', $restored->getBus('A1')?->outputDeviceId);
            self::assertTrue($restored->getBus('A2')?->muted ?? false);
            self::assertNull($restored->getBus('A2')?->outputDeviceId);
        } finally {
            self::removeDir($tmpDir);
        }
    }

    public function testNativeBinaryUpdaterHandlesAudioEngineTarget(): void
    {
        $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-audio-bin-upd-' . bin2hex(random_bytes(4));
        mkdir($tmpDir, 0750, true);
        $target = $tmpDir . DIRECTORY_SEPARATOR . 'rigmesh_audio_engine';

        $fetcher = new class implements ReleaseFetcherInterface {
            public string $tag = 'v0.1.0';
            public string $version = '0.1.0';
            public string $payload = 'good-audio-v0.1.0';
            public ?string $shaOverride = null;

            public function fetchLatest(string $repository, bool $allowPrerelease = false, ?string $assetPattern = null): ?ReleaseInfo
            {
                return new ReleaseInfo(
                    repository: $repository,
                    tagName: $this->tag,
                    version: $this->version,
                    assetName: "rigmesh-audio-engine-{$this->tag}-linux-x86_64",
                    assetUrl: 'https://example.invalid/rigmesh_audio_engine',
                    sha256: $this->shaOverride ?? hash('sha256', $this->payload),
                );
            }

            public function downloadToFile(string $url, string $destinationPath): void
            {
                file_put_contents($destinationPath, $this->payload);
            }
        };

        $updater = new NativeBinaryUpdater(
            new AutoUpdater($fetcher),
            $tmpDir,
            OsEnvironment::LinuxNative,
        );

        $targets = [[
            'id' => 'audio_engine',
            'repository' => 'Valgorithms/rigmesh-audio',
            'pattern' => '/rigmesh-audio-engine-.*-linux-x86_64$/',
            'target_path' => $target,
            'type' => 'audio_engine',
            'health_check' => static fn (string $path): bool => str_starts_with((string) file_get_contents($path), 'good-audio-'),
        ]];

        try {
            $r1 = $updater->sync(targetsOverride: $targets);
            self::assertSame(1, $r1['updated_count']);
            self::assertSame('updated', $r1['results']['audio_engine']['status']);
            self::assertSame('good-audio-v0.1.0', file_get_contents($target));
            self::assertSame('0.1.0', trim((string) file_get_contents($target . '.version')));
            if (PHP_OS_FAMILY !== 'Windows') {
                self::assertSame(0755, fileperms($target) & 0777);
            }

            $r2 = $updater->sync(targetsOverride: $targets);
            self::assertSame(0, $r2['updated_count']);
            self::assertSame('up_to_date', $r2['results']['audio_engine']['status']);

            $fetcher->tag = 'v0.2.0';
            $fetcher->version = '0.2.0';
            $fetcher->payload = 'bad-audio-v0.2.0';
            $r3 = $updater->sync(targetsOverride: $targets);
            self::assertSame(0, $r3['updated_count']);
            self::assertSame('rolled_back', $r3['results']['audio_engine']['status']);
            self::assertTrue($r3['results']['audio_engine']['rolled_back']);
            self::assertSame('good-audio-v0.1.0', file_get_contents($target));
            self::assertSame('0.1.0', trim((string) file_get_contents($target . '.version')));
        } finally {
            self::removeDir($tmpDir);
        }
    }

    private static function makeNode(
        LoopInterface $loop,
        ?DeviceIdentity $identity = null,
        ?TrustStore $trustStore = null,
        ?SharePolicy $policy = null,
        ?VirtualAudioDriver $audioDriver = null,
        ?AudioMixerEngine $audioMixer = null,
        ?AudioServer $audioServer = null,
    ): Node {
        $doctor = new EnvDoctor([
            new PhpToolchainProvider(
                policy: new PhpVersionPolicy('8.6.0'),
                versionOverride: '8.6.0',
                loadedExtensionsOverride: ['curl', 'mbstring', 'openssl', 'sockets', 'sodium', 'zip'],
            ),
        ], OsEnvironment::LinuxNative, Provenance::Simulated);

        return new Node(
            doctor: $doctor,
            hardware: new HardwareRegistry([new PhpCpuBackend(OsEnvironment::LinuxNative, Provenance::Simulated)]),
            loop: $loop,
            osEnv: OsEnvironment::LinuxNative,
            provenance: Provenance::Measured,
            identity: $identity,
            trustStore: $trustStore,
            policy: $policy,
            audioDriver: $audioDriver,
            audioMixer: $audioMixer,
            audioServer: $audioServer,
        );
    }

    private static function extractPort(string $uri): int
    {
        $stripped = (string) preg_replace('#^tcp://#i', '', $uri);
        $pos = strrpos($stripped, ':');

        return $pos !== false ? (int) substr($stripped, $pos + 1) : 0;
    }

    private static function ipcRequest(LoopInterface $loop, int $port, Frame $frame, float $timeout = 3.0): ?Frame
    {
        $codec = new FrameCodec();
        $reply = null;
        $timer = $loop->addTimer($timeout, static fn () => $loop->stop());

        (new Connector(['dns' => false, 'timeout' => $timeout], $loop))->connect("127.0.0.1:{$port}")->then(
            static function (ConnectionInterface $conn) use ($codec, $frame, $loop, &$reply): void {
                $buf = '';
                $conn->on('data', static function (string $chunk) use ($conn, $codec, $loop, &$buf, &$reply): void {
                    $buf .= $chunk;
                    $frames = $codec->drain($buf);
                    if ($frames !== []) {
                        $reply = $frames[0];
                        $conn->close();
                        $loop->stop();
                    }
                });
                $conn->write($codec->encode($frame));
            },
            static fn () => $loop->stop(),
        );

        $loop->run();
        $loop->cancelTimer($timer);

        return $reply;
    }

    private static function removeDir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        $it = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::CHILD_FIRST,
        );
        foreach ($it as $entry) {
            if ($entry->isDir() && !$entry->isLink()) {
                @rmdir($entry->getPathname());
            } else {
                @unlink($entry->getPathname());
            }
        }
        @rmdir($dir);
    }
}
