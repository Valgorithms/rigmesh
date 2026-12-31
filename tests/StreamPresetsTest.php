<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use PHPUnit\Framework\TestCase;
use React\EventLoop\Factory as LoopFactory;
use React\Promise\Deferred;
use React\Socket\ConnectionInterface;
use React\Socket\Connector;
use Valgorithms\Rigmesh\DesktopAppBridge;
use Valgorithms\Rigmesh\LiveVideoStreamer;
use Valgorithms\Rigmesh\PersistentNodeState;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Stream\Model\VideoCodec;
use Valgorithms\Rigmesh\Stream\StreamPresets;
use Valgorithms\Rigmesh\ViewerWebBridge;

final class StreamPresetsTest extends TestCase
{
    public function testByondPixelCrispAndSmoothDefaultMetadata(): void
    {
        $crisp = StreamPresets::byondPixelCrisp();
        self::assertSame(StreamPresets::SCHEMA, $crisp['schema']);
        self::assertSame('byond-pixel-crisp', $crisp['id']);
        self::assertSame('Pixel-Crisp (BYOND / 2D)', $crisp['label']);
        self::assertSame(60, $crisp['fps']);
        self::assertSame('nearest', $crisp['filter']);
        self::assertSame('pixelated', $crisp['image_rendering']);
        self::assertTrue($crisp['integer_scale']);
        self::assertSame(32, $crisp['tile_size_hint']);
        self::assertTrue($crisp['audio']);
        self::assertSame('ima-adpcm', $crisp['audio_codec']);
        self::assertSame(48_000, $crisp['audio_sample_rate_hz']);
        self::assertSame('wasapi', $crisp['audio_backend']);
        self::assertTrue($crisp['direct_input']);
        self::assertSame('pc', $crisp['input_mode']);
        self::assertLessThanOrEqual(StreamPresets::MAX_BITRATE_KBPS, $crisp['bitrate_kbps']);
        self::assertSame(Provenance::Untested->value, $crisp['provenance']);

        $smooth = StreamPresets::smoothDefault();
        self::assertSame('smooth-default', $smooth['id']);
        self::assertSame(30, $smooth['fps']);
        self::assertSame('linear', $smooth['filter']);
        self::assertFalse($smooth['integer_scale']);
        self::assertFalse($smooth['audio']);
        self::assertTrue($smooth['direct_input']);
        self::assertSame(Provenance::Untested->value, $smooth['provenance']);

        $all = StreamPresets::all();
        self::assertArrayHasKey('smooth-default', $all);
        self::assertArrayHasKey('byond-pixel-crisp', $all);
        self::assertSame($crisp, StreamPresets::find('  BYOND-PIXEL-CRISP  '));
        self::assertNull(StreamPresets::find('nonexistent-preset'));
        self::assertSame('smooth-default', StreamPresets::normalizePresetId('bogus'));
        self::assertSame('byond-pixel-crisp', StreamPresets::normalizePresetId('byond-pixel-crisp'));
        self::assertSame('nearest', StreamPresets::normalizeFilter('NEAREST'));
        self::assertSame('linear', StreamPresets::normalizeFilter('bicubic'));

        $profile = StreamPresets::toStreamProfile('byond-pixel-crisp', 640, 480);
        self::assertSame(640, $profile->width);
        self::assertSame(480, $profile->height);
        self::assertSame(60, $profile->fps);
        self::assertSame(StreamPresets::PIXEL_CRISP_BITRATE_KBPS, $profile->bitrateKbps);
        self::assertSame(VideoCodec::H264, $profile->videoCodec);
        self::assertSame(48_000, $profile->audioSampleRateHz);

        $clamped = StreamPresets::toStreamProfile([
            'width' => 99999,
            'height' => 10,
            'fps' => 999,
            'bitrate_kbps' => 999_999,
        ]);
        self::assertSame(StreamPresets::MAX_WIDTH, $clamped->width);
        self::assertSame(StreamPresets::MIN_HEIGHT, $clamped->height);
        self::assertSame(StreamPresets::MAX_FPS, $clamped->fps);
        self::assertSame(StreamPresets::MAX_BITRATE_KBPS, $clamped->bitrateKbps);
    }

    public function testLiveVideoStreamerFfmpegPixelCrispScaling(): void
    {
        $profile = StreamPresets::toStreamProfile('byond-pixel-crisp');

        $defaultCmd = LiveVideoStreamer::buildFfmpegCommand(
            'tcp://127.0.0.1:12345',
            $profile,
            OsEnvironment::LinuxNative,
            'libx264',
            'x11grab',
        );
        $defaultVf = $defaultCmd[array_search('-vf', $defaultCmd, true) + 1];
        self::assertStringContainsString('flags=bilinear', $defaultVf);

        $crispCmd = LiveVideoStreamer::buildFfmpegCommand(
            'tcp://127.0.0.1:12345',
            $profile,
            OsEnvironment::LinuxNative,
            'libx264',
            'x11grab',
            drawMouse: true,
            pixelCrisp: true,
        );
        $crispVf = $crispCmd[array_search('-vf', $crispCmd, true) + 1];
        self::assertStringContainsString('flags=neighbor', $crispVf);

        $cudaCrispCmd = LiveVideoStreamer::buildFfmpegCommand(
            'tcp://127.0.0.1:12345',
            $profile,
            OsEnvironment::Windows,
            'h264_nvenc',
            LiveVideoStreamer::CAPTURE_DDAGRAB_CUDA,
            drawMouse: false,
            pixelCrisp: true,
        );
        $cudaFc = $cudaCrispCmd[array_search('-filter_complex', $cudaCrispCmd, true) + 1];
        self::assertStringContainsString('interp_algo=nearest:format=nv12', $cudaFc);
    }

    public function testPersistentNodeStatePersistsPresetPrefs(): void
    {
        $stateDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-preset-prefs-' . bin2hex(random_bytes(4));
        mkdir($stateDir, 0700, true);
        try {
            $state = new PersistentNodeState($stateDir);
            $defaults = $state->loadDesktopPrefs();
            self::assertSame('smooth-default', $defaults['default_preset']);
            self::assertSame('linear', $defaults['default_filter']);
            self::assertFalse($defaults['integer_scale']);

            $state->saveDesktopPrefs([
                'default_preset' => 'byond-pixel-crisp',
                'default_filter' => 'nearest',
                'integer_scale' => true,
                'default_fps' => 60,
                'default_bitrate_kbps' => 20_000,
            ]);
            $saved = $state->loadDesktopPrefs();
            self::assertSame('byond-pixel-crisp', $saved['default_preset']);
            self::assertSame('nearest', $saved['default_filter']);
            self::assertTrue($saved['integer_scale']);
            self::assertSame(60, $saved['default_fps']);
            self::assertSame(20_000, $saved['default_bitrate_kbps']);

            $state->saveDesktopPrefs([
                'default_preset' => 'unknown-preset',
                'default_filter' => 'unknown-filter',
            ]);
            $sanitized = $state->loadDesktopPrefs();
            self::assertSame('smooth-default', $sanitized['default_preset']);
            self::assertSame('linear', $sanitized['default_filter']);
        } finally {
            $this->removeDir($stateDir);
        }
    }

    public function testViewerAndDesktopBridgesExposePresetsApiAndApplyState(): void
    {
        $stateDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-preset-bridges-' . bin2hex(random_bytes(4));
        mkdir($stateDir, 0700, true);
        $loop = LoopFactory::create();
        try {
            $state = new PersistentNodeState($stateDir);
            $id = $state->loadOrCreateIdentity();
            $trust = new TrustStore();

            $viewer = new ViewerWebBridge($id, $trust, $state, $loop, OsEnvironment::LinuxNative, sessionToken: 'v-tok');
            $applied = $viewer->applyPreset('byond-pixel-crisp', 640, 480);
            self::assertIsArray($applied);
            self::assertSame('byond-pixel-crisp', $applied['id']);
            $status = $viewer->statusPayload();
            self::assertSame('byond-pixel-crisp', $status['preset']);
            self::assertSame('nearest', $status['filter']);
            self::assertTrue($status['integer_scale']);
            self::assertNull($viewer->applyPreset('does-not-exist'));

            $viewer->setRenderOptions('smooth-default', 'linear', false);
            $viewer->handleControlMessage(['type' => 'connect', 'target' => 'invalid-no-port', 'preset' => 'byond-pixel-crisp']);
            $afterCtrl = $viewer->statusPayload();
            self::assertSame('byond-pixel-crisp', $afterCtrl['preset']);
            self::assertSame('nearest', $afterCtrl['filter']);
            self::assertTrue($afterCtrl['integer_scale']);

            $vInfo = $viewer->start(0);
            $desktop = new DesktopAppBridge($id, $trust, $state, $viewer, $loop, '0.17.0', 'test-pc', OsEnvironment::LinuxNative, [], 'd-tok');
            $dInfo = $desktop->start(0);

            $connector = new Connector(['dns' => false], $loop);
            $fetch = static function (int $port, string $path) use ($connector) {
                return $connector->connect("127.0.0.1:{$port}")->then(static function (ConnectionInterface $conn) use ($port, $path) {
                    $d = new Deferred();
                    $buf = '';
                    $conn->on('data', static function (string $chunk) use (&$buf): void {
                        $buf .= $chunk;
                    });
                    $conn->on('close', static function () use (&$buf, $d): void {
                        $d->resolve($buf);
                    });
                    $conn->write("GET {$path} HTTP/1.1\r\nHost: 127.0.0.1:{$port}\r\nConnection: close\r\n\r\n");

                    return $d->promise();
                });
            };

            $responses = [];
            $loop->addTimer(3.0, static fn () => $loop->stop());
            $fetch($vInfo['port'], '/api/presets')
                ->then(static function (string $r) use (&$responses, $fetch, $vInfo) {
                    $responses['viewer_no_tok'] = $r;

                    return $fetch($vInfo['port'], '/api/presets?token=v-tok');
                })
                ->then(static function (string $r) use (&$responses, $fetch, $dInfo) {
                    $responses['viewer_ok'] = $r;

                    return $fetch($dInfo['port'], '/api/presets?token=d-tok');
                })
                ->then(static function (string $r) use (&$responses, $loop): void {
                    $responses['desktop_ok'] = $r;
                    $loop->stop();
                });

            $loop->run();
            $desktop->close();

            self::assertStringStartsWith('HTTP/1.1 403 Forbidden', $responses['viewer_no_tok'] ?? '');
            self::assertStringStartsWith('HTTP/1.1 200 OK', $responses['viewer_ok'] ?? '');
            self::assertStringStartsWith('HTTP/1.1 200 OK', $responses['desktop_ok'] ?? '');

            foreach (['viewer_ok', 'desktop_ok'] as $key) {
                $parts = explode("\r\n\r\n", $responses[$key], 2);
                $decoded = json_decode($parts[1] ?? '', true);
                self::assertIsArray($decoded);
                self::assertSame(StreamPresets::SCHEMA, $decoded['schema'] ?? null);
                self::assertSame('nearest', $decoded['presets']['byond-pixel-crisp']['filter'] ?? null);
                self::assertSame(60, $decoded['presets']['byond-pixel-crisp']['fps'] ?? null);
            }
        } finally {
            $this->removeDir($stateDir);
        }
    }

    public function testCliViewPresetFlagAndInvalidPresetRejection(): void
    {
        $stateDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-cli-preset-' . bin2hex(random_bytes(4));
        mkdir($stateDir, 0700, true);
        $stderrFile = $stateDir . DIRECTORY_SEPARATOR . 'stderr.log';
        $bin = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'bin' . DIRECTORY_SEPARATOR . 'rigmesh';

        try {
            $pipes = [];
            $proc = proc_open(
                [PHP_BINARY, $bin, '--state-dir', $stateDir, 'view', '--port', '0', '--preset', 'byond-pixel-crisp'],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['file', $stderrFile, 'w']],
                $pipes,
                dirname(__DIR__),
                null,
                ['bypass_shell' => true],
            );
            self::assertIsResource($proc);
            fclose($pipes[0]);
            $readyLine = null;
            while (($line = fgets($pipes[1])) !== false) {
                if (str_contains($line, 'rigmesh.viewer.ready.v1')) {
                    $readyLine = trim($line);
                    break;
                }
            }
            proc_terminate($proc);
            @fclose($pipes[1]);
            proc_close($proc);

            self::assertNotNull($readyLine);
            $decoded = json_decode($readyLine, true);
            self::assertSame('byond-pixel-crisp', $decoded['preset'] ?? null);

            $badPipes = [];
            $badProc = proc_open(
                [PHP_BINARY, $bin, '--state-dir', $stateDir, 'view', '--port', '0', '--preset', 'invalid-mode'],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                $badPipes,
                dirname(__DIR__),
                null,
                ['bypass_shell' => true],
            );
            self::assertIsResource($badProc);
            fclose($badPipes[0]);
            $badErr = (string) stream_get_contents($badPipes[2]);
            fclose($badPipes[1]);
            fclose($badPipes[2]);
            $exitCode = proc_close($badProc);

            self::assertSame(1, $exitCode);
            self::assertStringContainsString('Unknown preset', $badErr);
        } finally {
            $this->removeDir($stateDir);
        }
    }

    /**
     * @return list<array{0: string}>
     */
    public static function viewerHtmlProvider(): array
    {
        return [
            'ViewerUi.html' => [dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'ViewerUi.html'],
            'DesktopUi.html' => [dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'DesktopUi.html'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('viewerHtmlProvider')]
    public function testEmbeddedViewerHtmlContainsCrispControlsNoHardcodedIpsAndNoUnescapedStats(string $htmlPath): void
    {
        self::assertFileExists($htmlPath);
        $html = (string) file_get_contents($htmlPath);

        self::assertStringContainsString('Pixel-Crisp (BYOND / 2D)', $html);
        self::assertStringContainsString('id="pixelCrispBtn"', $html);
        self::assertStringContainsString('id="intScaleBtn"', $html);
        self::assertStringContainsString('gl.NEAREST', $html);
        self::assertStringContainsString('gl.LINEAR', $html);
        self::assertStringContainsString('gl.TEXTURE_MIN_FILTER', $html);
        self::assertStringContainsString('gl.TEXTURE_MAG_FILTER', $html);
        self::assertStringContainsString('image-rendering: pixelated;', $html);
        self::assertStringContainsString('video.pixelated', $html);
        self::assertStringContainsString('computeIntegerFitRect', $html);
        self::assertStringContainsString('imageSmoothingEnabled', $html);
        self::assertStringContainsString("'byond-pixel-crisp'", $html);
        self::assertStringContainsString('fps: 60', $html);
        self::assertStringContainsString('bitrate: 20000', $html);
        self::assertStringContainsString('audio: true', $html);
        self::assertStringContainsString('directInput: true', $html);
        self::assertStringContainsString("inputMode: 'pc'", $html);
        self::assertStringContainsString('esc(st.width)', $html);
        self::assertStringContainsString('esc(hidLabel)', $html);

        // Ensure no hardcoded IPv4 literals appear in viewer HTML/JS.
        self::assertSame(
            0,
            preg_match('/\b(?:\d{1,3}\.){3}\d{1,3}\b/', $html),
            'Unexpected hardcoded IPv4 literal found in ' . basename($htmlPath),
        );

        // Ensure status innerHTML lines escape every interpolated value via esc(...).
        preg_match_all('/\.innerHTML\s*=\s*`([^`]*)`/', $html, $innerHtmlMatches);
        foreach ($innerHtmlMatches[1] as $tpl) {
            if (str_contains($tpl, 'LIVE')) {
                self::assertStringNotContainsString('${st.', $tpl);
                self::assertStringNotContainsString('${hidLabel}', $tpl);
                self::assertStringNotContainsString('${videoRenderer.name}', $tpl);
            }
        }

        // Syntax-check every extracted inline <script> block and test integer-scale math via node.
        $nodeBin = $this->findNodeBinary();
        if ($nodeBin === null) {
            self::markTestSkipped('node binary unavailable for inline <script> syntax check (untested).');
        }

        preg_match_all('/<script\b[^>]*>(.*?)<\/script>/is', $html, $matches);
        self::assertNotEmpty($matches[1], 'Expected at least one inline <script> block.');

        $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-js-check-' . bin2hex(random_bytes(4));
        mkdir($tmpDir, 0700, true);
        file_put_contents($tmpDir . DIRECTORY_SEPARATOR . 'package.json', '{"type":"commonjs"}');
        try {
            foreach ($matches[1] as $idx => $scriptBody) {
                $jsFile = $tmpDir . DIRECTORY_SEPARATOR . "script_{$idx}.js";
                file_put_contents($jsFile, $scriptBody);
                $pipes = [];
                $proc = proc_open(
                    [$nodeBin, '--check', $jsFile],
                    [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                    $pipes,
                    $tmpDir,
                    null,
                    ['bypass_shell' => true],
                );
                self::assertIsResource($proc);
                fclose($pipes[0]);
                $stdout = (string) stream_get_contents($pipes[1]);
                $stderr = (string) stream_get_contents($pipes[2]);
                fclose($pipes[1]);
                fclose($pipes[2]);
                $code = proc_close($proc);
                self::assertSame(0, $code, "node --check failed for {$htmlPath} script #{$idx}: {$stdout}{$stderr}");
            }

            $fnPos = strpos($html, 'function computeIntegerFitRect(');
            self::assertNotFalse($fnPos, 'Expected computeIntegerFitRect function in ' . basename($htmlPath));
            $fnChunk = substr($html, $fnPos, 1100);
            $endMarker = strpos($fnChunk, "\n  function ");
            $fnCode = $endMarker !== false ? substr($fnChunk, 0, $endMarker) : $fnChunk;

            $evalFile = $tmpDir . DIRECTORY_SEPARATOR . 'intscale_check.js';
            file_put_contents($evalFile, $fnCode . "\n" . <<<'JS'
const assert = require('assert');
// 640x480 DreamSeeker viewport inside 1600x1000 stage => exact 2x (1280x960) letterbox
const r1 = computeIntegerFitRect(1600, 1000, 640, 480, true);
assert.deepStrictEqual(r1, { width: 1280, height: 960, offsetX: 160, offsetY: 20, scale: 2, integer: true });
// Exact 1:1 viewport
const r2 = computeIntegerFitRect(1280, 720, 1280, 720, true);
assert.deepStrictEqual(r2, { width: 1280, height: 720, offsetX: 0, offsetY: 0, scale: 1, integer: true });
// Viewport smaller than source falls back to aspect-preserving fit
const r3 = computeIntegerFitRect(1280, 720, 1920, 1080, true);
assert.strictEqual(r3.width, 1280);
assert.strictEqual(r3.height, 720);
assert.strictEqual(r3.integer, false);
// Integer scale disabled preserves aspect fit
const r4 = computeIntegerFitRect(1600, 1000, 640, 480, false);
assert.strictEqual(r4.integer, false);
assert.strictEqual(r4.height, 1000);
assert.strictEqual(r4.width, 1333);
console.log('INT_SCALE_OK');
JS);
            $pipes = [];
            $proc = proc_open(
                [$nodeBin, $evalFile],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                $pipes,
                $tmpDir,
                null,
                ['bypass_shell' => true],
            );
            self::assertIsResource($proc);
            fclose($pipes[0]);
            $stdout = (string) stream_get_contents($pipes[1]);
            $stderr = (string) stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            $code = proc_close($proc);
            self::assertSame(0, $code, "computeIntegerFitRect runtime check failed: {$stderr}");
            self::assertStringContainsString('INT_SCALE_OK', $stdout);
        } finally {
            $this->removeDir($tmpDir);
        }
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('viewerHtmlProvider')]
    public function testViewerZoomPanAndZoomedPointerMapping(string $htmlPath): void
    {
        self::assertFileExists($htmlPath);
        $html = (string) file_get_contents($htmlPath);

        self::assertStringContainsString('id="zoomOutBtn"', $html);
        self::assertStringContainsString('id="zoomResetBtn"', $html);
        self::assertStringContainsString('id="zoomInBtn"', $html);
        self::assertStringContainsString('id="panModeBtn"', $html);
        self::assertStringContainsString('touch-action: none;', $html);
        self::assertStringContainsString('transform-origin: center center;', $html);
        self::assertStringContainsString('computeClampedViewport', $html);
        self::assertStringContainsString('computeZoomAroundPoint', $html);
        self::assertStringContainsString('computePinchViewportUpdate', $html);
        self::assertStringContainsString('mapClientPointToAbs', $html);

        $nodeBin = $this->findNodeBinary();
        if ($nodeBin === null) {
            self::markTestSkipped('node binary unavailable for zoom/pan math check (untested).');
        }

        $extractFn = static function (string $name) use ($html, $htmlPath): string {
            $marker = "function {$name}(";
            $pos = strpos($html, $marker);
            self::assertNotFalse($pos, "Missing {$marker} in " . basename($htmlPath));
            $chunk = substr($html, $pos, 4000);
            $next = strpos($chunk, "\n  function ");
            return $next !== false ? substr($chunk, 0, $next) : $chunk;
        };

        $fnBlock = implode("\n\n", [
            'const MIN_VIEW_ZOOM = 1.0;',
            'const MAX_VIEW_ZOOM = 6.0;',
            $extractFn('computeClampedViewport'),
            $extractFn('computeZoomAroundPoint'),
            $extractFn('computePinchViewportUpdate'),
            $extractFn('mapClientPointToAbs'),
        ]);

        $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-zoom-check-' . bin2hex(random_bytes(4));
        mkdir($tmpDir, 0700, true);
        file_put_contents($tmpDir . DIRECTORY_SEPARATOR . 'package.json', '{"type":"commonjs"}');
        try {
            $evalFile = $tmpDir . DIRECTORY_SEPARATOR . 'zoom_check.js';
            file_put_contents($evalFile, $fnBlock . "\n" . <<<'JS'
const assert = require('assert');
const approx = (a, b, eps = 0.05) => assert.ok(Math.abs(a - b) <= eps, `expected ${a} ≈ ${b}`);

// 1. zoom <= 1 resets pan to (0, 0).
assert.deepStrictEqual(computeClampedViewport(1.0, 120, -80, 390, 750, 390, 219), { zoom: 1.0, panX: 0.0, panY: 0.0 });
assert.deepStrictEqual(computeClampedViewport(0.5, 50, 50, 390, 750, 390, 219), { zoom: 1.0, panX: 0.0, panY: 0.0 });

// 2. Portrait phone (390x750) displaying 16:9 desktop (390x219).
const z2 = computeClampedViewport(2.0, 999, -999, 390, 750, 390, 219);
approx(z2.zoom, 2.0);
approx(z2.panX, 195.0);
approx(z2.panY, 0.0);

const z2neg = computeClampedViewport(2.0, -999, 999, 390, 750, 390, 219);
approx(z2neg.panX, -195.0);
approx(z2neg.panY, 0.0);

const z4 = computeClampedViewport(4.0, 999, -999, 390, 750, 390, 219);
approx(z4.panX, 585.0);
approx(z4.panY, -63.0);

// 3. computeZoomAroundPoint keeps cursor focal point stationary (within clamp bounds).
const stageRect = { left: 0, top: 0, width: 1000, height: 600 };
const focusX = 750, focusY = 200;
const state0 = { zoom: 1.0, panX: 0.0, panY: 0.0 };
const state1 = computeZoomAroundPoint(state0, 3.0, focusX, focusY, stageRect, 1000, 562.5);
const cx = stageRect.left + stageRect.width / 2;
const cy = stageRect.top + stageRect.height / 2;
// Canvas-space coordinate under (focusX, focusY) before vs after zoom:
const beforeX = (focusX - cx - state0.panX) / state0.zoom;
const beforeY = (focusY - cy - state0.panY) / state0.zoom;
const afterX = (focusX - cx - state1.panX) / state1.zoom;
const afterY = (focusY - cy - state1.panY) / state1.zoom;
approx(beforeX, afterX, 0.1);
approx(beforeY, afterY, 0.1);

// 4. Simultaneous pinch zoom + two-finger pan keeps pinned point under moving midpoint.
const pStart = { zoom: 1.0, panX: 0.0, panY: 0.0 };
const prevP1 = { x: 420, y: 280 }, prevP2 = { x: 580, y: 320 }; // dist ~164.9, mid (500,300)
const currP1 = { x: 320, y: 230 }, currP2 = { x: 640, y: 310 }; // dist ~329.8 (2x), mid (480,270)
const pNext = computePinchViewportUpdate(pStart, prevP1, prevP2, currP1, currP2, stageRect, 1000, 562.5);
approx(pNext.zoom, 2.0, 0.01);
const prevMidX = (prevP1.x + prevP2.x) / 2, prevMidY = (prevP1.y + prevP2.y) / 2;
const currMidX = (currP1.x + currP2.x) / 2, currMidY = (currP1.y + currP2.y) / 2;
approx((prevMidX - cx - pStart.panX) / pStart.zoom, (currMidX - cx - pNext.panX) / pNext.zoom, 0.1);
approx((prevMidY - cy - pStart.panY) / pStart.zoom, (currMidY - cy - pNext.panY) / pNext.zoom, 0.1);

// 5. mapClientPointToAbs accuracy across 1x, 2.5x zoomed+panned, and 4x corner-panned.
// 1x center of 1280x720 fitted inside 1280x720 stage.
assert.deepStrictEqual(mapClientPointToAbs(640, 360, { left: 0, top: 0, width: 1280, height: 720 }, 1280, 720, 'fit', false), { x: 32768, y: 32768 });

// 2.5x zoomed + panned left by 100, up by 50 (transform-origin center).
const rect25 = { left: (1280 - 1280 * 2.5) / 2 + 100, top: (720 - 720 * 2.5) / 2 + 50, width: 1280 * 2.5, height: 720 * 2.5 };
const topLeftAbs = mapClientPointToAbs(rect25.left, rect25.top, rect25, 1280, 720, 'fit', false);
assert.deepStrictEqual(topLeftAbs, { x: 0, y: 0 });
const midTap = mapClientPointToAbs(rect25.left + rect25.width * 0.25, rect25.top + rect25.height * 0.75, rect25, 1280, 720, 'fit', false);
assert.deepStrictEqual(midTap, { x: Math.round(0.25 * 65535), y: Math.round(0.75 * 65535) });

// 4x corner-panned on 390x750 phone showing 1280x720 (draw=390x219.375 inside 390x750 canvas).
const phoneStageW = 390, phoneStageH = 750, z = 4;
const maxPx = (390 * z - phoneStageW) / 2;
const maxPy = (219.375 * z - phoneStageH) / 2;
// Panned to top-left corner (+maxPx, +maxPy): transformed canvas rect.
const rectTL = {
  left: (phoneStageW - phoneStageW * z) / 2 + maxPx,
  top: (phoneStageH - phoneStageH * z) / 2 + maxPy,
  width: phoneStageW * z,
  height: phoneStageH * z,
};
// Drawn video inside transformed canvas starts at offsetY = (rectTL.height - drawH) / 2.
const drawHTL = rectTL.width / (1280 / 720);
const offYTL = (rectTL.height - drawHTL) / 2;
assert.deepStrictEqual(mapClientPointToAbs(0, 0, rectTL, 1280, 720, 'fit', false), { x: 0, y: 0 });
approx(rectTL.top + offYTL, 0, 0.1);

// Panned to bottom-right corner (-maxPx, -maxPy): screen (390, 750) maps to (65535, 65535).
const rectBR = {
  left: (phoneStageW - phoneStageW * z) / 2 - maxPx,
  top: (phoneStageH - phoneStageH * z) / 2 - maxPy,
  width: phoneStageW * z,
  height: phoneStageH * z,
};
assert.deepStrictEqual(mapClientPointToAbs(390, 750, rectBR, 1280, 720, 'fit', false), { x: 65535, y: 65535 });

console.log('ZOOM_PAN_OK');
JS);
            $pipes = [];
            $proc = proc_open(
                [$nodeBin, $evalFile],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                $pipes,
                $tmpDir,
                null,
                ['bypass_shell' => true],
            );
            self::assertIsResource($proc);
            fclose($pipes[0]);
            $stdout = (string) stream_get_contents($pipes[1]);
            $stderr = (string) stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            $code = proc_close($proc);
            self::assertSame(0, $code, "zoom/pan runtime check failed for " . basename($htmlPath) . ": {$stderr}");
            self::assertStringContainsString('ZOOM_PAN_OK', $stdout);
        } finally {
            $this->removeDir($tmpDir);
        }
    }

    private function findNodeBinary(): ?string
    {
        $candidates = PHP_OS_FAMILY === 'Windows' ? ['node.exe', 'node'] : ['node'];
        $pathEnv = (string) getenv('PATH');
        foreach (explode(PATH_SEPARATOR, $pathEnv) as $dir) {
            $dir = trim($dir);
            if ($dir === '') {
                continue;
            }
            foreach ($candidates as $name) {
                $full = $dir . DIRECTORY_SEPARATOR . $name;
                if (is_file($full)) {
                    return $full;
                }
            }
        }

        return null;
    }

    private function removeDir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        $items = scandir($dir);
        if (is_array($items)) {
            foreach ($items as $item) {
                if ($item === '.' || $item === '..') {
                    continue;
                }
                $p = $dir . DIRECTORY_SEPARATOR . $item;
                if (is_dir($p)) {
                    $this->removeDir($p);
                } else {
                    @unlink($p);
                }
            }
        }
        @rmdir($dir);
    }
}
