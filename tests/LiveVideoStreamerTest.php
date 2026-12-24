<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use PHPUnit\Framework\TestCase;
use React\EventLoop\Factory as LoopFactory;
use Valgorithms\Rigmesh\Env\HostOsDetector;
use Valgorithms\Rigmesh\LiveVideoStreamer;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Stream\Capture\NativeCaptureProbe;
use Valgorithms\Rigmesh\Stream\Model\EncodedFrame;
use Valgorithms\Rigmesh\Stream\Model\StreamProfile;
use Valgorithms\Rigmesh\Stream\Model\VideoCodec;

final class LiveVideoStreamerTest extends TestCase
{
    public function testMultiSliceAccessUnitsAreMergedIntoSingleFrame(): void
    {
        $spsNal = "\x67\x42\xC0\x1F\x95\xA0";
        $ppsNal = "\x68\xCE\x3C\x80";
        // ITU-T H.264 §7.3.3: MSB=1 (e.g. 0x88, 0x9A) encodes first_mb_in_slice=0 (first slice of picture);
        // MSB=0 (e.g. 0x40, 0x20, 0x22) encodes subsequent slices of the same picture.
        $idrSlice1 = "\x65\x88\x84\x00\x11";
        $idrSlice2 = "\x65\x40\xAA\xBB\x22";
        $idrSlice3 = "\x65\x20\xCC\xDD\x33";
        $pSlice1 = "\x41\x9A\x24\x6C\x44";
        $pSlice2 = "\x41\x22\xEE\xFF\x55";
        $aud = "\x09\x10";

        $wire = "\x00\x00\x00\x01{$spsNal}"
            . "\x00\x00\x00\x01{$ppsNal}"
            . "\x00\x00\x00\x01{$idrSlice1}"
            . "\x00\x00\x00\x01{$idrSlice2}"
            . "\x00\x00\x00\x01{$idrSlice3}"
            . "\x00\x00\x00\x01{$pSlice1}"
            . "\x00\x00\x00\x01{$pSlice2}"
            . "\x00\x00\x00\x01{$aud}";

        $buf = '';
        $sps = '';
        $pps = '';
        $pendingAu = '';
        $pendingKey = false;
        $units = [];

        for ($i = 0; $i < strlen($wire); $i += 5) {
            $buf .= substr($wire, $i, 5);
            $units = [
                ...$units,
                ...LiveVideoStreamer::extractH264AccessUnits($buf, $sps, $pps, $pendingAu, $pendingKey),
            ];
        }
        $flushed = LiveVideoStreamer::flushPendingAccessUnit($pendingAu, $pendingKey, $sps, $pps);
        if ($flushed !== null) {
            $units[] = $flushed;
        }

        self::assertCount(2, $units);
        self::assertTrue($units[0]['is_keyframe']);
        self::assertSame(1, substr_count($units[0]['payload'], $spsNal));
        self::assertSame(1, substr_count($units[0]['payload'], $ppsNal));
        self::assertStringContainsString($idrSlice1, $units[0]['payload']);
        self::assertStringContainsString($idrSlice2, $units[0]['payload']);
        self::assertStringContainsString($idrSlice3, $units[0]['payload']);
        self::assertStringNotContainsString($pSlice1, $units[0]['payload']);

        self::assertFalse($units[1]['is_keyframe']);
        self::assertStringContainsString($pSlice1, $units[1]['payload']);
        self::assertStringContainsString($pSlice2, $units[1]['payload']);
        self::assertStringNotContainsString($idrSlice1, $units[1]['payload']);
        self::assertSame('', $pendingAu);
        self::assertFalse($pendingKey);
    }

    public function testBuildFfmpegCommandEnforcesSingleSliceAndAud(): void
    {
        $profile = new StreamProfile(1280, 720, 30, 4000, VideoCodec::H264);

        $x264Cmd = LiveVideoStreamer::buildFfmpegCommand('tcp://127.0.0.1:12345', $profile, OsEnvironment::Windows, 'libx264', 'gdigrab');
        $x264ParamsIdx = array_search('-x264-params', $x264Cmd, true);
        self::assertIsInt($x264ParamsIdx);
        self::assertSame(
            'repeat-headers=1:bframes=0:scenecut=0:slices=1:sliced-threads=0:aud=1',
            $x264Cmd[$x264ParamsIdx + 1] ?? null,
        );
        $bufIdx = array_search('-bufsize', $x264Cmd, true);
        self::assertIsInt($bufIdx);
        self::assertSame('1000k', $x264Cmd[$bufIdx + 1] ?? null);
        self::assertSame('nobuffer', $x264Cmd[array_search('-fflags', $x264Cmd, true) + 1] ?? null);
        self::assertSame('low_delay', $x264Cmd[array_search('-flags', $x264Cmd, true) + 1] ?? null);
        self::assertSame('1', $x264Cmd[array_search('-flush_packets', $x264Cmd, true) + 1] ?? null);
        self::assertSame('0', $x264Cmd[array_search('-max_delay', $x264Cmd, true) + 1] ?? null);
        self::assertSame('baseline', $x264Cmd[array_search('-profile:v', $x264Cmd, true) + 1] ?? null);
        $x264Vf = (string) ($x264Cmd[array_search('-vf', $x264Cmd, true) + 1] ?? '');
        self::assertSame(1, substr_count($x264Vf, 'scale='));
        self::assertStringContainsString('force_divisible_by=2:flags=bilinear,format=yuv420p', $x264Vf);
        self::assertSame('4', $x264Cmd[array_search('-filter_threads', $x264Cmd, true) + 1] ?? null);
        self::assertSame('ddagrab', LiveVideoStreamer::resolveDefaultCaptureSource(OsEnvironment::Windows, true));

        $highProfile = new StreamProfile(1280, 720, 30, 12000, VideoCodec::H264);
        $nvencCmd = LiveVideoStreamer::buildFfmpegCommand('tcp://127.0.0.1:12345', $highProfile, OsEnvironment::Windows, 'h264_nvenc', 'gdigrab');
        self::assertSame('baseline', $nvencCmd[array_search('-profile:v', $nvencCmd, true) + 1] ?? null);
        $nvencVf = (string) ($nvencCmd[array_search('-vf', $nvencCmd, true) + 1] ?? '');
        self::assertSame(1, substr_count($nvencVf, 'scale='));
        self::assertStringContainsString('force_divisible_by=2:flags=bilinear,format=nv12', $nvencVf);
        self::assertSame('4', $nvencCmd[array_search('-filter_threads', $nvencCmd, true) + 1] ?? null);
        $audIdx = array_search('-aud', $nvencCmd, true);
        self::assertIsInt($audIdx);
        self::assertSame('1', $nvencCmd[$audIdx + 1] ?? null);
        $lookaheadIdx = array_search('-rc-lookahead', $nvencCmd, true);
        self::assertIsInt($lookaheadIdx);
        self::assertSame('0', $nvencCmd[$lookaheadIdx + 1] ?? null);
        $nvBufIdx = array_search('-bufsize', $nvencCmd, true);
        self::assertIsInt($nvBufIdx);
        self::assertSame('3000k', $nvencCmd[$nvBufIdx + 1] ?? null);

        $ddaProfile = new StreamProfile(1920, 1080, 60, 12000, VideoCodec::H264);
        $ddaCmd = LiveVideoStreamer::buildFfmpegCommand('tcp://127.0.0.1:12345', $ddaProfile, OsEnvironment::Windows, 'h264_nvenc', 'ddagrab');
        $fcIdx = array_search('-filter_complex', $ddaCmd, true);
        self::assertIsInt($fcIdx);
        $ddaFc = (string) ($ddaCmd[$fcIdx + 1] ?? '');
        self::assertSame(1, substr_count($ddaFc, 'scale='));
        self::assertStringContainsString('ddagrab=framerate=60:draw_mouse=1,hwdownload,format=bgra,scale=', $ddaFc);
        self::assertStringContainsString('force_divisible_by=2:flags=bilinear,format=nv12', $ddaFc);
        self::assertSame('4', $ddaCmd[array_search('-filter_complex_threads', $ddaCmd, true) + 1] ?? null);
        self::assertFalse(array_search('-probesize', $ddaCmd, true));
        self::assertFalse(array_search('-analyzeduration', $ddaCmd, true));
        self::assertSame('nobuffer', $ddaCmd[array_search('-fflags', $ddaCmd, true) + 1] ?? null);
        self::assertSame('low_delay', $ddaCmd[array_search('-flags', $ddaCmd, true) + 1] ?? null);

        $ddaNoMouseCmd = LiveVideoStreamer::buildFfmpegCommand('tcp://127.0.0.1:12345', $ddaProfile, OsEnvironment::Windows, 'h264_nvenc', 'ddagrab', drawMouse: false);
        self::assertStringContainsString('ddagrab=framerate=60:draw_mouse=0,', (string) ($ddaNoMouseCmd[array_search('-filter_complex', $ddaNoMouseCmd, true) + 1] ?? ''));
        $gdiNoMouseCmd = LiveVideoStreamer::buildFfmpegCommand('tcp://127.0.0.1:12345', $highProfile, OsEnvironment::Windows, 'h264_nvenc', 'gdigrab', drawMouse: false);
        self::assertSame('0', $gdiNoMouseCmd[array_search('-draw_mouse', $gdiNoMouseCmd, true) + 1] ?? null);
    }

    public function testDdagrabFailureFallsBackToGdigrabKeepingEncoderThenLibx264(): void
    {
        $probe = NativeCaptureProbe::probeHost(HostOsDetector::detect());
        if (!$probe['ffmpeg_available']) {
            self::markTestSkipped('ffmpeg is not installed in this environment.');
        }

        $loop = LoopFactory::create();
        /** @var list<string> $logs */
        $logs = [];
        $streamer = new LiveVideoStreamer(
            loop: $loop,
            osEnv: OsEnvironment::Windows,
            encoder: 'rigmesh_nonexistent_encoder',
            captureSource: 'ddagrab',
            onFrame: static function (): void {},
            allowLibx264Fallback: true,
            onLog: static function (string $msg) use (&$logs, $loop): void {
                $logs[] = $msg;
                if (str_contains($msg, 'falling back to libx264') || str_contains($msg, 'Video capture stopped')) {
                    $loop->futureTick(static fn () => $loop->stop());
                }
            },
        );

        $streamer->start(new StreamProfile(640, 360, 30, 2000, VideoCodec::H264));
        $loop->addTimer(6.0, static fn () => $loop->stop());
        $loop->run();

        $streamer->stop();
        $joined = implode("\n", $logs);
        self::assertStringContainsString('falling back to gdigrab with rigmesh_nonexistent_encoder', $joined);
        self::assertStringContainsString('falling back to libx264', $joined);
        self::assertSame('gdigrab', $streamer->captureSource());
        self::assertSame('libx264', $streamer->activeEncoder());
    }

    public function testFlushTrailingAccessUnitEmitsBufferedSingleVclImmediately(): void
    {
        $sps = "\x00\x00\x00\x01\x67\x42\xC0\x1F";
        $pps = "\x00\x00\x00\x01\x68\xCE\x3C\x80";

        // Trailing single IDR slice without following start code
        $idrBuf = "\x00\x00\x00\x01\x65\x88\x84\xAA\xBB";
        $pendingAu = '';
        $pendingKey = false;
        self::assertTrue(LiveVideoStreamer::hasTrailingVclNal($idrBuf));
        $unit = LiveVideoStreamer::flushTrailingAccessUnit($idrBuf, $pendingAu, $pendingKey, $sps, $pps);
        self::assertNotNull($unit);
        self::assertTrue($unit['is_keyframe']);
        self::assertSame($sps . $pps . "\x00\x00\x00\x01\x65\x88\x84\xAA\xBB", $unit['payload']);
        self::assertSame('', $idrBuf);

        // Trailing single P slice without following start code
        $pBuf = "\x00\x00\x00\x01\x41\x9A\x24\x6C";
        self::assertTrue(LiveVideoStreamer::hasTrailingVclNal($pBuf));
        $pUnit = LiveVideoStreamer::flushTrailingAccessUnit($pBuf, $pendingAu, $pendingKey, $sps, $pps);
        self::assertNotNull($pUnit);
        self::assertFalse($pUnit['is_keyframe']);
        self::assertSame("\x00\x00\x00\x01\x41\x9A\x24\x6C", $pUnit['payload']);
        self::assertSame('', $pBuf);

        // Non-VCL header NAL (SPS) must remain buffered untouched
        $spsBuf = $sps;
        self::assertFalse(LiveVideoStreamer::hasTrailingVclNal($spsBuf));
        self::assertNull(LiveVideoStreamer::flushTrailingAccessUnit($spsBuf, $pendingAu, $pendingKey, $sps, $pps));
        self::assertSame($sps, $spsBuf);
    }

    public function testRealFfmpegLibx264EmitsOneFramePerPictureAndDecodesCleanly(): void
    {
        $probe = NativeCaptureProbe::probeHost(HostOsDetector::detect());
        if (!$probe['ffmpeg_available']) {
            self::markTestSkipped('ffmpeg is not installed in this environment.');
        }

        $loop = LoopFactory::create();
        /** @var list<EncodedFrame> $frames */
        $frames = [];
        $profile = new StreamProfile(640, 360, 30, 2000, VideoCodec::H264);
        $streamer = new LiveVideoStreamer(
            loop: $loop,
            osEnv: HostOsDetector::detect(),
            encoder: 'libx264',
            captureSource: 'lavfi',
            onFrame: static function (EncodedFrame $frame) use (&$frames): void {
                $frames[] = $frame;
            },
        );

        $streamer->start($profile);
        $loop->addTimer(1.0, static function () use ($streamer, $loop): void {
            $streamer->stop();
            $loop->stop();
        });
        $loop->run();

        $frameCount = count($frames);
        self::assertGreaterThanOrEqual(10, $frameCount, "Expected real 30fps stream to produce at least 10 frames in 1s (got {$frameCount}).");
        self::assertLessThanOrEqual(50, $frameCount, "Expected single Access Unit per frame, not multi-slice flood (got {$frameCount}).");

        $keyframes = array_values(array_filter($frames, static fn (EncodedFrame $f): bool => $f->isKeyframe));
        self::assertGreaterThanOrEqual(1, count($keyframes));
        self::assertLessThanOrEqual(4, count($keyframes));

        $rawStream = '';
        foreach ($frames as $frame) {
            if ($frame->isKeyframe) {
                self::assertMatchesRegularExpression('/\x00\x00\x00\x01[\x27\x47\x67]/', substr($frame->payload, 0, 128), 'Keyframe must prepend SPS.');
                self::assertMatchesRegularExpression('/\x00\x00\x00\x01[\x28\x48\x68]/', substr($frame->payload, 0, 256), 'Keyframe must prepend PPS.');
            }
            $rawStream .= $frame->payload;
        }

        $stderrFile = tempnam(sys_get_temp_dir(), 'rigmesh-ffdec-');
        self::assertIsString($stderrFile);
        try {
            $pipes = [];
            $proc = proc_open(
                ['ffmpeg', '-hide_banner', '-loglevel', 'error', '-f', 'h264', '-i', '-', '-f', 'null', '-'],
                [0 => ['pipe', 'r'], 1 => ['file', PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null', 'w'], 2 => ['file', $stderrFile, 'w']],
                $pipes,
                null,
                null,
                ['bypass_shell' => true],
            );
            self::assertIsResource($proc);
            fwrite($pipes[0], $rawStream);
            fclose($pipes[0]);
            $exit = proc_close($proc);
            $stderr = (string) file_get_contents($stderrFile);
            self::assertSame(0, $exit, "ffmpeg decode check failed (exit={$exit}): {$stderr}");
            self::assertSame('', trim($stderr), "Expected clean H.264 decode stderr, got: {$stderr}");
        } finally {
            @unlink($stderrFile);
        }
    }

    public function testRestartReconfiguresProfileAndTracksHealth(): void
    {
        $probe = NativeCaptureProbe::probeHost(HostOsDetector::detect());
        if (!$probe['ffmpeg_available']) {
            self::markTestSkipped('ffmpeg is not installed in this environment.');
        }

        $loop = LoopFactory::create();
        /** @var list<EncodedFrame> $frames */
        $frames = [];
        /** @var list<EncodedFrame> $afterFrames */
        $afterFrames = [];
        $prof1 = new StreamProfile(640, 360, 30, 2000, VideoCodec::H264);
        $prof2 = new StreamProfile(1280, 720, 60, 4000, VideoCodec::H264);

        $restarted = false;
        $firstCount = 0;
        $firstHealthy = false;
        $firstMatched = false;

        /** @var LiveVideoStreamer|null $streamer */
        $streamer = null;
        $streamer = new LiveVideoStreamer(
            loop: $loop,
            osEnv: HostOsDetector::detect(),
            encoder: 'libx264',
            captureSource: 'lavfi',
            onFrame: static function (EncodedFrame $frame) use (
                &$streamer,
                $loop,
                $prof1,
                $prof2,
                &$frames,
                &$afterFrames,
                &$restarted,
                &$firstCount,
                &$firstHealthy,
                &$firstMatched,
            ): void {
                $frames[] = $frame;
                if (!$restarted && $frame->width === 640 && $frame->height === 360 && $streamer !== null) {
                    $restarted = true;
                    $firstCount = count($frames);
                    $firstHealthy = $streamer->isHealthy();
                    $firstMatched = $streamer->profileMatches($prof1);
                    $loop->futureTick(static function () use ($streamer, $prof2): void {
                        $streamer->restart($prof2);
                    });

                    return;
                }
                if ($restarted && $frame->width === 1280 && $frame->height === 720) {
                    $afterFrames[] = $frame;
                    if (count($afterFrames) >= 2) {
                        $loop->stop();
                    }
                }
            },
        );

        $streamer->start($prof1);
        $loop->addTimer(8.0, static fn () => $loop->stop());
        $loop->run();

        $afterHealthy = $streamer->isHealthy();
        $afterProfile = $streamer->activeProfile();
        $afterError = $streamer->lastError();
        $streamer->stop();

        self::assertTrue($firstHealthy);
        self::assertTrue($firstMatched);
        self::assertGreaterThan(0, $firstCount);
        self::assertTrue($afterHealthy);
        self::assertNotNull($afterProfile);
        self::assertSame(1280, $afterProfile->width);
        self::assertSame(720, $afterProfile->height);
        self::assertSame(60, $afterProfile->fps);
        self::assertGreaterThan(
            0,
            count($afterFrames),
            'Expected frames after restart to 1280x720@60 (lastError: ' . ($afterError !== '' ? $afterError : 'none') . ').',
        );
        self::assertSame(1280, $afterFrames[count($afterFrames) - 1]->width);
        self::assertSame(720, $afterFrames[count($afterFrames) - 1]->height);
        self::assertFalse($streamer->isHealthy());
    }
}
