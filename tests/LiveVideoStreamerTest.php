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
use Valgorithms\Rigmesh\Stream\Model\ReceiverFeedback;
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
            'repeat-headers=1:bframes=0:scenecut=0:slices=1:sliced-threads=0:aud=1:ref=1',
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

        // Wave-2 low-latency encoder flags
        self::assertSame('0', $nvencCmd[array_search('-delay', $nvencCmd, true) + 1] ?? null);
        self::assertSame('1', $nvencCmd[array_search('-dpb_size', $nvencCmd, true) + 1] ?? null);
        self::assertSame('disabled', $nvencCmd[array_search('-multipass', $nvencCmd, true) + 1] ?? null);
        self::assertStringContainsString(':ref=1', (string) ($x264Cmd[array_search('-x264-params', $x264Cmd, true) + 1] ?? ''));
        $qsvCmd = LiveVideoStreamer::buildFfmpegCommand('tcp://127.0.0.1:12345', $highProfile, OsEnvironment::Windows, 'h264_qsv', 'gdigrab');
        self::assertSame('0', $qsvCmd[array_search('-look_ahead', $qsvCmd, true) + 1] ?? null);
        self::assertSame('1', $qsvCmd[array_search('-forced_idr', $qsvCmd, true) + 1] ?? null);
        $amfCmd = LiveVideoStreamer::buildFfmpegCommand('tcp://127.0.0.1:12345', $highProfile, OsEnvironment::Windows, 'h264_amf', 'gdigrab');
        self::assertSame('idr', $amfCmd[array_search('-header_insertion_mode', $amfCmd, true) + 1] ?? null);
        $vaapiCmd = LiveVideoStreamer::buildFfmpegCommand('tcp://127.0.0.1:12345', $highProfile, OsEnvironment::LinuxNative, 'h264_vaapi', 'x11grab');
        self::assertSame('1', $vaapiCmd[array_search('-async_depth', $vaapiCmd, true) + 1] ?? null);

        // Zero-copy ddagrab-cuda resolution and command generation
        LiveVideoStreamer::resetZeroCopyCache();
        self::assertSame(
            LiveVideoStreamer::CAPTURE_DDAGRAB_CUDA,
            LiveVideoStreamer::resolveDefaultCaptureSource(OsEnvironment::Windows, true, 'h264_nvenc', ['ddagrab', 'hwmap', 'scale_cuda']),
        );
        self::assertSame(
            'ddagrab',
            LiveVideoStreamer::resolveDefaultCaptureSource(OsEnvironment::Windows, true, 'h264_amf', ['ddagrab', 'hwmap', 'scale_cuda']),
        );
        $cudaCmd = LiveVideoStreamer::buildFfmpegCommand('tcp://127.0.0.1:12345', $ddaProfile, OsEnvironment::Windows, 'h264_nvenc', LiveVideoStreamer::CAPTURE_DDAGRAB_CUDA, drawMouse: false);
        $cudaFc = (string) ($cudaCmd[array_search('-filter_complex', $cudaCmd, true) + 1] ?? '');
        self::assertStringContainsString('ddagrab=framerate=60:draw_mouse=0,hwmap=derive_device=cuda,scale_cuda=', $cudaFc);
        self::assertStringContainsString('interp_algo=bilinear:format=nv12', $cudaFc);
        self::assertStringNotContainsString('hwdownload', $cudaFc);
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

    public function testDdagrabCudaFailureFallsBackToDdagrabThenGdigrabThenLibx264(): void
    {
        $probe = NativeCaptureProbe::probeHost(HostOsDetector::detect());
        if (!$probe['ffmpeg_available']) {
            self::markTestSkipped('ffmpeg is not installed in this environment.');
        }

        LiveVideoStreamer::resetZeroCopyCache();
        $loop = LoopFactory::create();
        /** @var list<string> $logs */
        $logs = [];
        $streamer = new LiveVideoStreamer(
            loop: $loop,
            osEnv: OsEnvironment::Windows,
            encoder: 'rigmesh_nonexistent_encoder',
            captureSource: LiveVideoStreamer::CAPTURE_DDAGRAB_CUDA,
            onFrame: static function (): void {},
            allowLibx264Fallback: true,
            onLog: static function (string $msg) use (&$logs, $loop): void {
                $logs[] = $msg;
                if (str_contains($msg, 'falling back to libx264') || str_contains($msg, 'Video capture stopped')) {
                    $loop->futureTick(static fn () => $loop->stop());
                }
            },
            cacheZeroCopyFailure: true,
        );

        $streamer->start(new StreamProfile(640, 360, 30, 2000, VideoCodec::H264));
        $loop->addTimer(6.0, static fn () => $loop->stop());
        $loop->run();

        $streamer->stop();
        $joined = implode("\n", $logs);
        self::assertStringContainsString('falling back to ddagrab with rigmesh_nonexistent_encoder', $joined);
        self::assertStringContainsString('falling back to gdigrab with rigmesh_nonexistent_encoder', $joined);
        self::assertStringContainsString('falling back to libx264', $joined);
        self::assertSame('ddagrab', LiveVideoStreamer::resolveDefaultCaptureSource(OsEnvironment::Windows, true, 'h264_nvenc', ['ddagrab', 'hwmap', 'scale_cuda']));
        LiveVideoStreamer::resetZeroCopyCache();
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

    public function testNativeStreamHostResolutionFallbackAndRmh1Parser(): void
    {
        $tmpBin = tempnam(sys_get_temp_dir(), 'rigmesh-fake-sh-');
        self::assertIsString($tmpBin);
        file_put_contents($tmpBin, '#!/bin/sh');
        try {
            LiveVideoStreamer::resetNativeHostCache();
            self::assertSame(
                LiveVideoStreamer::CAPTURE_NATIVE_HOST,
                LiveVideoStreamer::resolveDefaultCaptureSource(OsEnvironment::Windows, true, 'h264_nvenc', ['ddagrab', 'hwmap', 'scale_cuda'], $tmpBin),
            );
            $prof = new StreamProfile(1280, 720, 60, 8000, VideoCodec::H264);
            $cmd = LiveVideoStreamer::buildNativeHostCommand($tmpBin, '127.0.0.1:45678', $prof, drawMouse: false, audioEnabled: true);
            self::assertSame($tmpBin, $cmd[0]);
            self::assertContains('--draw-mouse', $cmd);
            self::assertSame('0', $cmd[array_search('--draw-mouse', $cmd, true) + 1] ?? null);
            self::assertSame('1', $cmd[array_search('--audio', $cmd, true) + 1] ?? null);

            // RMH1 video + audio framing with partial chunk & junk prefix
            $vPayload = "\x00\x00\x00\x01\x65\x88";
            $aPayload = str_repeat("\x11", 488);
            $pktV = 'RMH1' . pack('CCnNN', 1, 1, 1, strlen($vPayload), 123) . $vPayload;
            $pktA = 'RMH1' . pack('CCnNN', 2, 0, 1, strlen($aPayload), 133) . $aPayload;
            $buf = 'JUNK' . $pktV . substr($pktA, 0, 20);
            $first = LiveVideoStreamer::parseFramedMessages($buf);
            self::assertCount(1, $first);
            self::assertSame(1, $first[0]['kind']);
            self::assertSame(1, $first[0]['flags']);
            self::assertSame(123, $first[0]['pts_ms']);
            self::assertSame($vPayload, $first[0]['payload']);
            $buf .= substr($pktA, 20);
            $second = LiveVideoStreamer::parseFramedMessages($buf);
            self::assertCount(1, $second);
            self::assertSame(2, $second[0]['kind']);
            self::assertSame(488, strlen($second[0]['payload']));
            self::assertSame('', $buf);

            // Fallback from missing native-host -> ddagrab-cuda
            $logs = [];
            $loop = new \React\EventLoop\StreamSelectLoop();
            LiveVideoStreamer::resetNativeHostCache();
            LiveVideoStreamer::resetZeroCopyCache();
            $streamer = new LiveVideoStreamer(
                loop: $loop,
                osEnv: OsEnvironment::Windows,
                encoder: 'h264_nvenc',
                captureSource: LiveVideoStreamer::CAPTURE_NATIVE_HOST,
                onFrame: static function (): void {},
                allowLibx264Fallback: false,
                onLog: static function (string $m) use (&$logs): void {
                    $logs[] = $m;
                },
                cacheZeroCopyFailure: false,
                nativeHostBin: '/nonexistent/rigmesh_stream_host.exe',
                ffmpegFilters: ['ddagrab', 'hwmap', 'scale_cuda'],
            );
            $streamer->start($prof);
            $loop->addTimer(0.6, static fn () => $loop->stop());
            $loop->run();
            $streamer->stop();
            self::assertStringContainsString('falling back to ddagrab-cuda', implode("\n", $logs));
        } finally {
            @unlink($tmpBin);
            LiveVideoStreamer::resetNativeHostCache();
            LiveVideoStreamer::resetZeroCopyCache();
        }
    }

    public function testNativeStreamHostBinarySyntheticIntegration(): void
    {
        $bin = getenv('RIGMESH_STREAM_HOST_BIN');
        if (!is_string($bin) || $bin === '' || !is_file($bin)) {
            self::markTestSkipped('Set RIGMESH_STREAM_HOST_BIN to run native stream_host integration test.');
        }

        $loop = new \React\EventLoop\StreamSelectLoop();
        $videoFrames = 0;
        $audioFrames = 0;
        $keyframes = 0;
        $idrSent = false;
        $bitrateSent = false;
        $streamer = null;

        $streamer = new LiveVideoStreamer(
            loop: $loop,
            osEnv: HostOsDetector::detect(),
            encoder: 'h264',
            captureSource: LiveVideoStreamer::CAPTURE_NATIVE_HOST,
            onFrame: static function (EncodedFrame $frame) use (&$streamer, $loop, &$videoFrames, &$audioFrames, &$keyframes, &$idrSent, &$bitrateSent): void {
                if ($frame->track === \Valgorithms\Rigmesh\Stream\Model\MediaTrack::Video) {
                    $videoFrames++;
                    if ($frame->isKeyframe) {
                        $keyframes++;
                    }
                    if ($videoFrames === 2 && !$idrSent && $streamer !== null) {
                        $sessionMeta = [
                            'peer_id' => 'peer-native',
                            'last_seen_unix' => 0,
                            'profile' => new StreamProfile(1280, 720, 30, 4000, VideoCodec::H264),
                        ];
                        $fbRes = LiveVideoStreamer::applyStreamFeedback(
                            feedbackRaw: [
                                'session_id' => 'sess-native',
                                'loss_ratio' => 0.08,
                                'request_idr' => true,
                            ],
                            replyHeader: [
                                'ok' => true,
                                'idr_requested' => true,
                                'session' => [
                                    'profile' => ['bitrate_kbps' => 12_000],
                                ],
                            ],
                            sessionMeta: $sessionMeta,
                            streamer: $streamer,
                        );
                        self::assertSame(8.0, $fbRes['packet_loss_percent']);
                        $idrSent = $fbRes['idr_applied'];
                        $bitrateSent = $fbRes['bitrate_applied'];
                    }
                    if ($keyframes >= 2 && $audioFrames >= 1) {
                        $loop->stop();
                    }
                } elseif ($frame->track === \Valgorithms\Rigmesh\Stream\Model\MediaTrack::Audio) {
                    $audioFrames++;
                    self::assertSame(488, strlen($frame->payload));
                }
            },
            allowLibx264Fallback: false,
            cacheZeroCopyFailure: false,
            nativeHostBin: $bin,
            audioEnabled: true,
            nativeHostSyntheticTest: true,
        );

        $streamer->start(new StreamProfile(1280, 720, 30, 4000, VideoCodec::H264));
        $loop->addTimer(4.0, static fn () => $loop->stop());
        $loop->run();
        $streamer->stop();

        self::assertTrue($idrSent);
        self::assertTrue($bitrateSent);
        self::assertGreaterThanOrEqual(2, $keyframes);
        self::assertGreaterThanOrEqual(1, $audioFrames);
    }

    public function testApplyStreamFeedbackParsesLossRatioAndHandlesInactiveStreamer(): void
    {
        $sessionMeta = [
            'peer_id' => 'peer-a',
            'last_seen_unix' => 0,
            'profile' => new StreamProfile(1280, 720, 60, 8000, VideoCodec::H264),
        ];

        $lossRatioResult = LiveVideoStreamer::applyStreamFeedback(
            feedbackRaw: [
                'session_id' => 'sess-1',
                'loss_ratio' => 0.08,
                'rtt_ms' => 140.0,
                'jitter_ms' => 18.0,
                'request_idr' => true,
            ],
            replyHeader: [
                'ok' => true,
                'idr_requested' => false,
                'session' => [
                    'profile' => ['bitrate_kbps' => 5200],
                ],
            ],
            sessionMeta: $sessionMeta,
            streamer: null,
        );

        self::assertSame(8.0, $lossRatioResult['packet_loss_percent']);
        self::assertTrue($lossRatioResult['idr_requested']);
        self::assertFalse($lossRatioResult['idr_applied']);
        self::assertSame('streamer_inactive', $lossRatioResult['idr_reason']);
        self::assertTrue($lossRatioResult['bitrate_changed']);
        self::assertSame(5200, $lossRatioResult['bitrate_kbps']);
        self::assertFalse($lossRatioResult['bitrate_applied']);
        self::assertSame('streamer_inactive', $lossRatioResult['bitrate_reason']);
        self::assertSame(5200, $sessionMeta['profile']->bitrateKbps);
        self::assertGreaterThan(0, $sessionMeta['last_seen_unix']);

        // Explicit packet_loss_percent takes precedence over loss_ratio, and unchanged bitrate is a no-op.
        $precedenceResult = LiveVideoStreamer::applyStreamFeedback(
            feedbackRaw: [
                'session_id' => 'sess-1',
                'packet_loss_percent' => 1.25,
                'loss_ratio' => 0.5,
                'request_idr' => false,
            ],
            replyHeader: [
                'ok' => true,
                'idr_requested' => false,
                'session' => [
                    'profile' => ['bitrate_kbps' => 5200],
                ],
            ],
            sessionMeta: $sessionMeta,
            streamer: null,
        );

        self::assertSame(1.25, $precedenceResult['packet_loss_percent']);
        self::assertFalse($precedenceResult['idr_requested']);
        self::assertFalse($precedenceResult['idr_applied']);
        self::assertNull($precedenceResult['idr_reason']);
        self::assertFalse($precedenceResult['bitrate_changed']);
        self::assertFalse($precedenceResult['bitrate_applied']);
        self::assertNull($precedenceResult['bitrate_reason']);

        // ReceiverFeedback::fromArray clamps out-of-range loss_ratio values.
        $clamped = ReceiverFeedback::fromArray(['session_id' => 'sess-1', 'loss_ratio' => 1.5]);
        self::assertSame(100.0, $clamped->packetLossPercent);
    }

    public function testApplyStreamFeedbackReportsNonNativeEncoderSafely(): void
    {
        $probe = NativeCaptureProbe::probeHost(HostOsDetector::detect());
        if (!$probe['ffmpeg_available']) {
            self::markTestSkipped('ffmpeg is not installed in this environment.');
        }

        $loop = LoopFactory::create();
        $streamer = new LiveVideoStreamer(
            loop: $loop,
            osEnv: HostOsDetector::detect(),
            encoder: 'libx264',
            captureSource: 'lavfi',
            onFrame: static function () use ($loop): void {
                $loop->stop();
            },
        );
        $profile = new StreamProfile(640, 360, 30, 4000, VideoCodec::H264);
        $streamer->start($profile);
        $loop->addTimer(3.0, static fn () => $loop->stop());
        $loop->run();

        try {
            self::assertTrue($streamer->isHealthy());
            self::assertFalse($streamer->isNativeHost());

            $sessionMeta = [
                'peer_id' => 'peer-b',
                'last_seen_unix' => 0,
                'profile' => $profile,
            ];
            $res = LiveVideoStreamer::applyStreamFeedback(
                feedbackRaw: [
                    'session_id' => 'sess-ff',
                    'loss_ratio' => 0.06,
                    'request_idr' => true,
                ],
                replyHeader: [
                    'ok' => true,
                    'idr_requested' => true,
                    'session' => [
                        'profile' => ['bitrate_kbps' => 2600],
                    ],
                ],
                sessionMeta: $sessionMeta,
                streamer: $streamer,
            );

            self::assertSame(6.0, $res['packet_loss_percent']);
            self::assertTrue($res['idr_requested']);
            self::assertFalse($res['idr_applied']);
            self::assertSame('non_native_encoder', $res['idr_reason']);
            self::assertTrue($res['bitrate_changed']);
            self::assertFalse($res['bitrate_applied']);
            self::assertSame('non_native_encoder', $res['bitrate_reason']);
            self::assertSame(2600, $sessionMeta['profile']->bitrateKbps);
            self::assertTrue($streamer->isHealthy());
        } finally {
            $streamer->stop();
        }
    }

    public function testBinRigmeshDesktopClosureAndFeedbackWiring(): void
    {
        $binPath = dirname(__DIR__) . '/bin/rigmesh';
        $src = file_get_contents($binPath);
        self::assertIsString($src);

        // Both serve and desktop must delegate stream_feedback handling to applyStreamFeedback().
        self::assertSame(2, substr_count($src, 'LiveVideoStreamer::applyStreamFeedback('));

        // Ensure the desktop command defines and captures $workers and allows PromiseInterface returns.
        $desktopPos = strpos($src, "if (\$cmd === 'desktop')");
        self::assertIsInt($desktopPos);
        $desktopSrc = substr($src, $desktopPos);
        $rpcPos = strpos($desktopSrc, '$rpcHandler = static function');
        self::assertIsInt($rpcPos);
        $beforeRpc = substr($desktopSrc, max(0, $rpcPos - 200), 200);
        self::assertStringContainsString('$workers = [];', $beforeRpc);
        $rpcHeader = substr($desktopSrc, $rpcPos, 500);
        self::assertStringContainsString('$workers,', $rpcHeader);
        self::assertStringContainsString('Frame|\React\Promise\PromiseInterface', $rpcHeader);

        // verify_encoders must preserve native-host capture source selection and refresh caches.
        $verifyPos = strpos($desktopSrc, "'verify_encoders' => static function");
        self::assertIsInt($verifyPos);
        $nextHandlerPos = strpos($desktopSrc, "'check_updates' =>", $verifyPos);
        self::assertIsInt($nextHandlerPos);
        $verifyBlock = substr($desktopSrc, $verifyPos, $nextHandlerPos - $verifyPos);
        self::assertStringContainsString('$streamHostBin,', $verifyBlock);
        self::assertStringContainsString('&$ffmpegFilters,', $verifyBlock);
        self::assertStringContainsString('LiveVideoStreamer::resetNativeHostCache();', $verifyBlock);
        self::assertStringContainsString('LiveVideoStreamer::resetZeroCopyCache();', $verifyBlock);
        self::assertStringContainsString(
            'LiveVideoStreamer::resolveDefaultCaptureSource($osEnv, $ffmpegAvailable, $streamEncoderName, $ffmpegFilters, $streamHostBin)',
            $verifyBlock,
        );
        self::assertStringContainsString("'capture_source' => \$captureSource", $verifyBlock);
        self::assertStringContainsString("'stream_encoder' => \$streamEncoderName", $verifyBlock);
        $selectPos = strpos($verifyBlock, 'selectBestH264Encoder(');
        $resolvePos = strpos($verifyBlock, 'resolveDefaultCaptureSource(');
        self::assertIsInt($selectPos);
        self::assertIsInt($resolvePos);
        self::assertLessThan($resolvePos, $selectPos);
    }

    public function testResolveDefaultCaptureSourceReturnsNativeHostOnWindowsAfterReset(): void
    {
        $fakeBin = tempnam(sys_get_temp_dir(), 'rigmesh-stream-host-');
        self::assertIsString($fakeBin);
        try {
            LiveVideoStreamer::resetNativeHostCache();
            self::assertSame(
                LiveVideoStreamer::CAPTURE_NATIVE_HOST,
                LiveVideoStreamer::resolveDefaultCaptureSource(
                    OsEnvironment::Windows,
                    true,
                    'h264_nvenc',
                    ['ddagrab', 'hwmap', 'scale_cuda'],
                    $fakeBin,
                ),
            );
            self::assertSame(
                LiveVideoStreamer::CAPTURE_NATIVE_HOST,
                LiveVideoStreamer::resolveDefaultCaptureSource(
                    OsEnvironment::Windows,
                    false,
                    'libx264',
                    [],
                    $fakeBin,
                ),
            );
            self::assertSame(
                'ddagrab',
                LiveVideoStreamer::resolveDefaultCaptureSource(
                    OsEnvironment::Windows,
                    true,
                    'libx264',
                    ['ddagrab'],
                    $fakeBin . '.missing',
                ),
            );
        } finally {
            @unlink($fakeBin);
            LiveVideoStreamer::resetNativeHostCache();
        }
    }
}
