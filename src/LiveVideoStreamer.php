<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh;

use React\EventLoop\LoopInterface;
use React\EventLoop\TimerInterface;
use React\Socket\ConnectionInterface;
use React\Socket\SocketServer;
use Throwable;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;
use Valgorithms\Rigmesh\Stream\Model\EncodedFrame;
use Valgorithms\Rigmesh\Stream\Model\MediaTrack;
use Valgorithms\Rigmesh\Stream\Model\ReceiverFeedback;
use Valgorithms\Rigmesh\Stream\Model\StreamProfile;

/**
 * Cross-OS live desktop H.264 Annex-B video capture streamer backed by ffmpeg over a
 * non-blocking ReactPHP loopback TCP socket (avoids Windows anonymous-pipe blocking).
 *
 * Default-closed: ffmpeg is not spawned until start() is called for an active stream session,
 * and is terminated immediately when stop() is called.
 */
final class LiveVideoStreamer
{
    public const int MAX_BUFFER_BYTES = 4_194_304;
    public const string CAPTURE_NATIVE_HOST = 'native-host';
    public const string CAPTURE_DDAGRAB_CUDA = 'ddagrab-cuda';

    private static bool $zeroCopyCudaUnavailable = false;
    private static bool $nativeHostUnavailable = false;

    /** @var callable(EncodedFrame): void */
    private $onFrame;

    /** @var (callable(string): void)|null */
    private $onLog;

    private readonly string $preferredEncoder;
    private readonly string $preferredCaptureSource;

    private ?SocketServer $tcpServer = null;
    private ?ConnectionInterface $activeConn = null;
    private ?TimerInterface $watchdogTimer = null;
    private ?TimerInterface $flushTimer = null;

    /** @var resource|null */
    private $proc = null;

    /** @var resource|null */
    private $stdinPipe = null;

    private ?string $stderrFile = null;
    private float $startedAt = 0.0;
    private string $lastError = '';

    private bool $running = false;
    private bool $triedNativeHostFallback = false;
    private bool $triedZeroCopyFallback = false;
    private bool $triedCaptureFallback = false;
    private bool $triedEncoderFallback = false;
    private string $activeEncoder;
    private string $captureSource;
    private bool $drawMouse = true;
    private bool $audioEnabled = true;
    private bool $pixelCrisp = false;
    private ?StreamProfile $activeProfile = null;
    private int $frameSeq = 0;
    private int $audioFrameSeq = 0;
    private int $framesEmitted = 0;
    private string $buffer = '';
    private string $cachedSps = '';
    private string $cachedPps = '';
    private string $pendingAu = '';
    private bool $pendingIsKeyframe = false;

    /**
     * @param callable(EncodedFrame): void $onFrame
     * @param (callable(string): void)|null $onLog
     * @param list<string> $ffmpegFilters
     */
    public function __construct(
        private readonly LoopInterface $loop,
        private readonly OsEnvironment $osEnv,
        string $encoder,
        string $captureSource,
        callable $onFrame,
        private readonly bool $allowLibx264Fallback = true,
        ?callable $onLog = null,
        private readonly bool $cacheZeroCopyFailure = true,
        private readonly ?string $nativeHostBin = null,
        bool $audioEnabled = true,
        private readonly array $ffmpegFilters = [],
        private readonly bool $nativeHostSyntheticTest = false,
        bool $pixelCrisp = false,
    ) {
        $this->preferredEncoder = trim($encoder) !== '' ? trim($encoder) : 'libx264';
        $this->preferredCaptureSource = trim($captureSource) !== '' ? trim($captureSource) : 'synthetic';
        $this->activeEncoder = $this->preferredEncoder;
        $this->captureSource = $this->preferredCaptureSource;
        $this->audioEnabled = $audioEnabled;
        $this->pixelCrisp = $pixelCrisp;
        $this->onFrame = $onFrame;
        $this->onLog = $onLog;
    }

    public static function resetZeroCopyCache(): void
    {
        self::$zeroCopyCudaUnavailable = false;
    }

    public static function resetNativeHostCache(): void
    {
        self::$nativeHostUnavailable = false;
    }

    public function __destruct()
    {
        $this->stop();
    }

    /**
     * Extract complete H.264 Annex-B access units from an arbitrary TCP byte stream.
     * Merges multi-slice pictures (ITU-T H.264 §7.3.3 first_mb_in_slice == 0 MSB check)
     * into one access unit per video frame, caches SPS (type 7) and PPS (type 8), and
     * prepends them to every IDR keyframe (type 5) so late-joining decoders configure immediately.
     *
     * @return list<array{payload: string, is_keyframe: bool}>
     */
    public static function extractH264AccessUnits(
        string &$buffer,
        string &$cachedSps,
        string &$cachedPps,
        ?string &$pendingAu = null,
        bool &$pendingIsKeyframe = false,
    ): array {
        $units = [];
        $first = self::findStartCode($buffer, 0);
        if ($first === null) {
            if (strlen($buffer) > self::MAX_BUFFER_BYTES) {
                $buffer = '';
            }

            return [];
        }

        $stateful = ($pendingAu !== null);
        $acc = $stateful ? $pendingAu : '';
        $accKey = $stateful ? $pendingIsKeyframe : false;

        $flushAcc = static function () use (&$units, &$acc, &$accKey, &$cachedSps, &$cachedPps): void {
            if ($acc === '') {
                return;
            }
            $units[] = [
                'payload' => $accKey ? ($cachedSps . $cachedPps . $acc) : $acc,
                'is_keyframe' => $accKey,
            ];
            $acc = '';
            $accKey = false;
        };

        while (true) {
            $nalStart = $first[0] + $first[1];
            $next = self::findStartCode($buffer, $nalStart);
            if ($next === null) {
                $buffer = substr($buffer, $first[0]);
                break;
            }

            $nal = substr($buffer, $nalStart, $next[0] - $nalStart);
            if ($nal !== '') {
                $nalType = ord($nal[0]) & 0x1F;
                if ($nalType === 7) {
                    $flushAcc();
                    $cachedSps = "\x00\x00\x00\x01" . $nal;
                } elseif ($nalType === 8) {
                    $flushAcc();
                    $cachedPps = "\x00\x00\x00\x01" . $nal;
                } elseif ($nalType === 6 || $nalType === 9) {
                    $flushAcc();
                } elseif ($nalType === 5 || $nalType === 1) {
                    $isFirstSlice = strlen($nal) > 1 ? ((ord($nal[1]) & 0x80) !== 0) : true;
                    if ($isFirstSlice && $acc !== '') {
                        $flushAcc();
                    }
                    if ($nalType === 5) {
                        $accKey = true;
                    }
                    $acc .= "\x00\x00\x00\x01" . $nal;
                }
            }

            $first = $next;
        }

        $tailOff = $first[1];
        $tailLen = strlen($buffer) - $tailOff;
        if ($acc !== '' && $tailLen >= 1) {
            $tailType = ord($buffer[$tailOff]) & 0x1F;
            if ($tailType === 6 || $tailType === 7 || $tailType === 8 || $tailType === 9) {
                $flushAcc();
            } elseif (($tailType === 1 || $tailType === 5) && $tailLen >= 2 && (ord($buffer[$tailOff + 1]) & 0x80) !== 0) {
                $flushAcc();
            }
        }

        if ($stateful) {
            $pendingAu = $acc;
            $pendingIsKeyframe = $accKey;
        } elseif ($acc !== '') {
            $flushAcc();
        }

        if (strlen($buffer) > self::MAX_BUFFER_BYTES) {
            $buffer = substr($buffer, -65_536);
        }

        return $units;
    }

    /**
     * Flush an accumulated pending H.264 access unit when no trailing delimiter has arrived.
     *
     * @return array{payload: string, is_keyframe: bool}|null
     */
    public static function flushPendingAccessUnit(
        string &$pendingAu,
        bool &$pendingIsKeyframe,
        string $cachedSps,
        string $cachedPps,
    ): ?array {
        if ($pendingAu === '') {
            $pendingIsKeyframe = false;

            return null;
        }
        $isKey = $pendingIsKeyframe;
        $payload = $isKey ? ($cachedSps . $cachedPps . $pendingAu) : $pendingAu;
        $pendingAu = '';
        $pendingIsKeyframe = false;

        return [
            'payload' => $payload,
            'is_keyframe' => $isKey,
        ];
    }

    public static function hasTrailingVclNal(string $buffer): bool
    {
        $sc = self::findStartCode($buffer, 0);
        if ($sc === null || $sc[0] !== 0) {
            return false;
        }
        $nalPos = $sc[1];
        if (strlen($buffer) <= $nalPos) {
            return false;
        }
        $nalType = ord($buffer[$nalPos]) & 0x1F;

        return $nalType === 1 || $nalType === 5;
    }

    /**
     * Flush both any pending accumulated access unit and a trailing single VCL NAL sitting in $buffer
     * when no subsequent start code has arrived yet (avoids holding the latest frame for 16-33 ms).
     *
     * @return array{payload: string, is_keyframe: bool}|null
     */
    public static function flushTrailingAccessUnit(
        string &$buffer,
        string &$pendingAu,
        bool &$pendingIsKeyframe,
        string $cachedSps,
        string $cachedPps,
    ): ?array {
        if ($buffer !== '') {
            $sc = self::findStartCode($buffer, 0);
            if ($sc !== null && $sc[0] === 0 && strlen($buffer) > $sc[1]) {
                $nalPos = $sc[1];
                $nalType = ord($buffer[$nalPos]) & 0x1F;
                if ($nalType === 1 || $nalType === 5) {
                    $isFirstSlice = strlen($buffer) > ($nalPos + 1) ? ((ord($buffer[$nalPos + 1]) & 0x80) !== 0) : true;
                    if ($pendingAu !== '' && $isFirstSlice) {
                        return self::flushPendingAccessUnit($pendingAu, $pendingIsKeyframe, $cachedSps, $cachedPps);
                    }
                    $pendingAu .= "\x00\x00\x00\x01" . substr($buffer, $nalPos);
                    if ($nalType === 5) {
                        $pendingIsKeyframe = true;
                    }
                    $buffer = '';
                }
            }
        }

        return self::flushPendingAccessUnit($pendingAu, $pendingIsKeyframe, $cachedSps, $cachedPps);
    }

    /**
     * Disable Nagle's algorithm (TCP_NODELAY) on a ReactPHP TCP socket connection
     * to prevent Windows 40-200 ms Delayed ACK stalls on loopback video/WebSocket traffic.
     */
    public static function enableTcpNoDelay(ConnectionInterface $conn): void
    {
        if (
            !property_exists($conn, 'stream')
            || !is_resource($conn->stream)
            || !function_exists('socket_import_stream')
            || !function_exists('socket_set_option')
            || !defined('SOL_TCP')
            || !defined('TCP_NODELAY')
        ) {
            return;
        }
        $sock = @socket_import_stream($conn->stream);
        if ($sock !== false) {
            @socket_set_option($sock, SOL_TCP, TCP_NODELAY, 1);
            unset($sock);
        }
    }

    public static function isSocketDrained(ConnectionInterface $conn): bool
    {
        if (!property_exists($conn, 'stream') || !is_resource($conn->stream)) {
            return false;
        }
        $r = [$conn->stream];
        $w = null;
        $e = null;

        return @stream_select($r, $w, $e, 0, 0) === 0;
    }

    /**
     * @param list<string> $verifiedFeatures
     */
    public static function selectBestH264Encoder(array $verifiedFeatures, string $requested = 'auto'): string
    {
        $req = strtolower(trim($requested));
        if ($req !== '' && $req !== 'auto') {
            return $req;
        }

        $norm = array_map(static fn (string $f): string => strtolower(trim($f)), $verifiedFeatures);
        foreach (['h264_nvenc', 'h264_qsv', 'h264_amf', 'h264_vaapi'] as $candidate) {
            if (in_array($candidate, $norm, true)) {
                return $candidate;
            }
        }

        return 'libx264';
    }

    /**
     * @param list<string> $ffmpegFilters
     */
    public static function resolveDefaultCaptureSource(
        OsEnvironment $osEnv,
        bool $ffmpegAvailable,
        string $encoder = '',
        array $ffmpegFilters = [],
        ?string $nativeHostBin = null,
    ): string {
        if ($osEnv === OsEnvironment::Windows && $nativeHostBin !== null && $nativeHostBin !== '' && is_file($nativeHostBin) && !self::$nativeHostUnavailable) {
            return self::CAPTURE_NATIVE_HOST;
        }
        if (!$ffmpegAvailable) {
            return 'synthetic';
        }
        if ($osEnv === OsEnvironment::Windows) {
            if (
                $encoder === 'h264_nvenc'
                && !self::$zeroCopyCudaUnavailable
                && in_array('ddagrab', $ffmpegFilters, true)
                && in_array('hwmap', $ffmpegFilters, true)
                && in_array('scale_cuda', $ffmpegFilters, true)
            ) {
                return self::CAPTURE_DDAGRAB_CUDA;
            }

            return 'ddagrab';
        }
        $display = getenv('DISPLAY');
        if (is_string($display) && trim($display) !== '') {
            return 'x11grab';
        }

        return 'synthetic';
    }

    /**
     * Build safe shell-free argument list for the native C++17 rigmesh_stream_host binary.
     *
     * @return list<string>
     */
    public static function buildNativeHostCommand(
        string $binaryPath,
        string $tcpUri,
        StreamProfile $profile,
        bool $drawMouse = true,
        bool $audioEnabled = true,
        bool $syntheticTest = false,
    ): array {
        $w = max(160, $profile->width - ($profile->width % 2));
        $h = max(120, $profile->height - ($profile->height % 2));
        $fps = max(5, min(120, $profile->fps));
        $kbps = max(500, min(50_000, $profile->bitrateKbps));
        $cmd = [
            $binaryPath,
            '--tcp', $tcpUri,
            '--width', (string) $w,
            '--height', (string) $h,
            '--fps', (string) $fps,
            '--bitrate', (string) $kbps,
            '--gop', '600',
            '--draw-mouse', $drawMouse ? '1' : '0',
            '--audio', $audioEnabled ? '1' : '0',
        ];
        if ($syntheticTest) {
            $cmd[] = '--synthetic-test';
        }

        return $cmd;
    }

    /**
     * Parse complete RMH1 16-byte big-endian framed packets emitted by rigmesh_stream_host.
     *
     * @return list<array{kind: int, flags: int, meta: int, pts_ms: int, payload: string}>
     */
    public static function parseFramedMessages(string &$buffer): array
    {
        $messages = [];
        $offset = 0;
        $bufLen = strlen($buffer);

        while ($bufLen - $offset >= 4) {
            if (substr($buffer, $offset, 4) !== 'RMH1') {
                $magicPos = strpos($buffer, 'RMH1', $offset);
                if ($magicPos === false) {
                    $tail = substr($buffer, max($offset, $bufLen - 3));
                    $buffer = strlen($tail) > 0 && str_starts_with('RMH1', $tail) ? $tail : '';

                    return $messages;
                }
                $offset = $magicPos;
            }
            if ($bufLen - $offset < 16) {
                break;
            }
            /** @var array{kind: int, flags: int, meta: int, len: int, pts: int} $hdr */
            $hdr = unpack('Ckind/Cflags/nmeta/Nlen/Npts', $buffer, $offset + 4);
            $payloadLen = $hdr['len'];
            if ($payloadLen > 16_777_216 || ($hdr['kind'] !== 1 && $hdr['kind'] !== 2 && $hdr['kind'] !== 3)) {
                $offset += 4;
                continue;
            }
            if ($bufLen - $offset < 16 + $payloadLen) {
                break;
            }
            $payload = $payloadLen > 0 ? substr($buffer, $offset + 16, $payloadLen) : '';
            $messages[] = [
                'kind' => $hdr['kind'],
                'flags' => $hdr['flags'],
                'meta' => $hdr['meta'],
                'pts_ms' => $hdr['pts'],
                'payload' => $payload,
            ];
            $offset += 16 + $payloadLen;
        }

        if ($offset > 0) {
            $buffer = $offset >= $bufLen ? '' : substr($buffer, $offset);
        }
        if (strlen($buffer) > self::MAX_BUFFER_BYTES) {
            $buffer = '';
        }

        return $messages;
    }

    /**
     * Build a safe shell-free ffmpeg argument list writing Annex-B H.264 to $tcpUri.
     *
     * @return list<string>
     */
    public static function buildFfmpegCommand(
        string $tcpUri,
        StreamProfile $profile,
        OsEnvironment $osEnv,
        string $encoder,
        string $captureSource,
        bool $drawMouse = true,
        bool $pixelCrisp = false,
    ): array {
        $w = max(160, $profile->width - ($profile->width % 2));
        $h = max(120, $profile->height - ($profile->height % 2));
        $fps = max(5, min(120, $profile->fps));
        $kbps = max(500, $profile->bitrateKbps);
        $bufKbps = max(500, (int) ($kbps / 4));
        $gop = (string) max(15, $fps);
        $pixFmt = in_array($encoder, ['h264_nvenc', 'h264_qsv', 'h264_amf', 'h264_vaapi'], true) ? 'nv12' : 'yuv420p';
        $scaleAlgo = $pixelCrisp ? 'neighbor' : 'bilinear';
        $cudaInterp = $pixelCrisp ? 'nearest' : 'bilinear';
        $scaleFilter = "scale=w='min({$w},iw)':h='min({$h},ih)':force_original_aspect_ratio=decrease:force_divisible_by=2:flags={$scaleAlgo},format={$pixFmt}";
        $mouseFlag = $drawMouse ? '1' : '0';

        $cmd = [
            'ffmpeg',
            '-hide_banner',
            '-loglevel', 'error',
            '-fflags', 'nobuffer',
            '-flags', 'low_delay',
        ];

        if ($captureSource === self::CAPTURE_DDAGRAB_CUDA && $osEnv === OsEnvironment::Windows && $encoder === 'h264_nvenc') {
            $cmd = [
                ...$cmd,
                '-filter_complex', "ddagrab=framerate={$fps}:draw_mouse={$mouseFlag},hwmap=derive_device=cuda,scale_cuda=w='min({$w},iw)':h='min({$h},ih)':force_original_aspect_ratio=decrease:force_divisible_by=2:interp_algo={$cudaInterp}:format=nv12",
            ];
        } elseif ($captureSource === 'ddagrab' && $osEnv === OsEnvironment::Windows) {
            $cmd = [
                ...$cmd,
                '-filter_complex_threads', '4',
                '-filter_complex', "ddagrab=framerate={$fps}:draw_mouse={$mouseFlag},hwdownload,format=bgra,{$scaleFilter}",
            ];
        } else {
            $cmd = [...$cmd, '-filter_threads', '4', '-probesize', '32', '-analyzeduration', '0'];
            if ($captureSource === 'lavfi') {
                $cmd = [...$cmd, '-f', 'lavfi', '-re', '-i', "testsrc2=size={$w}x{$h}:rate={$fps}", '-vf', $scaleFilter];
            } elseif ($captureSource === 'gdigrab' || $osEnv === OsEnvironment::Windows) {
                $cmd = [...$cmd, '-f', 'gdigrab', '-framerate', (string) $fps, '-draw_mouse', $mouseFlag, '-i', 'desktop', '-vf', $scaleFilter];
            } else {
                $display = getenv('DISPLAY');
                $targetDisplay = is_string($display) && trim($display) !== '' ? trim($display) : ':0.0';
                $cmd = [...$cmd, '-f', 'x11grab', '-framerate', (string) $fps, '-i', $targetDisplay, '-vf', $scaleFilter];
            }
        }

        $cmd = [
            ...$cmd,
            '-c:v', $encoder,
            '-b:v', "{$kbps}k",
            '-maxrate', "{$kbps}k",
            '-bufsize', "{$bufKbps}k",
            '-g', $gop,
            '-bf', '0',
        ];

        if ($encoder === 'h264_nvenc') {
            $cmd = [...$cmd, '-profile:v', 'baseline', '-preset', 'p1', '-tune', 'ull', '-zerolatency', '1', '-delay', '0', '-dpb_size', '1', '-multipass', 'disabled', '-rc-lookahead', '0', '-rc', 'cbr', '-forced-idr', '1', '-aud', '1'];
        } elseif ($encoder === 'libx264') {
            $cmd = [...$cmd, '-profile:v', 'baseline', '-preset', 'ultrafast', '-tune', 'zerolatency', '-x264-params', 'repeat-headers=1:bframes=0:scenecut=0:slices=1:sliced-threads=0:aud=1:ref=1'];
        } elseif ($encoder === 'h264_amf') {
            $cmd = [...$cmd, '-usage', 'ultralowlatency', '-quality', 'speed', '-rc', 'cbr', '-header_insertion_mode', 'idr'];
        } elseif ($encoder === 'h264_qsv') {
            $cmd = [...$cmd, '-profile:v', 'baseline', '-preset', 'veryfast', '-async_depth', '1', '-look_ahead', '0', '-forced_idr', '1', '-aud', '1'];
        } elseif ($encoder === 'h264_vaapi') {
            $cmd = [...$cmd, '-rc_mode', 'CBR', '-async_depth', '1', '-aud', '1'];
        }

        return [...$cmd, '-flush_packets', '1', '-max_delay', '0', '-an', '-f', 'h264', $tcpUri];
    }

    public function start(StreamProfile $profile): void
    {
        if ($this->running && $this->isHealthy() && $this->profileMatches($profile)) {
            return;
        }
        $this->restart($profile);
    }

    public function restart(StreamProfile $profile): void
    {
        $this->stop();
        $this->activeEncoder = $this->preferredEncoder;
        $this->captureSource = $this->preferredCaptureSource;
        $this->triedZeroCopyFallback = false;
        $this->triedCaptureFallback = false;
        $this->triedEncoderFallback = false;
        $this->lastError = '';
        $this->activeProfile = $profile;
        $this->startInternal($profile);
    }

    public function stop(): void
    {
        $wasNative = $this->isNativeHost();
        $this->running = false;
        if ($this->watchdogTimer !== null) {
            $this->loop->cancelTimer($this->watchdogTimer);
            $this->watchdogTimer = null;
        }
        if ($this->flushTimer !== null) {
            $this->loop->cancelTimer($this->flushTimer);
            $this->flushTimer = null;
        }
        if ($this->activeConn !== null) {
            $this->activeConn->close();
            $this->activeConn = null;
        }
        if ($this->tcpServer !== null) {
            $this->tcpServer->close();
            $this->tcpServer = null;
        }
        if (is_resource($this->stdinPipe)) {
            if ($wasNative) {
                @fwrite($this->stdinPipe, "QUIT\n");
                @fflush($this->stdinPipe);
            }
            @fclose($this->stdinPipe);
            $this->stdinPipe = null;
        }
        if (is_resource($this->proc)) {
            @proc_terminate($this->proc);
            @proc_close($this->proc);
            $this->proc = null;
        }
        if ($this->stderrFile !== null) {
            @unlink($this->stderrFile);
            $this->stderrFile = null;
        }
        $this->buffer = '';
        $this->cachedSps = '';
        $this->cachedPps = '';
        $this->pendingAu = '';
        $this->pendingIsKeyframe = false;
    }

    public function isNativeHost(): bool
    {
        return $this->captureSource === self::CAPTURE_NATIVE_HOST
            && $this->nativeHostBin !== null
            && $this->nativeHostBin !== '';
    }

    public function requestIdr(): bool
    {
        return $this->sendNativeCommand("IDR\n");
    }

    /**
     * Apply a validated stream_feedback reply to an active session's stored profile
     * and live capture backend without crashing on non-native ffmpeg or inactive streamers.
     *
     * @param array<string, mixed> $feedbackRaw
     * @param array<string, mixed> $replyHeader
     * @param array<string, mixed> $sessionMeta
     * @return array{
     *     profile: StreamProfile|null,
     *     idr_requested: bool,
     *     idr_applied: bool,
     *     idr_reason: string|null,
     *     bitrate_changed: bool,
     *     bitrate_kbps: int|null,
     *     bitrate_applied: bool,
     *     bitrate_reason: string|null,
     *     packet_loss_percent: float,
     * }
     */
    public static function applyStreamFeedback(
        array $feedbackRaw,
        array $replyHeader,
        array &$sessionMeta,
        ?self $streamer,
    ): array {
        $feedback = ReceiverFeedback::fromArray($feedbackRaw);
        $sessionMeta['last_seen_unix'] = time();

        $storedProf = $sessionMeta['profile'] ?? null;
        $newBr = (int) ($replyHeader['session']['profile']['bitrate_kbps'] ?? 0);
        $bitrateChanged = false;
        $bitrateApplied = false;
        $bitrateReason = null;
        $targetBitrate = null;

        if ($newBr >= 500 && $storedProf instanceof StreamProfile) {
            $targetBitrate = $newBr;
            if ($newBr !== $storedProf->bitrateKbps) {
                $bitrateChanged = true;
                $storedProf = $storedProf->withBitrateKbps($newBr);
                $sessionMeta['profile'] = $storedProf;
                if ($streamer === null || !$streamer->isHealthy()) {
                    $bitrateReason = 'streamer_inactive';
                } elseif (!$streamer->isNativeHost()) {
                    $bitrateReason = 'non_native_encoder';
                } else {
                    $bitrateApplied = $streamer->updateBitrate($newBr);
                    if (!$bitrateApplied) {
                        $bitrateReason = 'command_write_failed';
                    }
                }
            }
        }

        $idrRequested = $feedback->requestIdr || (($replyHeader['idr_requested'] ?? false) === true);
        $idrApplied = false;
        $idrReason = null;
        if ($idrRequested) {
            if ($streamer === null || !$streamer->isHealthy()) {
                $idrReason = 'streamer_inactive';
            } elseif (!$streamer->isNativeHost()) {
                $idrReason = 'non_native_encoder';
            } else {
                $idrApplied = $streamer->requestIdr();
                if (!$idrApplied) {
                    $idrReason = 'command_write_failed';
                }
            }
        }

        return [
            'profile' => $storedProf instanceof StreamProfile ? $storedProf : null,
            'idr_requested' => $idrRequested,
            'idr_applied' => $idrApplied,
            'idr_reason' => $idrReason,
            'bitrate_changed' => $bitrateChanged,
            'bitrate_kbps' => $targetBitrate,
            'bitrate_applied' => $bitrateApplied,
            'bitrate_reason' => $bitrateReason,
            'packet_loss_percent' => $feedback->packetLossPercent,
        ];
    }

    public function updateBitrate(int $bitrateKbps): bool
    {
        $kbps = max(500, min(50_000, $bitrateKbps));
        if (!$this->sendNativeCommand("BITRATE {$kbps}\n")) {
            return false;
        }
        if ($this->activeProfile !== null) {
            $this->activeProfile = $this->activeProfile->withBitrateKbps($kbps);
        }

        return true;
    }

    public function setDrawMouseLive(bool $drawMouse): bool
    {
        $this->drawMouse = $drawMouse;

        return $this->sendNativeCommand($drawMouse ? "DRAW_MOUSE 1\n" : "DRAW_MOUSE 0\n");
    }

    public function setAudioEnabled(bool $enabled): bool
    {
        $this->audioEnabled = $enabled;

        return $this->sendNativeCommand($enabled ? "AUDIO 1\n" : "AUDIO 0\n");
    }

    public function audioEnabled(): bool
    {
        return $this->audioEnabled;
    }

    public function setPixelCrisp(bool $enabled): void
    {
        $this->pixelCrisp = $enabled;
    }

    public function pixelCrisp(): bool
    {
        return $this->pixelCrisp;
    }

    private function sendNativeCommand(string $line): bool
    {
        if (!$this->isNativeHost() || !$this->running || !is_resource($this->stdinPipe)) {
            return false;
        }
        $written = @fwrite($this->stdinPipe, $line);
        if ($written === false || $written === 0) {
            return false;
        }
        @fflush($this->stdinPipe);

        return true;
    }

    public function isRunning(): bool
    {
        return $this->running;
    }

    public function isHealthy(): bool
    {
        if (!$this->running || !is_resource($this->proc)) {
            return false;
        }
        $status = @proc_get_status($this->proc);

        return is_array($status) && ($status['running'] ?? false) === true;
    }

    public function activeProfile(): ?StreamProfile
    {
        return $this->activeProfile;
    }

    public function profileMatches(StreamProfile $profile, ?bool $drawMouse = null): bool
    {
        $active = $this->activeProfile;
        if ($active === null) {
            return false;
        }
        if ($drawMouse !== null && $this->drawMouse !== $drawMouse) {
            return false;
        }

        return $active->width === $profile->width
            && $active->height === $profile->height
            && $active->fps === $profile->fps
            && $active->bitrateKbps === $profile->bitrateKbps;
    }

    public function setDrawMouse(bool $drawMouse): void
    {
        $this->drawMouse = $drawMouse;
    }

    public function drawMouse(): bool
    {
        return $this->drawMouse;
    }

    public function lastError(): string
    {
        return $this->lastError;
    }

    public function framesEmitted(): int
    {
        return $this->framesEmitted;
    }

    public function activeEncoder(): string
    {
        return $this->activeEncoder;
    }

    public function captureSource(): string
    {
        return $this->captureSource;
    }

    private function startInternal(StreamProfile $profile): void
    {
        if ($this->flushTimer !== null) {
            $this->loop->cancelTimer($this->flushTimer);
            $this->flushTimer = null;
        }
        $this->buffer = '';
        $this->cachedSps = '';
        $this->cachedPps = '';
        $this->pendingAu = '';
        $this->pendingIsKeyframe = false;
        $this->framesEmitted = 0;

        $server = new SocketServer('127.0.0.1:0', [], $this->loop);
        $this->tcpServer = $server;
        $this->running = true;
        $this->startedAt = microtime(true);

        $nativeMode = $this->isNativeHost();

        $server->on('connection', function (ConnectionInterface $conn) use ($profile, $nativeMode): void {
            if ($this->activeConn !== null) {
                $conn->close();

                return;
            }
            self::enableTcpNoDelay($conn);
            $this->activeConn = $conn;
            $conn->on('data', function (string $chunk) use ($conn, $profile, $nativeMode): void {
                if (!$this->running) {
                    return;
                }
                $this->buffer .= $chunk;
                if ($nativeMode) {
                    $messages = self::parseFramedMessages($this->buffer);
                    foreach ($messages as $msg) {
                        if ($msg['kind'] === 1) {
                            $this->emitUnit([
                                'payload' => $msg['payload'],
                                'is_keyframe' => ($msg['flags'] & 1) !== 0,
                            ], $profile, $msg['pts_ms'] * 1000);
                        } elseif ($msg['kind'] === 2) {
                            $this->emitAudioFrame($msg['payload'], $msg['pts_ms'] * 1000);
                        }
                    }

                    return;
                }
                $units = self::extractH264AccessUnits(
                    $this->buffer,
                    $this->cachedSps,
                    $this->cachedPps,
                    $this->pendingAu,
                    $this->pendingIsKeyframe,
                );
                foreach ($units as $unit) {
                    $this->emitUnit($unit, $profile);
                }
                if ($this->flushTimer !== null) {
                    $this->loop->cancelTimer($this->flushTimer);
                    $this->flushTimer = null;
                }
                if ($this->pendingAu !== '' || self::hasTrailingVclNal($this->buffer)) {
                    $chunkLen = strlen($chunk);
                    if ($chunkLen > 0 && $chunkLen < 65536 && ($chunkLen % 32768) !== 0 && self::isSocketDrained($conn)) {
                        while (($unit = self::flushTrailingAccessUnit(
                            $this->buffer,
                            $this->pendingAu,
                            $this->pendingIsKeyframe,
                            $this->cachedSps,
                            $this->cachedPps,
                        )) !== null) {
                            $this->emitUnit($unit, $profile);
                        }
                    } else {
                        $this->flushTimer = $this->loop->addTimer(0.004, function () use ($profile): void {
                            $this->flushTimer = null;
                            if (!$this->running) {
                                return;
                            }
                            while (($unit = self::flushTrailingAccessUnit(
                                $this->buffer,
                                $this->pendingAu,
                                $this->pendingIsKeyframe,
                                $this->cachedSps,
                                $this->cachedPps,
                            )) !== null) {
                                $this->emitUnit($unit, $profile);
                            }
                        });
                    }
                }
            });
            $conn->on('close', function (): void {
                $this->handleUnexpectedExitOrClose();
            });
        });

        $rawAddr = (string) $server->getAddress();
        $cleanAddr = (string) preg_replace('#^tcp://#i', '', $rawAddr);
        if ($nativeMode) {
            $cmd = self::buildNativeHostCommand(
                (string) $this->nativeHostBin,
                $cleanAddr,
                $profile,
                $this->drawMouse,
                $this->audioEnabled,
                $this->nativeHostSyntheticTest,
            );
        } else {
            $tcpUri = 'tcp://' . $cleanAddr;
            if (!str_contains($tcpUri, '?')) {
                $tcpUri .= '?tcp_nodelay=1';
            }
            $cmd = self::buildFfmpegCommand($tcpUri, $profile, $this->osEnv, $this->activeEncoder, $this->captureSource, $this->drawMouse, $this->pixelCrisp);
        }
        $nullDev = PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null';
        $tmpErr = @tempnam(sys_get_temp_dir(), $nativeMode ? 'rigmesh-sh-' : 'rigmesh-ff-');
        $stderrTarget = is_string($tmpErr) && $tmpErr !== '' ? $tmpErr : $nullDev;
        $this->stderrFile = ($stderrTarget !== $nullDev) ? $stderrTarget : null;
        $pipes = [];
        $proc = @proc_open(
            $cmd,
            [
                0 => ['pipe', 'r'],
                1 => ['file', $nullDev, 'w'],
                2 => ['file', $stderrTarget, 'w'],
            ],
            $pipes,
            null,
            null,
            ['bypass_shell' => true],
        );
        if (!is_resource($proc)) {
            $this->handleUnexpectedExitOrClose(
                $nativeMode
                    ? 'Failed to spawn native rigmesh_stream_host.'
                    : "Failed to spawn ffmpeg ({$this->activeEncoder}).",
            );

            return;
        }
        $this->proc = $proc;
        $this->stdinPipe = $pipes[0] ?? null;

        $this->watchdogTimer = $this->loop->addPeriodicTimer(0.5, function (): void {
            if (!$this->running) {
                if ($this->watchdogTimer !== null) {
                    $this->loop->cancelTimer($this->watchdogTimer);
                    $this->watchdogTimer = null;
                }

                return;
            }
            if (!is_resource($this->proc)) {
                $this->handleUnexpectedExitOrClose("Capture ({$this->activeEncoder}/{$this->captureSource}) process handle closed unexpectedly.");

                return;
            }
            $status = @proc_get_status($this->proc);
            if (is_array($status) && ($status['running'] ?? true) === false) {
                $this->handleUnexpectedExitOrClose();

                return;
            }
            if ($this->framesEmitted === 0 && (microtime(true) - $this->startedAt) >= 2.5) {
                $this->handleUnexpectedExitOrClose("Capture ({$this->activeEncoder}/{$this->captureSource}) produced no frames within 2.5s");
            }
        });
    }

    /**
     * @param array{payload: string, is_keyframe: bool} $unit
     */
    private function emitUnit(array $unit, StreamProfile $profile, ?int $ptsUs = null): void
    {
        $this->frameSeq++;
        $this->framesEmitted++;
        $frame = new EncodedFrame(
            track: MediaTrack::Video,
            frameId: $this->frameSeq,
            ptsUs: $ptsUs ?? (int) (hrtime(true) / 1_000),
            isKeyframe: $unit['is_keyframe'],
            codec: 'h264',
            payload: $unit['payload'],
            width: $profile->width,
            height: $profile->height,
        );
        ($this->onFrame)($frame);
    }

    private function emitAudioFrame(string $payload, int $ptsUs): void
    {
        $this->audioFrameSeq++;
        $frame = new EncodedFrame(
            track: MediaTrack::Audio,
            frameId: $this->audioFrameSeq,
            ptsUs: $ptsUs,
            isKeyframe: true,
            codec: 'ima-adpcm',
            payload: $payload,
            width: 0,
            height: 0,
        );
        ($this->onFrame)($frame);
    }

    private function handleUnexpectedExitOrClose(string $fallbackReason = ''): void
    {
        if (!$this->running) {
            return;
        }
        $failedEncoder = $this->activeEncoder;
        $failedCapture = $this->captureSource;
        $stderrTail = $this->readStderrTail();
        $errMsg = $stderrTail !== ''
            ? $stderrTail
            : ($fallbackReason !== '' ? $fallbackReason : "Capture ({$failedEncoder}/{$failedCapture}) stopped unexpectedly.");
        $this->lastError = $errMsg;

        $canFallbackNativeHost = $this->framesEmitted === 0
            && $this->captureSource === self::CAPTURE_NATIVE_HOST
            && !$this->triedNativeHostFallback
            && $this->activeProfile !== null;
        $canFallbackZeroCopy = !$canFallbackNativeHost
            && $this->framesEmitted === 0
            && $this->captureSource === self::CAPTURE_DDAGRAB_CUDA
            && !$this->triedZeroCopyFallback
            && $this->activeProfile !== null;
        $canFallbackCapture = !$canFallbackNativeHost
            && !$canFallbackZeroCopy
            && $this->framesEmitted === 0
            && $this->captureSource === 'ddagrab'
            && !$this->triedCaptureFallback
            && $this->activeProfile !== null;
        $canFallbackEncoder = !$canFallbackNativeHost
            && !$canFallbackZeroCopy
            && !$canFallbackCapture
            && $this->framesEmitted === 0
            && $this->activeEncoder !== 'libx264'
            && $this->allowLibx264Fallback
            && !$this->triedEncoderFallback
            && $this->activeProfile !== null;

        $profile = $this->activeProfile;
        $this->stop();

        if ($canFallbackNativeHost && $profile !== null) {
            $this->triedNativeHostFallback = true;
            if ($this->cacheZeroCopyFailure) {
                self::$nativeHostUnavailable = true;
            }
            $nextCapture = ($this->osEnv === OsEnvironment::Windows)
                ? (
                    $this->activeEncoder === 'h264_nvenc'
                    && !self::$zeroCopyCudaUnavailable
                    && in_array('ddagrab', $this->ffmpegFilters, true)
                    && in_array('hwmap', $this->ffmpegFilters, true)
                    && in_array('scale_cuda', $this->ffmpegFilters, true)
                        ? self::CAPTURE_DDAGRAB_CUDA
                        : 'ddagrab'
                )
                : 'x11grab';
            $this->logWarning("Native stream host failed ({$errMsg}); falling back to {$nextCapture} with {$this->activeEncoder}.");
            $this->captureSource = $nextCapture;
            try {
                $this->startInternal($profile);
            } catch (Throwable $e) {
                $this->lastError = PrivacySanitizer::sanitizeString($e->getMessage());
                $this->logWarning("Fallback capture {$nextCapture} failed: {$this->lastError}");
                $this->stop();
            }
        } elseif ($canFallbackZeroCopy && $profile !== null) {
            $this->logWarning("Zero-copy {$failedCapture} failed ({$errMsg}); falling back to ddagrab with {$this->activeEncoder}.");
            $this->triedZeroCopyFallback = true;
            if ($this->cacheZeroCopyFailure) {
                self::$zeroCopyCudaUnavailable = true;
            }
            $this->captureSource = 'ddagrab';
            try {
                $this->startInternal($profile);
            } catch (Throwable $e) {
                $this->lastError = PrivacySanitizer::sanitizeString($e->getMessage());
                $this->logWarning("Fallback capture ddagrab failed: {$this->lastError}");
                $this->stop();
            }
        } elseif ($canFallbackCapture && $profile !== null) {
            $this->logWarning("Capture {$failedCapture} failed ({$errMsg}); falling back to gdigrab with {$this->activeEncoder}.");
            $this->triedCaptureFallback = true;
            $this->captureSource = 'gdigrab';
            try {
                $this->startInternal($profile);
            } catch (Throwable $e) {
                $this->lastError = PrivacySanitizer::sanitizeString($e->getMessage());
                $this->logWarning("Fallback capture gdigrab failed: {$this->lastError}");
                $this->stop();
            }
        } elseif ($canFallbackEncoder && $profile !== null) {
            $this->logWarning("Encoder {$failedEncoder} failed ({$errMsg}); falling back to libx264.");
            $this->triedEncoderFallback = true;
            $this->activeEncoder = 'libx264';
            try {
                $this->startInternal($profile);
            } catch (Throwable $e) {
                $this->lastError = PrivacySanitizer::sanitizeString($e->getMessage());
                $this->logWarning("Fallback encoder libx264 failed: {$this->lastError}");
                $this->stop();
            }
        } else {
            $this->logWarning("Video capture stopped ({$failedEncoder}/{$failedCapture}): {$errMsg}");
        }
    }

    private function readStderrTail(): string
    {
        if ($this->stderrFile === null || !is_file($this->stderrFile)) {
            return '';
        }
        $raw = @file_get_contents($this->stderrFile);
        if (!is_string($raw)) {
            return '';
        }
        $lines = array_values(array_filter(array_map('trim', preg_split('/\r?\n/', $raw) ?: []), static fn (string $l): bool => $l !== ''));
        if ($lines === []) {
            return '';
        }
        $last = PrivacySanitizer::sanitizeString((string) end($lines));

        return strlen($last) > 300 ? substr($last, 0, 297) . '...' : $last;
    }

    private function logWarning(string $message): void
    {
        if ($this->onLog !== null) {
            ($this->onLog)($message);
        }
    }

    /**
     * @return array{0: int, 1: int}|null [position, startCodeLength]
     */
    private static function findStartCode(string $buffer, int $offset): ?array
    {
        $pos4 = strpos($buffer, "\x00\x00\x00\x01", $offset);
        $pos3 = strpos($buffer, "\x00\x00\x01", $offset);

        if ($pos4 === false && $pos3 === false) {
            return null;
        }
        if ($pos4 !== false && ($pos3 === false || $pos4 < $pos3)) {
            return [$pos4, 4];
        }

        return [(int) $pos3, 3];
    }
}
