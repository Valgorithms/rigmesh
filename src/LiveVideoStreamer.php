<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh;

use React\EventLoop\LoopInterface;
use React\EventLoop\TimerInterface;
use React\Socket\ConnectionInterface;
use React\Socket\SocketServer;
use Throwable;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Stream\Model\EncodedFrame;
use Valgorithms\Rigmesh\Stream\Model\MediaTrack;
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

    /** @var callable(EncodedFrame): void */
    private $onFrame;

    private ?SocketServer $tcpServer = null;
    private ?ConnectionInterface $activeConn = null;
    private ?TimerInterface $startupTimer = null;
    private ?TimerInterface $flushTimer = null;

    /** @var resource|null */
    private $proc = null;

    /** @var resource|null */
    private $stdinPipe = null;

    private bool $running = false;
    private bool $triedFallback = false;
    private string $activeEncoder;
    private string $captureSource;
    private ?StreamProfile $activeProfile = null;
    private int $frameSeq = 0;
    private int $framesEmitted = 0;
    private string $buffer = '';
    private string $cachedSps = '';
    private string $cachedPps = '';
    private string $pendingAu = '';
    private bool $pendingIsKeyframe = false;

    /**
     * @param callable(EncodedFrame): void $onFrame
     */
    public function __construct(
        private readonly LoopInterface $loop,
        private readonly OsEnvironment $osEnv,
        string $encoder,
        string $captureSource,
        callable $onFrame,
        private readonly bool $allowLibx264Fallback = true,
    ) {
        $this->activeEncoder = trim($encoder) !== '' ? trim($encoder) : 'libx264';
        $this->captureSource = trim($captureSource) !== '' ? trim($captureSource) : 'synthetic';
        $this->onFrame = $onFrame;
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

    public static function resolveDefaultCaptureSource(OsEnvironment $osEnv, bool $ffmpegAvailable): string
    {
        if (!$ffmpegAvailable) {
            return 'synthetic';
        }
        if ($osEnv === OsEnvironment::Windows) {
            return 'gdigrab';
        }
        $display = getenv('DISPLAY');
        if (is_string($display) && trim($display) !== '') {
            return 'x11grab';
        }

        return 'synthetic';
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
    ): array {
        $w = max(160, $profile->width - ($profile->width % 2));
        $h = max(120, $profile->height - ($profile->height % 2));
        $fps = max(5, min(120, $profile->fps));
        $kbps = max(500, $profile->bitrateKbps);
        $bufKbps = max(1000, (int) ($kbps / 2));
        $gop = (string) max(15, $fps);
        $scaleFilter = "scale=w={$w}:h={$h}:force_original_aspect_ratio=decrease,scale=trunc(iw/2)*2:trunc(ih/2)*2,format=yuv420p";

        $cmd = ['ffmpeg', '-hide_banner', '-loglevel', 'error'];

        if ($captureSource === 'lavfi') {
            $cmd = [...$cmd, '-f', 'lavfi', '-re', '-i', "testsrc2=size={$w}x{$h}:rate={$fps}", '-vf', $scaleFilter];
        } elseif ($captureSource === 'ddagrab' && $osEnv === OsEnvironment::Windows) {
            $cmd = [...$cmd, '-filter_complex', "ddagrab=framerate={$fps},hwdownload,format=bgra,{$scaleFilter}"];
        } elseif ($captureSource === 'gdigrab' || $osEnv === OsEnvironment::Windows) {
            $cmd = [...$cmd, '-f', 'gdigrab', '-framerate', (string) $fps, '-draw_mouse', '1', '-i', 'desktop', '-vf', $scaleFilter];
        } else {
            $display = getenv('DISPLAY');
            $targetDisplay = is_string($display) && trim($display) !== '' ? trim($display) : ':0.0';
            $cmd = [...$cmd, '-f', 'x11grab', '-framerate', (string) $fps, '-i', $targetDisplay, '-vf', $scaleFilter];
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
            $cmd = [...$cmd, '-preset', 'p1', '-tune', 'ull', '-zerolatency', '1', '-rc', 'cbr', '-forced-idr', '1', '-aud', '1'];
        } elseif ($encoder === 'libx264') {
            $cmd = [...$cmd, '-preset', 'ultrafast', '-tune', 'zerolatency', '-x264-params', 'repeat-headers=1:bframes=0:scenecut=0:slices=1:sliced-threads=0:aud=1'];
        } elseif ($encoder === 'h264_amf') {
            $cmd = [...$cmd, '-usage', 'ultralowlatency'];
        } elseif ($encoder === 'h264_qsv') {
            $cmd = [...$cmd, '-preset', 'veryfast', '-async_depth', '1'];
        } elseif ($encoder === 'h264_vaapi') {
            $cmd = [...$cmd, '-rc_mode', 'CBR'];
        }

        return [...$cmd, '-an', '-f', 'h264', $tcpUri];
    }

    public function start(StreamProfile $profile): void
    {
        if ($this->running) {
            return;
        }
        $this->triedFallback = false;
        $this->activeProfile = $profile;
        $this->startInternal($profile);
    }

    public function stop(): void
    {
        $this->running = false;
        if ($this->startupTimer !== null) {
            $this->loop->cancelTimer($this->startupTimer);
            $this->startupTimer = null;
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
            @fwrite($this->stdinPipe, "q\n");
            @fflush($this->stdinPipe);
            @fclose($this->stdinPipe);
            $this->stdinPipe = null;
        }
        if (is_resource($this->proc)) {
            @proc_terminate($this->proc);
            @proc_close($this->proc);
            $this->proc = null;
        }
        $this->buffer = '';
        $this->cachedSps = '';
        $this->cachedPps = '';
        $this->pendingAu = '';
        $this->pendingIsKeyframe = false;
    }

    public function isRunning(): bool
    {
        return $this->running;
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

        $server->on('connection', function (ConnectionInterface $conn) use ($profile): void {
            if ($this->activeConn !== null) {
                $conn->close();

                return;
            }
            $this->activeConn = $conn;
            $conn->on('data', function (string $chunk) use ($profile): void {
                if (!$this->running) {
                    return;
                }
                $this->buffer .= $chunk;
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
                if ($this->pendingAu !== '') {
                    $this->flushTimer = $this->loop->addTimer(0.005, function () use ($profile): void {
                        $this->flushTimer = null;
                        if (!$this->running) {
                            return;
                        }
                        $unit = self::flushPendingAccessUnit(
                            $this->pendingAu,
                            $this->pendingIsKeyframe,
                            $this->cachedSps,
                            $this->cachedPps,
                        );
                        if ($unit !== null) {
                            $this->emitUnit($unit, $profile);
                        }
                    });
                }
            });
            $conn->on('close', function (): void {
                $this->handleUnexpectedExitOrClose();
            });
        });

        $rawAddr = (string) $server->getAddress();
        $tcpUri = 'tcp://' . preg_replace('#^tcp://#i', '', $rawAddr);
        $cmd = self::buildFfmpegCommand($tcpUri, $profile, $this->osEnv, $this->activeEncoder, $this->captureSource);
        $nullDev = PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null';
        $pipes = [];
        $proc = @proc_open(
            $cmd,
            [
                0 => ['pipe', 'r'],
                1 => ['file', $nullDev, 'w'],
                2 => ['file', $nullDev, 'w'],
            ],
            $pipes,
            null,
            null,
            ['bypass_shell' => true],
        );
        if (!is_resource($proc)) {
            $this->handleUnexpectedExitOrClose();

            return;
        }
        $this->proc = $proc;
        $this->stdinPipe = $pipes[0] ?? null;

        $this->startupTimer = $this->loop->addTimer(2.0, function (): void {
            $this->startupTimer = null;
            if (!$this->running || $this->framesEmitted > 0 || !is_resource($this->proc)) {
                return;
            }
            $status = @proc_get_status($this->proc);
            if (is_array($status) && ($status['running'] ?? true) === false) {
                $this->handleUnexpectedExitOrClose();
            }
        });
    }

    /**
     * @param array{payload: string, is_keyframe: bool} $unit
     */
    private function emitUnit(array $unit, StreamProfile $profile): void
    {
        $this->frameSeq++;
        $this->framesEmitted++;
        $frame = new EncodedFrame(
            track: MediaTrack::Video,
            frameId: $this->frameSeq,
            ptsUs: (int) (hrtime(true) / 1_000),
            isKeyframe: $unit['is_keyframe'],
            codec: 'h264',
            payload: $unit['payload'],
            width: $profile->width,
            height: $profile->height,
        );
        ($this->onFrame)($frame);
    }

    private function handleUnexpectedExitOrClose(): void
    {
        if (!$this->running) {
            return;
        }
        $canFallback = $this->framesEmitted === 0
            && $this->activeEncoder !== 'libx264'
            && $this->allowLibx264Fallback
            && !$this->triedFallback
            && $this->activeProfile !== null;

        $profile = $this->activeProfile;
        $this->stop();

        if ($canFallback && $profile !== null) {
            $this->triedFallback = true;
            $this->activeEncoder = 'libx264';
            try {
                $this->startInternal($profile);
            } catch (Throwable) {
                $this->stop();
            }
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
