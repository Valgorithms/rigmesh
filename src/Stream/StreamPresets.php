<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Stream;

use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Stream\Model\AudioCodec;
use Valgorithms\Rigmesh\Stream\Model\StreamProfile;
use Valgorithms\Rigmesh\Stream\Model\VideoCodec;

/**
 * Reusable viewer and stream-host preset definitions.
 *
 * Keeps CLI, Desktop, embedded WebGL2 viewer, and external (e.g. Android) callers aligned on
 * preset IDs, frame-rate/bitrate caps, filtering mode, integer scaling, audio, and direct input.
 */
final class StreamPresets
{
    public const string SCHEMA = 'rigmesh.stream.preset.v1';

    public const string ID_SMOOTH_DEFAULT = 'smooth-default';
    public const string ID_BYOND_PIXEL_CRISP = 'byond-pixel-crisp';

    public const string FILTER_LINEAR = 'linear';
    public const string FILTER_NEAREST = 'nearest';

    public const int DEFAULT_WIDTH = 1280;
    public const int DEFAULT_HEIGHT = 720;
    public const int MIN_WIDTH = 160;
    public const int MAX_WIDTH = 3840;
    public const int MIN_HEIGHT = 120;
    public const int MAX_HEIGHT = 2160;
    public const int MIN_FPS = 15;
    public const int MAX_FPS = 120;
    public const int MIN_BITRATE_KBPS = 500;
    public const int MAX_BITRATE_KBPS = 50_000;

    public const int PIXEL_CRISP_FPS = 60;
    public const int PIXEL_CRISP_BITRATE_KBPS = 20_000;
    public const int AUDIO_SAMPLE_RATE_HZ = 48_000;

    /**
     * Default smooth desktop streaming preset.
     *
     * @return array{
     *   schema: string,
     *   id: string,
     *   label: string,
     *   width: int,
     *   height: int,
     *   fps: int,
     *   bitrate_kbps: int,
     *   video_codec: string,
     *   keyframe_interval_frames: int,
     *   filter: string,
     *   image_rendering: string,
     *   integer_scale: bool,
     *   tile_size_hint: int|null,
     *   audio: bool,
     *   audio_codec: string,
     *   audio_sample_rate_hz: int,
     *   audio_backend: string,
     *   direct_input: bool,
     *   input_mode: string,
     *   provenance: string
     * }
     */
    public static function smoothDefault(?int $width = null, ?int $height = null): array
    {
        return [
            'schema' => self::SCHEMA,
            'id' => self::ID_SMOOTH_DEFAULT,
            'label' => 'Smooth (Default)',
            'width' => self::clampWidth($width ?? self::DEFAULT_WIDTH),
            'height' => self::clampHeight($height ?? self::DEFAULT_HEIGHT),
            'fps' => 30,
            'bitrate_kbps' => 4_000,
            'video_codec' => VideoCodec::H264->value,
            'keyframe_interval_frames' => 60,
            'filter' => self::FILTER_LINEAR,
            'image_rendering' => 'auto',
            'integer_scale' => false,
            'tile_size_hint' => null,
            'audio' => false,
            'audio_codec' => 'ima-adpcm',
            'audio_sample_rate_hz' => self::AUDIO_SAMPLE_RATE_HZ,
            'audio_backend' => 'wasapi',
            'direct_input' => true,
            'input_mode' => 'pc',
            'provenance' => Provenance::Untested->value,
        ];
    }

    /**
     * Pixel-Crisp preset tuned for BYOND / DreamSeeker (32x32 tiles) and 2D pixel-art games.
     *
     * Uses GL_NEAREST sampling, CSS `image-rendering: pixelated`, integer-friendly letterbox
     * scaling, 60 fps, 48 kHz IMA-ADPCM/WASAPI audio, high bitrate within existing 50 Mbps caps
     * to avoid chroma/QP mushiness on sharp edges, and direct PC mouse/keyboard pass-through.
     *
     * @return array{
     *   schema: string,
     *   id: string,
     *   label: string,
     *   width: int,
     *   height: int,
     *   fps: int,
     *   bitrate_kbps: int,
     *   video_codec: string,
     *   keyframe_interval_frames: int,
     *   filter: string,
     *   image_rendering: string,
     *   integer_scale: bool,
     *   tile_size_hint: int|null,
     *   audio: bool,
     *   audio_codec: string,
     *   audio_sample_rate_hz: int,
     *   audio_backend: string,
     *   direct_input: bool,
     *   input_mode: string,
     *   provenance: string
     * }
     */
    public static function byondPixelCrisp(?int $width = null, ?int $height = null): array
    {
        return [
            'schema' => self::SCHEMA,
            'id' => self::ID_BYOND_PIXEL_CRISP,
            'label' => 'Pixel-Crisp (BYOND / 2D)',
            'width' => self::clampWidth($width ?? self::DEFAULT_WIDTH),
            'height' => self::clampHeight($height ?? self::DEFAULT_HEIGHT),
            'fps' => self::PIXEL_CRISP_FPS,
            'bitrate_kbps' => self::PIXEL_CRISP_BITRATE_KBPS,
            'video_codec' => VideoCodec::H264->value,
            'keyframe_interval_frames' => self::PIXEL_CRISP_FPS,
            'filter' => self::FILTER_NEAREST,
            'image_rendering' => 'pixelated',
            'integer_scale' => true,
            'tile_size_hint' => 32,
            'audio' => true,
            'audio_codec' => 'ima-adpcm',
            'audio_sample_rate_hz' => self::AUDIO_SAMPLE_RATE_HZ,
            'audio_backend' => 'wasapi',
            'direct_input' => true,
            'input_mode' => 'pc',
            'provenance' => Provenance::Untested->value,
        ];
    }

    /**
     * @return array<string, array<string, mixed>>
     */
    public static function all(): array
    {
        return [
            self::ID_SMOOTH_DEFAULT => self::smoothDefault(),
            self::ID_BYOND_PIXEL_CRISP => self::byondPixelCrisp(),
        ];
    }

    /**
     * @return array<string, mixed>|null
     */
    public static function find(string $id, ?int $width = null, ?int $height = null): ?array
    {
        $norm = strtolower(trim($id));

        return match ($norm) {
            self::ID_SMOOTH_DEFAULT => self::smoothDefault($width, $height),
            self::ID_BYOND_PIXEL_CRISP => self::byondPixelCrisp($width, $height),
            default => null,
        };
    }

    public static function normalizePresetId(string $id): string
    {
        $norm = strtolower(trim($id));

        return match ($norm) {
            self::ID_BYOND_PIXEL_CRISP => self::ID_BYOND_PIXEL_CRISP,
            default => self::ID_SMOOTH_DEFAULT,
        };
    }

    public static function normalizeFilter(string $filter): string
    {
        return strtolower(trim($filter)) === self::FILTER_NEAREST
            ? self::FILTER_NEAREST
            : self::FILTER_LINEAR;
    }

    /**
     * @param string|array<string, mixed> $preset
     */
    public static function toStreamProfile(string|array $preset, ?int $width = null, ?int $height = null): StreamProfile
    {
        if (is_string($preset)) {
            $resolved = self::find($preset, $width, $height) ?? self::smoothDefault($width, $height);
        } else {
            $resolved = $preset;
        }

        $w = self::clampWidth($width ?? (int) ($resolved['width'] ?? self::DEFAULT_WIDTH));
        $h = self::clampHeight($height ?? (int) ($resolved['height'] ?? self::DEFAULT_HEIGHT));
        $fps = self::clampFps((int) ($resolved['fps'] ?? 30));
        $bitrate = self::clampBitrateKbps((int) ($resolved['bitrate_kbps'] ?? 4_000));
        $codec = VideoCodec::tryFrom((string) ($resolved['video_codec'] ?? VideoCodec::H264->value)) ?? VideoCodec::H264;
        $gop = max(15, (int) ($resolved['keyframe_interval_frames'] ?? $fps));

        return new StreamProfile(
            width: $w,
            height: $h,
            fps: $fps,
            bitrateKbps: $bitrate,
            videoCodec: $codec,
            audioCodec: AudioCodec::Opus,
            audioChannels: 2,
            audioSampleRateHz: self::AUDIO_SAMPLE_RATE_HZ,
            keyframeIntervalFrames: $gop,
        );
    }

    private static function clampWidth(int $width): int
    {
        return max(self::MIN_WIDTH, min(self::MAX_WIDTH, $width));
    }

    private static function clampHeight(int $height): int
    {
        return max(self::MIN_HEIGHT, min(self::MAX_HEIGHT, $height));
    }

    private static function clampFps(int $fps): int
    {
        return max(self::MIN_FPS, min(self::MAX_FPS, $fps));
    }

    private static function clampBitrateKbps(int $bitrateKbps): int
    {
        return max(self::MIN_BITRATE_KBPS, min(self::MAX_BITRATE_KBPS, $bitrateKbps));
    }
}
