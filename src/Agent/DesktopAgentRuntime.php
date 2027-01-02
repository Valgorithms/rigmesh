<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Agent;

use InvalidArgumentException;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Audio\AudioServer;
use Valgorithms\Rigmesh\Peripherals\Driver\InputInjectorInterface;
use Valgorithms\Rigmesh\Peripherals\Model\HidEvent;
use Valgorithms\Rigmesh\Peripherals\Model\InputEventKind;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\SwitchableInputInjector;

/**
 * Cross-OS desktop agent runtime executing screenshots, high-level HID input,
 * clipboard sync, window/app operations, jailed workspace file I/O, policy-gated
 * command execution, audio control, and Emergency Stop without POSIX-only APIs.
 */
final class DesktopAgentRuntime
{
    public const int MAX_CLIPBOARD_BYTES = 65_536;
    public const int MAX_FILE_BYTES = 524_288;
    public const int MAX_EXEC_OUTPUT_BYTES = 65_536;
    public const int MAX_SCREENSHOT_BYTES = 1_572_864;

    private int $nextSeq = 1;

    private VirtualInputBackend $virtualBackend;

    /** @var (callable(list<string>, ?string, float): array{exit_code: int, stdout: string, stderr: string, timed_out: bool})|null */
    private $commandRunner;

    /** @var (callable(bool): void)|null */
    private $emergencyStopCallback;

    /** @var array<string, int> */
    private const array KEY_MAP = [
        'a' => 0x04, 'b' => 0x05, 'c' => 0x06, 'd' => 0x07, 'e' => 0x08, 'f' => 0x09,
        'g' => 0x0A, 'h' => 0x0B, 'i' => 0x0C, 'j' => 0x0D, 'k' => 0x0E, 'l' => 0x0F,
        'm' => 0x10, 'n' => 0x11, 'o' => 0x12, 'p' => 0x13, 'q' => 0x14, 'r' => 0x15,
        's' => 0x16, 't' => 0x17, 'u' => 0x18, 'v' => 0x19, 'w' => 0x1A, 'x' => 0x1B,
        'y' => 0x1C, 'z' => 0x1D,
        '1' => 0x1E, '2' => 0x1F, '3' => 0x20, '4' => 0x21, '5' => 0x22,
        '6' => 0x23, '7' => 0x24, '8' => 0x25, '9' => 0x26, '0' => 0x27,
        'enter' => 0x28, 'return' => 0x28,
        'esc' => 0x29, 'escape' => 0x29,
        'backspace' => 0x2A, 'bs' => 0x2A,
        'tab' => 0x2B,
        'space' => 0x2C, 'spacebar' => 0x2C,
        'minus' => 0x2D, '-' => 0x2D,
        'equal' => 0x2E, 'equals' => 0x2E, '=' => 0x2E,
        'bracketleft' => 0x2F, '[' => 0x2F,
        'bracketright' => 0x30, ']' => 0x30,
        'backslash' => 0x31, '\\' => 0x31,
        'semicolon' => 0x33, ';' => 0x33,
        'quote' => 0x34, "'" => 0x34,
        'backquote' => 0x35, 'grave' => 0x35, '`' => 0x35,
        'comma' => 0x36, ',' => 0x36,
        'period' => 0x37, '.' => 0x37,
        'slash' => 0x38, '/' => 0x38,
        'capslock' => 0x39,
        'f1' => 0x3A, 'f2' => 0x3B, 'f3' => 0x3C, 'f4' => 0x3D, 'f5' => 0x3E, 'f6' => 0x3F,
        'f7' => 0x40, 'f8' => 0x41, 'f9' => 0x42, 'f10' => 0x43, 'f11' => 0x44, 'f12' => 0x45,
        'printscreen' => 0x46, 'prtsc' => 0x46,
        'scrolllock' => 0x47,
        'pause' => 0x48,
        'insert' => 0x49, 'ins' => 0x49,
        'home' => 0x4A,
        'pageup' => 0x4B, 'pgup' => 0x4B,
        'delete' => 0x4C, 'del' => 0x4C,
        'end' => 0x4D,
        'pagedown' => 0x4E, 'pgdn' => 0x4E,
        'right' => 0x4F, 'arrowright' => 0x4F,
        'left' => 0x50, 'arrowleft' => 0x50,
        'down' => 0x51, 'arrowdown' => 0x51,
        'up' => 0x52, 'arrowup' => 0x52,
        'numlock' => 0x53,
        'ctrl' => 0xE0, 'control' => 0xE0, 'lctrl' => 0xE0, 'controlleft' => 0xE0,
        'shift' => 0xE1, 'lshift' => 0xE1, 'shiftleft' => 0xE1,
        'alt' => 0xE2, 'lalt' => 0xE2, 'altleft' => 0xE2, 'option' => 0xE2,
        'meta' => 0xE3, 'win' => 0xE3, 'super' => 0xE3, 'cmd' => 0xE3, 'command' => 0xE3, 'metaleft' => 0xE3,
        'rctrl' => 0xE4, 'controlright' => 0xE4,
        'rshift' => 0xE5, 'shiftright' => 0xE5,
        'ralt' => 0xE6, 'altright' => 0xE6,
        'rmeta' => 0xE7, 'rwin' => 0xE7, 'rsuper' => 0xE7, 'metaright' => 0xE7,
    ];

    /** @var array<string, array{0: int, 1: bool}> */
    private const array SHIFTED_ASCII = [
        '!' => [0x1E, true], '@' => [0x1F, true], '#' => [0x20, true], '$' => [0x21, true],
        '%' => [0x22, true], '^' => [0x23, true], '&' => [0x24, true], '*' => [0x25, true],
        '(' => [0x26, true], ')' => [0x27, true],
        '_' => [0x2D, true], '+' => [0x2E, true], '{' => [0x2F, true], '}' => [0x30, true],
        '|' => [0x31, true], ':' => [0x33, true], '"' => [0x34, true], '~' => [0x35, true],
        '<' => [0x36, true], '>' => [0x37, true], '?' => [0x38, true],
    ];

    /**
     * @param (callable(list<string>, ?string, float): array{exit_code: int, stdout: string, stderr: string, timed_out: bool})|null $commandRunner
     * @param (callable(bool): void)|null $emergencyStopCallback
     */
    public function __construct(
        private readonly string $stateDir,
        private readonly OsEnvironment $osEnv,
        private readonly string $peerId,
        private readonly string $label,
        private readonly SharePolicy $policy,
        private readonly InputInjectorInterface $injector,
        private readonly ?AudioServer $audioServer = null,
        private string $fileRootOverride = '',
        ?callable $commandRunner = null,
        ?callable $emergencyStopCallback = null,
    ) {
        $this->commandRunner = $commandRunner;
        $this->emergencyStopCallback = $emergencyStopCallback;
        $this->virtualBackend = new VirtualInputBackend(
            $this->osEnv,
            fn (array $cmd, ?string $stdin, float $timeout): array => $this->runExternal($cmd, $stdin, $timeout),
        );
    }

    public function virtualBackend(): VirtualInputBackend
    {
        return $this->virtualBackend;
    }

    /**
     * Configure or inspect the non-intrusive virtual remote-control session
     * (Windows HWND background input / Linux Xvfb virtual display / takeover opt-in).
     *
     * @param array<string, mixed> $args
     * @return array<string, mixed>
     */
    public function virtualSession(array $args): array
    {
        $action = strtolower(trim((string) ($args['action'] ?? 'status')));

        return match ($action) {
            'status' => $this->virtualBackend->status(),
            'bind_window' => $this->virtualBackend->bindWindow(
                hwnd: isset($args['window_handle']) && is_string($args['window_handle']) ? $args['window_handle'] : null,
                title: isset($args['title']) && is_string($args['title']) ? $args['title'] : null,
            ),
            'unbind_window' => $this->virtualBackend->unbindWindow(),
            'bind_cdp' => $this->virtualBackend->bindCdp((string) ($args['cdp_url'] ?? '')),
            'cdp_eval' => $this->virtualBackend->cdpEval(
                expression: (string) ($args['expression'] ?? ''),
                overrideCdpUrl: isset($args['cdp_url']) && is_string($args['cdp_url']) ? $args['cdp_url'] : null,
            ),
            'uia_list' => $this->virtualBackend->uiaListControls(
                overrideHwnd: isset($args['window_handle']) && is_string($args['window_handle']) ? $args['window_handle'] : null,
            ),
            'uia_invoke' => $this->virtualBackend->uiaAction(
                action: 'invoke',
                name: (string) ($args['name'] ?? ''),
                overrideHwnd: isset($args['window_handle']) && is_string($args['window_handle']) ? $args['window_handle'] : null,
            ),
            'uia_set_text' => $this->virtualBackend->uiaAction(
                action: 'set_text',
                name: (string) ($args['name'] ?? ''),
                text: (string) ($args['text'] ?? ''),
                overrideHwnd: isset($args['window_handle']) && is_string($args['window_handle']) ? $args['window_handle'] : null,
            ),
            'start_display' => $this->virtualBackend->startVirtualDisplay(
                display: (string) ($args['display'] ?? ':99'),
                width: (int) ($args['width'] ?? 1280),
                height: (int) ($args['height'] ?? 720),
            ),
            'stop_display' => $this->virtualBackend->stopVirtualDisplay(),
            'set_mode' => [
                ...$this->virtualBackend->status(),
                'mode' => $this->virtualBackend->setMode((string) ($args['mode'] ?? VirtualInputBackend::MODE_VIRTUAL)),
            ],
            default => throw new InvalidArgumentException("Unsupported virtual_session action '{$action}'."),
        };
    }

    public function setFileRootOverride(string $override): void
    {
        $this->fileRootOverride = trim($override);
    }

    public function peerId(): string
    {
        return $this->peerId;
    }

    public function osEnv(): OsEnvironment
    {
        return $this->osEnv;
    }

    public function isEmergencyStopped(): bool
    {
        return $this->policy->isEmergencyStopped();
    }

    /**
     * @return array<string, mixed>
     */
    public function setEmergencyStop(bool $stopped): array
    {
        if ($stopped) {
            $this->policy->triggerEmergencyStop();
            $this->injector->releaseAll();
        } else {
            $this->policy->clearEmergencyStop();
        }
        if ($this->emergencyStopCallback !== null) {
            ($this->emergencyStopCallback)($stopped);
        }

        return [
            'ok' => true,
            'peer_id' => $this->peerId,
            'emergency_stopped' => $this->policy->isEmergencyStopped(),
            'provenance' => Provenance::Measured->value,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function info(string $activeTier, bool $allowClipboard = false, array $execAllowlist = []): array
    {
        $hidMode = $this->injector instanceof SwitchableInputInjector
            ? $this->injector->modeLabel()
            : $this->injector->driverName();

        return [
            'ok' => true,
            'peer_id' => $this->peerId,
            'label' => $this->label,
            'os_env' => $this->osEnv->value,
            'ai_autonomy_tier' => AgentPolicy::normalizeTier($activeTier),
            'emergency_stopped' => $this->policy->isEmergencyStopped(),
            'hid_mode' => $hidMode,
            'input_mode' => $this->virtualBackend->mode(),
            'virtual_session' => $this->virtualBackend->status(),
            'allow_clipboard' => $allowClipboard,
            'audio_available' => $this->audioServer !== null,
            'exec_allowlist_count' => count($execAllowlist),
            'supports' => [
                'screenshot' => true,
                'ui_tree' => false,
                'input_hid' => true,
                'virtual_input' => true,
                'clipboard' => $allowClipboard,
                'windows' => true,
                'apps' => true,
                'files' => true,
                'exec' => true,
                'audio' => $this->audioServer !== null,
            ],
            'provenance' => $this->injector->provenance()->value,
        ];
    }

    /**
     * Map normalized (0..1) or pixel coordinates to HID absolute range (0..65535).
     *
     * @return array{x: int, y: int}
     */
    public static function toAbs65535(
        float|int $x,
        float|int $y,
        int $screenWidth = 0,
        int $screenHeight = 0,
        bool $normalized = false,
    ): array {
        $fx = (float) $x;
        $fy = (float) $y;
        if ($normalized || ($screenWidth <= 0 && $screenHeight <= 0 && is_float($x) && is_float($y) && $fx >= 0.0 && $fx <= 1.0 && $fy >= 0.0 && $fy <= 1.0)) {
            return [
                'x' => (int) round(max(0.0, min(1.0, $fx)) * 65535.0),
                'y' => (int) round(max(0.0, min(1.0, $fy)) * 65535.0),
            ];
        }
        if ($screenWidth > 1 && $screenHeight > 1) {
            return [
                'x' => (int) round(max(0.0, min((float) ($screenWidth - 1), $fx)) * 65535.0 / (float) ($screenWidth - 1)),
                'y' => (int) round(max(0.0, min((float) ($screenHeight - 1), $fy)) * 65535.0 / (float) ($screenHeight - 1)),
            ];
        }

        return [
            'x' => max(0, min(65535, (int) round($fx))),
            'y' => max(0, min(65535, (int) round($fy))),
        ];
    }

    public static function keyNameToHidUsage(string $name): ?int
    {
        $norm = strtolower(trim($name));
        if ($norm === '') {
            return null;
        }
        if (isset(self::KEY_MAP[$norm])) {
            return self::KEY_MAP[$norm];
        }
        if (str_starts_with($norm, 'key') && strlen($norm) === 4) {
            $ch = $norm[3];

            return self::KEY_MAP[$ch] ?? null;
        }
        if (str_starts_with($norm, 'digit') && strlen($norm) === 6) {
            $ch = $norm[5];

            return self::KEY_MAP[$ch] ?? null;
        }

        return null;
    }

    /**
     * @return array{usage: int, shift: bool}|null
     */
    public static function asciiCharToHid(string $char): ?array
    {
        if (strlen($char) !== 1) {
            return null;
        }
        $ord = ord($char);
        if ($ord >= 65 && $ord <= 90) { // A-Z
            $lower = strtolower($char);

            return ['usage' => self::KEY_MAP[$lower], 'shift' => true];
        }
        if ($ord >= 97 && $ord <= 122) { // a-z
            return ['usage' => self::KEY_MAP[$char], 'shift' => false];
        }
        if ($char === "\n" || $char === "\r") {
            return ['usage' => 0x28, 'shift' => false];
        }
        if ($char === "\t") {
            return ['usage' => 0x2B, 'shift' => false];
        }
        if ($char === ' ') {
            return ['usage' => 0x2C, 'shift' => false];
        }
        if (isset(self::SHIFTED_ASCII[$char])) {
            [$usage, $shift] = self::SHIFTED_ASCII[$char];

            return ['usage' => $usage, 'shift' => $shift];
        }
        if (isset(self::KEY_MAP[$char])) {
            return ['usage' => self::KEY_MAP[$char], 'shift' => false];
        }

        return null;
    }

    /**
     * @return array<string, mixed>
     */
    public function move(
        float|int $x,
        float|int $y,
        int $screenWidth = 0,
        int $screenHeight = 0,
        bool $normalized = false,
        ?string $windowHandle = null,
        ?string $virtualDisplay = null,
        bool $takeover = false,
    ): array {
        if ($this->virtualBackend->shouldUseVirtual($takeover, $windowHandle, $virtualDisplay)) {
            return $this->virtualBackend->move($x, $y, $normalized, $windowHandle, $virtualDisplay);
        }
        $abs = self::toAbs65535($x, $y, $screenWidth, $screenHeight, $normalized);
        $this->emit(new HidEvent($this->seq(), $this->nowUs(), InputEventKind::PointerMoveAbs, dx: $abs['x'], dy: $abs['y']));

        return ['ok' => true, 'x_abs' => $abs['x'], 'y_abs' => $abs['y'], 'input_mode' => 'takeover', 'provenance' => $this->injector->provenance()->value];
    }

    /**
     * @return array<string, mixed>
     */
    public function click(
        float|int $x,
        float|int $y,
        string $button = 'left',
        bool $double = false,
        int $screenWidth = 0,
        int $screenHeight = 0,
        bool $normalized = false,
        ?string $windowHandle = null,
        ?string $virtualDisplay = null,
        bool $takeover = false,
    ): array {
        if ($this->virtualBackend->shouldUseVirtual($takeover, $windowHandle, $virtualDisplay)) {
            return $this->virtualBackend->click($x, $y, $button, $double, $normalized, $windowHandle, $virtualDisplay);
        }
        $btnCode = self::parseMouseButton($button);
        $abs = self::toAbs65535($x, $y, $screenWidth, $screenHeight, $normalized);
        $this->emit(new HidEvent($this->seq(), $this->nowUs(), InputEventKind::PointerMoveAbs, dx: $abs['x'], dy: $abs['y']));
        $count = $double ? 2 : 1;
        for ($i = 0; $i < $count; $i++) {
            $this->emit(new HidEvent($this->seq(), $this->nowUs(), InputEventKind::PointerButton, code: $btnCode, pressed: true));
            $this->emit(new HidEvent($this->seq(), $this->nowUs(), InputEventKind::PointerButton, code: $btnCode, pressed: false));
        }

        return [
            'ok' => true,
            'x_abs' => $abs['x'],
            'y_abs' => $abs['y'],
            'button' => strtolower(trim($button)) ?: 'left',
            'clicks' => $count,
            'input_mode' => 'takeover',
            'provenance' => $this->injector->provenance()->value,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function drag(
        float|int $fromX,
        float|int $fromY,
        float|int $toX,
        float|int $toY,
        string $button = 'left',
        int $steps = 8,
        int $screenWidth = 0,
        int $screenHeight = 0,
        bool $normalized = false,
        ?string $windowHandle = null,
        ?string $virtualDisplay = null,
        bool $takeover = false,
    ): array {
        if ($this->virtualBackend->shouldUseVirtual($takeover, $windowHandle, $virtualDisplay)) {
            return $this->virtualBackend->drag($fromX, $fromY, $toX, $toY, $button, $steps, $normalized, $windowHandle, $virtualDisplay);
        }
        $btnCode = self::parseMouseButton($button);
        $a = self::toAbs65535($fromX, $fromY, $screenWidth, $screenHeight, $normalized);
        $b = self::toAbs65535($toX, $toY, $screenWidth, $screenHeight, $normalized);
        $clampedSteps = max(1, min(60, $steps));

        $this->emit(new HidEvent($this->seq(), $this->nowUs(), InputEventKind::PointerMoveAbs, dx: $a['x'], dy: $a['y']));
        $this->emit(new HidEvent($this->seq(), $this->nowUs(), InputEventKind::PointerButton, code: $btnCode, pressed: true));
        for ($i = 1; $i <= $clampedSteps; $i++) {
            $t = $i / $clampedSteps;
            $ix = (int) round($a['x'] + ($b['x'] - $a['x']) * $t);
            $iy = (int) round($a['y'] + ($b['y'] - $a['y']) * $t);
            $this->emit(new HidEvent($this->seq(), $this->nowUs(), InputEventKind::PointerMoveAbs, dx: $ix, dy: $iy));
        }
        $this->emit(new HidEvent($this->seq(), $this->nowUs(), InputEventKind::PointerButton, code: $btnCode, pressed: false));

        return [
            'ok' => true,
            'from_abs' => $a,
            'to_abs' => $b,
            'steps' => $clampedSteps,
            'input_mode' => 'takeover',
            'provenance' => $this->injector->provenance()->value,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function scroll(
        int $dx = 0,
        int $dy = 0,
        ?string $windowHandle = null,
        ?string $virtualDisplay = null,
        bool $takeover = false,
    ): array {
        if ($this->virtualBackend->shouldUseVirtual($takeover, $windowHandle, $virtualDisplay)) {
            return $this->virtualBackend->scroll($dx, $dy, $windowHandle, $virtualDisplay);
        }
        $cx = max(-1200, min(1200, $dx));
        $cy = max(-1200, min(1200, $dy));
        $this->emit(new HidEvent($this->seq(), $this->nowUs(), InputEventKind::PointerWheel, wheelX: $cx, wheelY: $cy));

        return ['ok' => true, 'wheel_x' => $cx, 'wheel_y' => $cy, 'input_mode' => 'takeover', 'provenance' => $this->injector->provenance()->value];
    }

    /**
     * @return array<string, mixed>
     */
    public function typeText(
        string $text,
        ?string $windowHandle = null,
        ?string $virtualDisplay = null,
        bool $takeover = false,
    ): array {
        if ($this->virtualBackend->shouldUseVirtual($takeover, $windowHandle, $virtualDisplay)) {
            return $this->virtualBackend->typeText($text, $windowHandle, $virtualDisplay);
        }
        if (strlen($text) > 4096) {
            throw new InvalidArgumentException('text exceeds 4096-byte limit.');
        }
        $typed = 0;
        $skipped = 0;
        $len = strlen($text);
        $shiftUsage = 0xE1;
        for ($i = 0; $i < $len; $i++) {
            $ch = $text[$i];
            $mapped = self::asciiCharToHid($ch);
            if ($mapped === null) {
                $skipped++;
                continue;
            }
            if ($mapped['shift']) {
                $this->emit(new HidEvent($this->seq(), $this->nowUs(), InputEventKind::KeyDown, code: $shiftUsage, pressed: true));
            }
            $this->emit(new HidEvent($this->seq(), $this->nowUs(), InputEventKind::KeyDown, code: $mapped['usage'], pressed: true));
            $this->emit(new HidEvent($this->seq(), $this->nowUs(), InputEventKind::KeyUp, code: $mapped['usage'], pressed: false));
            if ($mapped['shift']) {
                $this->emit(new HidEvent($this->seq(), $this->nowUs(), InputEventKind::KeyUp, code: $shiftUsage, pressed: false));
            }
            $typed++;
        }

        return [
            'ok' => true,
            'typed_chars' => $typed,
            'skipped_chars' => $skipped,
            'input_mode' => 'takeover',
            'provenance' => $this->injector->provenance()->value,
        ];
    }

    /**
     * @param list<string> $keys
     * @return array<string, mixed>
     */
    public function hotkey(
        array $keys,
        ?string $windowHandle = null,
        ?string $virtualDisplay = null,
        bool $takeover = false,
    ): array {
        if ($this->virtualBackend->shouldUseVirtual($takeover, $windowHandle, $virtualDisplay)) {
            return $this->virtualBackend->hotkey($keys, $windowHandle, $virtualDisplay);
        }
        if ($keys === [] || count($keys) > 8) {
            throw new InvalidArgumentException('keys must contain between 1 and 8 key names.');
        }
        $usages = [];
        foreach ($keys as $k) {
            $u = self::keyNameToHidUsage((string) $k);
            if ($u === null) {
                throw new InvalidArgumentException("Unsupported key name: '{$k}'.");
            }
            $usages[] = $u;
        }
        foreach ($usages as $u) {
            $this->emit(new HidEvent($this->seq(), $this->nowUs(), InputEventKind::KeyDown, code: $u, pressed: true));
        }
        foreach (array_reverse($usages) as $u) {
            $this->emit(new HidEvent($this->seq(), $this->nowUs(), InputEventKind::KeyUp, code: $u, pressed: false));
        }

        return [
            'ok' => true,
            'keys' => array_values($keys),
            'key_count' => count($usages),
            'input_mode' => 'takeover',
            'provenance' => $this->injector->provenance()->value,
        ];
    }

    public function releaseAll(): void
    {
        $this->injector->releaseAll();
    }

    /**
     * @return array<string, mixed>
     */
    public function captureScreenshot(
        int $maxWidth = 1280,
        int $quality = 75,
        ?string $windowHandle = null,
        ?string $virtualDisplay = null,
        bool $takeover = false,
    ): array {
        if ($this->virtualBackend->shouldUseVirtual($takeover, $windowHandle, $virtualDisplay)) {
            return $this->virtualBackend->captureScreenshot($maxWidth, $quality, $windowHandle, $virtualDisplay);
        }
        $clampedWidth = max(320, min(1920, $maxWidth));
        $clampedQuality = max(30, min(90, $quality));

        $qscale = max(2, min(31, (int) round(31.0 - (($clampedQuality - 30) / 60.0) * 29.0)));
        $candidates = [];
        if ($this->osEnv === OsEnvironment::Windows) {
            $candidates[] = [
                'ffmpeg', '-hide_banner', '-loglevel', 'error',
                '-f', 'gdigrab', '-framerate', '1', '-i', 'desktop',
                '-frames:v', '1',
                '-vf', "scale='min({$clampedWidth},iw)':-2",
                '-q:v', (string) $qscale,
                '-f', 'image2pipe', '-vcodec', 'mjpeg', 'pipe:1',
            ];
            $psScript = "Add-Type -AssemblyName System.Windows.Forms,System.Drawing;"
                . '$b=[System.Windows.Forms.Screen]::PrimaryScreen.Bounds;'
                . '$bmp=New-Object System.Drawing.Bitmap($b.Width,$b.Height);'
                . '$g=[System.Drawing.Graphics]::FromImage($bmp);'
                . '$g.CopyFromScreen($b.Location,[System.Drawing.Point]::Empty,$b.Size);'
                . "\$nw=[Math]::Min({$clampedWidth},\$b.Width);\$nh=[int][Math]::Round(\$b.Height*(\$nw/\$b.Width));"
                . '$dst=New-Object System.Drawing.Bitmap($nw,$nh);'
                . '$g2=[System.Drawing.Graphics]::FromImage($dst);$g2.DrawImage($bmp,0,0,$nw,$nh);'
                . '$ms=New-Object System.IO.MemoryStream;'
                . '$dst.Save($ms,[System.Drawing.Imaging.ImageFormat]::Jpeg);'
                . '[Console]::Out.Write([Convert]::ToBase64String($ms.ToArray()));'
                . '$g2.Dispose();$dst.Dispose();$g.Dispose();$bmp.Dispose();$ms.Dispose();';
            $candidates[] = ['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', $psScript];
        } else {
            $display = getenv('DISPLAY');
            if (is_string($display) && trim($display) !== '') {
                $candidates[] = [
                    'ffmpeg', '-hide_banner', '-loglevel', 'error',
                    '-f', 'x11grab', '-framerate', '1', '-i', trim($display),
                    '-frames:v', '1',
                    '-vf', "scale='min({$clampedWidth},iw)':-2",
                    '-q:v', (string) $qscale,
                    '-f', 'image2pipe', '-vcodec', 'mjpeg', 'pipe:1',
                ];
            }
            $candidates[] = ['grim', '-t', 'jpeg', '-q', (string) $clampedQuality, '-'];
            $candidates[] = ['import', '-window', 'root', '-resize', "{$clampedWidth}x>", '-quality', (string) $clampedQuality, 'jpg:-'];
            $candidates[] = ['scrot', '-z', '-q', (string) $clampedQuality, '-'];
        }

        $lastErr = 'No screenshot backend available (headless environment or missing ffmpeg/display).';
        foreach ($candidates as $cmd) {
            $res = $this->runExternal($cmd, null, 8.0);
            if ($res['exit_code'] !== 0 || $res['stdout'] === '') {
                if (trim($res['stderr']) !== '') {
                    $lastErr = trim($res['stderr']);
                }
                continue;
            }
            $raw = $res['stdout'];
            $trimmed = ltrim($raw, "\xEF\xBB\xBF \t\r\n");
            if (str_starts_with($trimmed, '/9j/')) {
                $decoded = base64_decode(trim($trimmed), true);
                if (is_string($decoded) && $decoded !== '') {
                    $raw = $decoded;
                }
            }
            if (!str_starts_with($raw, "\xFF\xD8")) {
                $lastErr = 'Screenshot backend returned non-JPEG data.';
                continue;
            }
            if (strlen($raw) > self::MAX_SCREENSHOT_BYTES) {
                return [
                    'ok' => false,
                    'error' => 'Captured screenshot exceeds 1.5 MB limit; retry with smaller max_width or quality.',
                    'provenance' => Provenance::Measured->value,
                ];
            }
            $dims = self::parseJpegDimensions($raw);

            return [
                'ok' => true,
                'mime_type' => 'image/jpeg',
                'image_b64' => base64_encode($raw),
                'bytes' => strlen($raw),
                'width' => $dims['width'] ?? null,
                'height' => $dims['height'] ?? null,
                'backend' => $cmd[0],
                'provenance' => Provenance::Measured->value,
            ];
        }

        return [
            'ok' => false,
            'error' => PrivacySanitizer::sanitizeString(substr($lastErr, 0, 240)),
            'provenance' => Provenance::Untested->value,
        ];
    }

    /**
     * Pure-PHP JPEG SOF parser returning image width and height.
     *
     * @return array{width: int, height: int}|null
     */
    public static function parseJpegDimensions(string $jpeg): ?array
    {
        $len = strlen($jpeg);
        if ($len < 4 || $jpeg[0] !== "\xFF" || $jpeg[1] !== "\xD8") {
            return null;
        }
        $offset = 2;
        while ($offset + 3 < $len) {
            if ($jpeg[$offset] !== "\xFF") {
                $offset++;
                continue;
            }
            while ($offset < $len && $jpeg[$offset] === "\xFF") {
                $offset++;
            }
            if ($offset >= $len) {
                break;
            }
            $marker = ord($jpeg[$offset]);
            $offset++;
            if ($marker === 0xD9 || $marker === 0xDA) { // EOI / SOS
                break;
            }
            if ($offset + 1 >= $len) {
                break;
            }
            $segLen = unpack('n', substr($jpeg, $offset, 2))[1];
            if ($segLen < 2 || $offset + $segLen > $len) {
                break;
            }
            if (in_array($marker, [0xC0, 0xC1, 0xC2], true) && $segLen >= 7) {
                $h = unpack('n', substr($jpeg, $offset + 3, 2))[1];
                $w = unpack('n', substr($jpeg, $offset + 5, 2))[1];

                return ['width' => (int) $w, 'height' => (int) $h];
            }
            $offset += $segLen;
        }

        return null;
    }

    /**
     * @return array<string, mixed>
     */
    public function clipboardGet(): array
    {
        $candidates = $this->osEnv === OsEnvironment::Windows
            ? [['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', '[Console]::Out.Write((Get-Clipboard -Raw))']]
            : [
                ['wl-paste', '--no-newline'],
                ['xclip', '-selection', 'clipboard', '-o'],
                ['xsel', '--clipboard', '--output'],
            ];

        $lastErr = 'No clipboard utility available.';
        foreach ($candidates as $cmd) {
            $res = $this->runExternal($cmd, null, 5.0);
            if ($res['exit_code'] === 0) {
                $text = substr($res['stdout'], 0, self::MAX_CLIPBOARD_BYTES);

                return [
                    'ok' => true,
                    'text' => $text,
                    'bytes' => strlen($text),
                    'truncated' => strlen($res['stdout']) > self::MAX_CLIPBOARD_BYTES,
                    'provenance' => Provenance::Measured->value,
                ];
            }
            if (trim($res['stderr']) !== '') {
                $lastErr = trim($res['stderr']);
            }
        }

        return [
            'ok' => false,
            'error' => PrivacySanitizer::sanitizeString(substr($lastErr, 0, 200)),
            'provenance' => Provenance::Untested->value,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function clipboardSet(string $text): array
    {
        if (strlen($text) > self::MAX_CLIPBOARD_BYTES) {
            throw new InvalidArgumentException('Clipboard text exceeds 65536-byte limit.');
        }

        $candidates = $this->osEnv === OsEnvironment::Windows
            ? [['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', 'Set-Clipboard -Value ([Console]::In.ReadToEnd())']]
            : [
                ['wl-copy'],
                ['xclip', '-selection', 'clipboard', '-i'],
                ['xsel', '--clipboard', '--input'],
            ];

        $lastErr = 'No clipboard utility available.';
        foreach ($candidates as $cmd) {
            $res = $this->runExternal($cmd, $text, 5.0);
            if ($res['exit_code'] === 0) {
                return [
                    'ok' => true,
                    'bytes' => strlen($text),
                    'provenance' => Provenance::Measured->value,
                ];
            }
            if (trim($res['stderr']) !== '') {
                $lastErr = trim($res['stderr']);
            }
        }

        return [
            'ok' => false,
            'error' => PrivacySanitizer::sanitizeString(substr($lastErr, 0, 200)),
            'provenance' => Provenance::Untested->value,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function listWindows(): array
    {
        if ($this->osEnv === OsEnvironment::Windows) {
            $ps = 'Get-Process | Where-Object { $_.MainWindowTitle -ne "" } | Select-Object Id,ProcessName,MainWindowTitle,@{Name="Hwnd";Expression={"0x"+$_.MainWindowHandle.ToInt64().ToString("X")}} | ConvertTo-Json -Compress';
            $res = $this->runExternal(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', $ps], null, 6.0);
            if ($res['exit_code'] !== 0) {
                return ['ok' => false, 'error' => PrivacySanitizer::sanitizeString($res['stderr'] ?: 'window enumeration failed'), 'windows' => []];
            }
            $decoded = json_decode(trim($res['stdout']), true);
            $rows = [];
            if (is_array($decoded)) {
                $list = array_is_list($decoded) ? $decoded : [$decoded];
                foreach ($list as $item) {
                    if (!is_array($item)) {
                        continue;
                    }
                    $row = [
                        'id' => (string) ($item['Id'] ?? ''),
                        'app' => (string) ($item['ProcessName'] ?? ''),
                        'title' => PrivacySanitizer::sanitizeString((string) ($item['MainWindowTitle'] ?? '')),
                    ];
                    if (is_string($item['Hwnd'] ?? null) && $item['Hwnd'] !== '' && $item['Hwnd'] !== '0x0') {
                        $row['hwnd'] = $item['Hwnd'];
                    }
                    $rows[] = $row;
                }
            }

            return ['ok' => true, 'windows' => $rows, 'count' => count($rows), 'provenance' => Provenance::Measured->value];
        }

        $wm = $this->runExternal(['wmctrl', '-lp'], null, 5.0);
        if ($wm['exit_code'] === 0 && trim($wm['stdout']) !== '') {
            $rows = [];
            foreach (preg_split('/\r?\n/', trim($wm['stdout'])) ?: [] as $line) {
                if (preg_match('/^(\S+)\s+(\S+)\s+(\S+)\s+\S+\s+(.*)$/', trim($line), $m)) {
                    $rows[] = ['id' => $m[1], 'pid' => $m[3], 'title' => PrivacySanitizer::sanitizeString($m[4])];
                }
            }

            return ['ok' => true, 'windows' => $rows, 'count' => count($rows), 'provenance' => Provenance::Measured->value];
        }

        return ['ok' => false, 'windows' => [], 'error' => 'No window listing utility available (wmctrl or PowerShell).', 'provenance' => Provenance::Untested->value];
    }

    /**
     * @return array<string, mixed>
     */
    public function focusWindow(string $titleOrId): array
    {
        $needle = trim($titleOrId);
        if ($needle === '' || strlen($needle) > 200) {
            throw new InvalidArgumentException('Window title or id must be between 1 and 200 characters.');
        }

        if ($this->osEnv === OsEnvironment::Windows) {
            $safe = str_replace("'", "''", $needle);
            $ps = "\$ws=New-Object -ComObject WScript.Shell;if(\$ws.AppActivate('{$safe}')){exit 0}else{exit 1}";
            $res = $this->runExternal(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', $ps], null, 6.0);

            return [
                'ok' => $res['exit_code'] === 0,
                'target' => $needle,
                'error' => $res['exit_code'] === 0 ? null : 'Window could not be focused.',
                'provenance' => Provenance::Measured->value,
            ];
        }

        $cmd = preg_match('/^0x[0-9a-fA-F]+$/', $needle)
            ? ['wmctrl', '-ia', $needle]
            : ['wmctrl', '-a', $needle];
        $res = $this->runExternal($cmd, null, 5.0);

        return [
            'ok' => $res['exit_code'] === 0,
            'target' => $needle,
            'error' => $res['exit_code'] === 0 ? null : 'Window could not be focused.',
            'provenance' => Provenance::Measured->value,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function listApps(): array
    {
        $apps = [];
        if ($this->osEnv === OsEnvironment::Windows) {
            $ps = 'Get-StartApps | Select-Object -First 200 Name,AppID | ConvertTo-Json -Compress';
            $res = $this->runExternal(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', $ps], null, 8.0);
            if ($res['exit_code'] === 0 && trim($res['stdout']) !== '') {
                $decoded = json_decode(trim($res['stdout']), true);
                if (is_array($decoded)) {
                    foreach (array_is_list($decoded) ? $decoded : [$decoded] as $row) {
                        if (is_array($row) && isset($row['Name'])) {
                            $apps[] = ['id' => (string) ($row['AppID'] ?? $row['Name']), 'name' => (string) $row['Name']];
                        }
                    }
                }
            }
        } else {
            $dirs = ['/usr/share/applications', '/usr/local/share/applications'];
            foreach ($dirs as $dir) {
                if (!is_dir($dir)) {
                    continue;
                }
                foreach (glob($dir . '/*.desktop') ?: [] as $file) {
                    $name = basename($file, '.desktop');
                    $raw = @file_get_contents($file);
                    if (is_string($raw) && preg_match('/^Name=(.+)$/m', $raw, $m)) {
                        $name = trim($m[1]);
                    }
                    $apps[] = ['id' => basename($file, '.desktop'), 'name' => $name];
                    if (count($apps) >= 200) {
                        break 2;
                    }
                }
            }
        }

        return ['ok' => true, 'apps' => $apps, 'count' => count($apps), 'provenance' => Provenance::Measured->value];
    }

    /**
     * @param list<string> $args
     * @return array<string, mixed>
     */
    public function launchApp(string $app, array $args = []): array
    {
        $cleanApp = trim($app);
        if ($cleanApp === '' || strlen($cleanApp) > 256 || preg_match('/[\x00-\x1f]/', $cleanApp)) {
            throw new InvalidArgumentException('Invalid application identifier.');
        }
        $cleanArgs = [];
        foreach ($args as $a) {
            if (is_string($a) && strlen($a) <= 512) {
                $cleanArgs[] = $a;
            }
        }

        if ($this->osEnv === OsEnvironment::Windows) {
            $safeApp = str_replace("'", "''", $cleanApp);
            $ps = $cleanArgs === []
                ? "Start-Process -FilePath '{$safeApp}'"
                : "Start-Process -FilePath '{$safeApp}' -ArgumentList " . implode(',', array_map(static fn (string $a): string => "'" . str_replace("'", "''", $a) . "'", $cleanArgs));
            $res = $this->runExternal(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', $ps], null, 6.0);
        } else {
            $res = $this->runExternal([$cleanApp, ...$cleanArgs], null, 4.0);
        }

        return [
            'ok' => $res['exit_code'] === 0,
            'app' => $cleanApp,
            'exit_code' => $res['exit_code'],
            'error' => $res['exit_code'] === 0 ? null : PrivacySanitizer::sanitizeString(substr($res['stderr'], 0, 200)),
            'provenance' => Provenance::Measured->value,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function openUrl(string $url): array
    {
        $trimmed = trim($url);
        $parsed = parse_url($trimmed);
        $scheme = is_array($parsed) ? strtolower((string) ($parsed['scheme'] ?? '')) : '';
        if (!in_array($scheme, ['http', 'https'], true) || strlen($trimmed) > 2048 || preg_match('/[\x00-\x20\x7f]/', $trimmed)) {
            throw new InvalidArgumentException('Only valid http:// or https:// URLs are allowed.');
        }

        $cmd = $this->osEnv === OsEnvironment::Windows
            ? ['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', "Start-Process '" . str_replace("'", "''", $trimmed) . "'"]
            : ['xdg-open', $trimmed];
        $res = $this->runExternal($cmd, null, 6.0);

        return [
            'ok' => $res['exit_code'] === 0,
            'url' => $trimmed,
            'error' => $res['exit_code'] === 0 ? null : PrivacySanitizer::sanitizeString(substr($res['stderr'], 0, 200)),
            'provenance' => Provenance::Measured->value,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function fileList(string $relPath = ''): array
    {
        $root = $this->ensureWorkspaceRoot();
        $target = $this->resolveJailedPath($root, $relPath, mustExist: true);
        if (!is_dir($target)) {
            throw new InvalidArgumentException('Target path is not a directory.');
        }

        $entries = [];
        $items = @scandir($target);
        if (is_array($items)) {
            foreach ($items as $name) {
                if ($name === '.' || $name === '..') {
                    continue;
                }
                $child = $target . DIRECTORY_SEPARATOR . $name;
                if (is_link($child)) {
                    continue;
                }
                $entries[] = [
                    'name' => $name,
                    'type' => is_dir($child) ? 'dir' : 'file',
                    'size' => is_file($child) ? (int) (@filesize($child) ?: 0) : 0,
                    'mtime_unix' => (int) (@filemtime($child) ?: 0),
                ];
                if (count($entries) >= 500) {
                    break;
                }
            }
        }

        return [
            'ok' => true,
            'path' => self::normalizeRelativePath($relPath),
            'entries' => $entries,
            'count' => count($entries),
            'provenance' => Provenance::Measured->value,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function fileRead(string $relPath, bool $asBase64 = false): array
    {
        $root = $this->ensureWorkspaceRoot();
        $target = $this->resolveJailedPath($root, $relPath, mustExist: true);
        if (!is_file($target)) {
            throw new InvalidArgumentException('Target file does not exist.');
        }
        $size = (int) (@filesize($target) ?: 0);
        if ($size > self::MAX_FILE_BYTES) {
            throw new InvalidArgumentException('File exceeds 512 KB read limit.');
        }
        $bytes = @file_get_contents($target);
        if (!is_string($bytes)) {
            throw new RuntimeException('Failed reading file.');
        }

        return [
            'ok' => true,
            'path' => self::normalizeRelativePath($relPath),
            'size' => strlen($bytes),
            'encoding' => $asBase64 ? 'base64' : 'utf8',
            'content' => $asBase64 ? base64_encode($bytes) : $bytes,
            'sha256' => hash('sha256', $bytes),
            'provenance' => Provenance::Measured->value,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function fileWrite(string $relPath, string $content, bool $isBase64 = false): array
    {
        $norm = self::normalizeRelativePath($relPath);
        if ($norm === '') {
            throw new InvalidArgumentException('A relative file path is required.');
        }
        $bytes = $isBase64 ? base64_decode($content, true) : $content;
        if (!is_string($bytes)) {
            throw new InvalidArgumentException('Invalid base64 file content.');
        }
        if (strlen($bytes) > self::MAX_FILE_BYTES) {
            throw new InvalidArgumentException('File content exceeds 512 KB write limit.');
        }

        $root = $this->ensureWorkspaceRoot();
        $target = $this->resolveJailedPath($root, $norm, mustExist: false);
        $parent = dirname($target);
        if (!is_dir($parent) && !mkdir($parent, 0700, true) && !is_dir($parent)) {
            throw new RuntimeException('Failed to create parent directory in workspace.');
        }
        // Re-check containment after creating parent directories.
        $this->assertWithinRoot($root, $parent);

        $tmp = $target . '.tmp.' . bin2hex(random_bytes(4));
        if (@file_put_contents($tmp, $bytes) === false) {
            throw new RuntimeException('Failed writing workspace file.');
        }
        if (!@rename($tmp, $target)) {
            @unlink($tmp);
            throw new RuntimeException('Failed finalizing workspace file.');
        }
        @chmod($target, 0600);

        return [
            'ok' => true,
            'path' => $norm,
            'size' => strlen($bytes),
            'sha256' => hash('sha256', $bytes),
            'provenance' => Provenance::Measured->value,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function fileDelete(string $relPath): array
    {
        $norm = self::normalizeRelativePath($relPath);
        if ($norm === '') {
            throw new InvalidArgumentException('Refusing to delete workspace root.');
        }
        $root = $this->ensureWorkspaceRoot();
        $target = $this->resolveJailedPath($root, $norm, mustExist: true);
        if (is_dir($target)) {
            if (!@rmdir($target)) {
                throw new RuntimeException('Directory is not empty or could not be removed.');
            }
        } elseif (!@unlink($target)) {
            throw new RuntimeException('Failed deleting workspace file.');
        }

        return [
            'ok' => true,
            'path' => $norm,
            'deleted' => true,
            'provenance' => Provenance::Measured->value,
        ];
    }

    /**
     * @param list<string> $allowlist
     */
    public static function isAllowlistedCommand(string $command, array $allowlist): bool
    {
        $effective = $allowlist !== [] ? AgentPolicy::normalizeExecAllowlist($allowlist) : AgentPolicy::DEFAULT_EXEC_ALLOWLIST;
        $base = strtolower(trim(basename(str_replace('\\', '/', $command))));
        $base = (string) preg_replace('/\.(exe|cmd|bat)$/i', '', $base);

        return $base !== '' && in_array($base, $effective, true);
    }

    /**
     * @param list<string> $args
     * @param list<string> $allowlist
     * @return array<string, mixed>
     */
    public function execCommand(
        string $command,
        array $args = [],
        ?string $cwdRel = null,
        float $timeoutSeconds = 15.0,
        bool $shell = false,
        array $allowlist = [],
        bool $isFullTier = false,
    ): array {
        $cleanCmd = trim($command);
        if ($cleanCmd === '' || strlen($cleanCmd) > 4096 || str_contains($cleanCmd, "\x00")) {
            throw new InvalidArgumentException('Invalid command.');
        }

        if ($shell && !$isFullTier) {
            return [
                'ok' => false,
                'error' => "Denied: shell execution requires AI autonomy tier 'full'.",
                'provenance' => Provenance::Measured->value,
            ];
        }
        if (!$shell && !self::isAllowlistedCommand($cleanCmd, $allowlist) && !$isFullTier) {
            return [
                'ok' => false,
                'error' => "Denied: command '{$cleanCmd}' is not allowlisted; requires AI autonomy tier 'full'.",
                'provenance' => Provenance::Measured->value,
            ];
        }

        $cwd = null;
        if ($cwdRel !== null && trim($cwdRel) !== '') {
            $root = $this->ensureWorkspaceRoot();
            $cwd = $this->resolveJailedPath($root, $cwdRel, mustExist: true);
        }

        $clampedTimeout = max(0.5, min(60.0, $timeoutSeconds));
        if ($shell) {
            $cmdSpec = $this->osEnv === OsEnvironment::Windows
                ? ['cmd.exe', '/c', $cleanCmd]
                : ['sh', '-c', $cleanCmd];
        } else {
            $cmdSpec = [$cleanCmd];
            foreach ($args as $arg) {
                $cmdSpec[] = (string) $arg;
            }
        }

        $res = $this->runExternal($cmdSpec, null, $clampedTimeout, $cwd);
        $stdout = substr($res['stdout'], 0, self::MAX_EXEC_OUTPUT_BYTES);
        $stderr = substr($res['stderr'], 0, self::MAX_EXEC_OUTPUT_BYTES);

        return [
            'ok' => !$res['timed_out'] && $res['exit_code'] === 0,
            'exit_code' => $res['exit_code'],
            'timed_out' => $res['timed_out'],
            'stdout' => $stdout,
            'stderr' => $stderr,
            'stdout_truncated' => strlen($res['stdout']) > self::MAX_EXEC_OUTPUT_BYTES,
            'stderr_truncated' => strlen($res['stderr']) > self::MAX_EXEC_OUTPUT_BYTES,
            'provenance' => Provenance::Measured->value,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function audioState(string $actorPeerId): array
    {
        if ($this->audioServer === null) {
            return ['ok' => false, 'available' => false, 'error' => 'Audio server is not attached on this node.'];
        }
        $frame = $this->audioServer->handleFrame(new Frame(['op' => 'audio_state']), $actorPeerId, NetworkScope::Lan);

        return $frame->header;
    }

    /**
     * @param array<string, mixed> $args
     * @return array<string, mixed>
     */
    public function audioControl(string $actorPeerId, array $args): array
    {
        if ($this->audioServer === null) {
            return ['ok' => false, 'available' => false, 'error' => 'Audio server is not attached on this node.'];
        }
        $action = strtolower(trim((string) ($args['action'] ?? '')));
        $header = match ($action) {
            'devices' => ['op' => 'audio_devices'],
            'meters' => ['op' => 'audio_meters'],
            'strip_set' => [
                'op' => 'audio_strip_set',
                'channel_id' => (string) ($args['channel_id'] ?? $args['id'] ?? ''),
                'updates' => is_array($args['updates'] ?? null) ? $args['updates'] : [],
            ],
            'bus_set' => [
                'op' => 'audio_bus_set',
                'bus_id' => (string) ($args['bus_id'] ?? $args['id'] ?? ''),
                'updates' => is_array($args['updates'] ?? null) ? $args['updates'] : [],
            ],
            'route_set' => [
                'op' => 'audio_route_set',
                'strip_id' => (string) ($args['strip_id'] ?? ''),
                'bus_id' => (string) ($args['bus_id'] ?? ''),
                'enabled' => (bool) ($args['enabled'] ?? true),
                'send_gain_db' => (float) ($args['send_gain_db'] ?? 0.0),
                'pre_fader' => (bool) ($args['pre_fader'] ?? false),
            ],
            'mix_minus' => [
                'op' => 'audio_mix_minus',
                'bus_id' => (string) ($args['bus_id'] ?? ''),
                'exclude_strip_id' => isset($args['exclude_strip_id']) ? (string) $args['exclude_strip_id'] : null,
            ],
            'scene_list' => ['op' => 'audio_scene_list'],
            'scene_save' => ['op' => 'audio_scene_save', 'name' => (string) ($args['name'] ?? '')],
            'scene_load' => ['op' => 'audio_scene_load', 'name' => (string) ($args['name'] ?? '')],
            'panic_mute' => ['op' => 'audio_panic_mute'],
            default => throw new InvalidArgumentException("Unsupported audio action: '{$action}'."),
        };

        $frame = $this->audioServer->handleFrame(new Frame($header), $actorPeerId, NetworkScope::Lan);

        return $frame->header;
    }

    public function workspaceRootPath(): string
    {
        $override = trim($this->fileRootOverride);
        if ($override !== '') {
            return rtrim($override, '/\\');
        }

        return rtrim($this->stateDir, '/\\') . DIRECTORY_SEPARATOR . 'agent-workspace';
    }

    private function ensureWorkspaceRoot(): string
    {
        $root = $this->workspaceRootPath();
        if (is_link($root)) {
            throw new RuntimeException('Refusing symlinked agent workspace root.');
        }
        if (!is_dir($root) && !mkdir($root, 0700, true) && !is_dir($root)) {
            throw new RuntimeException('Failed to create agent workspace root.');
        }
        $real = realpath($root);
        if (!is_string($real) || $real === '') {
            throw new RuntimeException('Failed to canonicalize agent workspace root.');
        }

        return $real;
    }

    public static function normalizeRelativePath(string $relPath): string
    {
        if (str_contains($relPath, "\x00")) {
            throw new InvalidArgumentException('Path contains null byte.');
        }
        $norm = str_replace('\\', '/', trim($relPath));
        if ($norm === '' || $norm === '.') {
            return '';
        }
        if (str_starts_with($norm, '/') || preg_match('/^[a-zA-Z]:/', $norm)) {
            throw new InvalidArgumentException('Absolute paths are not permitted inside agent workspace.');
        }
        $segments = [];
        foreach (explode('/', $norm) as $seg) {
            if ($seg === '' || $seg === '.') {
                continue;
            }
            if ($seg === '..') {
                throw new InvalidArgumentException('Path traversal (..) is not permitted.');
            }
            $segments[] = $seg;
        }

        return implode('/', $segments);
    }

    private function resolveJailedPath(string $realRoot, string $relPath, bool $mustExist): string
    {
        $norm = self::normalizeRelativePath($relPath);
        if ($norm === '') {
            return $realRoot;
        }
        $cursor = $realRoot;
        $parts = explode('/', $norm);
        foreach ($parts as $idx => $seg) {
            $cursor .= DIRECTORY_SEPARATOR . $seg;
            if (is_link($cursor)) {
                throw new InvalidArgumentException('Symlinks are not permitted inside agent workspace.');
            }
            if (file_exists($cursor)) {
                $this->assertWithinRoot($realRoot, $cursor);
            } elseif ($mustExist && $idx === count($parts) - 1) {
                throw new InvalidArgumentException('Path does not exist in agent workspace.');
            }
        }

        return $cursor;
    }

    private function assertWithinRoot(string $realRoot, string $candidate): void
    {
        $realCandidate = realpath($candidate);
        if (!is_string($realCandidate) || $realCandidate === '') {
            throw new InvalidArgumentException('Unable to resolve workspace path.');
        }
        $rootPrefix = rtrim($realRoot, '/\\') . DIRECTORY_SEPARATOR;
        if ($realCandidate !== $realRoot && !str_starts_with($realCandidate, $rootPrefix)) {
            throw new InvalidArgumentException('Resolved path escapes agent workspace.');
        }
    }

    /**
     * Cross-OS external process runner using temp files (never blocking anonymous pipes)
     * and polling proc_get_status() with usleep (no pcntl / POSIX signals).
     *
     * @param list<string> $cmd
     * @return array{exit_code: int, stdout: string, stderr: string, timed_out: bool}
     */
    private function runExternal(array $cmd, ?string $stdin = null, float $timeoutSeconds = 10.0, ?string $cwd = null): array
    {
        if ($this->commandRunner !== null) {
            return ($this->commandRunner)($cmd, $stdin, $timeoutSeconds);
        }

        $outFile = @tempnam(sys_get_temp_dir(), 'rm_out_');
        $errFile = @tempnam(sys_get_temp_dir(), 'rm_err_');
        if (!is_string($outFile) || !is_string($errFile)) {
            return ['exit_code' => -1, 'stdout' => '', 'stderr' => 'tempnam failed', 'timed_out' => false];
        }

        $pipes = [];
        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['file', $outFile, 'wb'],
            2 => ['file', $errFile, 'wb'],
        ];

        $proc = null;
        $timedOut = false;
        $exitCode = -1;
        try {
            $proc = @proc_open($cmd, $descriptors, $pipes, $cwd, null, ['bypass_shell' => true]);
            if (!is_resource($proc)) {
                return ['exit_code' => -1, 'stdout' => '', 'stderr' => 'failed to launch process', 'timed_out' => false];
            }
            if (isset($pipes[0]) && is_resource($pipes[0])) {
                if ($stdin !== null && $stdin !== '') {
                    @fwrite($pipes[0], $stdin);
                }
                @fclose($pipes[0]);
            }

            $deadline = microtime(true) + max(0.2, $timeoutSeconds);
            while (true) {
                $status = proc_get_status($proc);
                if (!$status['running']) {
                    $exitCode = (int) $status['exitcode'];
                    break;
                }
                if (microtime(true) >= $deadline) {
                    $timedOut = true;
                    @proc_terminate($proc);
                    usleep(50_000);
                    $status = proc_get_status($proc);
                    $exitCode = $status['running'] ? -9 : (int) $status['exitcode'];
                    break;
                }
                usleep(10_000);
            }
        } catch (Throwable $e) {
            return [
                'exit_code' => -1,
                'stdout' => '',
                'stderr' => PrivacySanitizer::sanitizeString($e->getMessage()),
                'timed_out' => false,
            ];
        } finally {
            if (is_resource($proc)) {
                $closeCode = @proc_close($proc);
                if ($exitCode === -1 && $closeCode >= 0) {
                    $exitCode = $closeCode;
                }
            }
        }

        $stdout = (string) (@file_get_contents($outFile) ?: '');
        $stderr = (string) (@file_get_contents($errFile) ?: '');
        @unlink($outFile);
        @unlink($errFile);

        return [
            'exit_code' => $exitCode,
            'stdout' => $stdout,
            'stderr' => $stderr,
            'timed_out' => $timedOut,
        ];
    }

    private function emit(HidEvent $event): void
    {
        $this->injector->inject($event);
    }

    private function seq(): int
    {
        return $this->nextSeq++;
    }

    private function nowUs(): int
    {
        return (int) (hrtime(true) / 1000);
    }

    private static function parseMouseButton(string $button): int
    {
        return match (strtolower(trim($button))) {
            'right', '2' => 2,
            'middle', '3' => 3,
            default => 1,
        };
    }
}
