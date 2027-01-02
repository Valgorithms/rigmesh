<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Agent;

use InvalidArgumentException;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;

/**
 * Non-intrusive virtual remote-control backend:
 *  - Windows: HWND-targeted background input (PostMessageW) and PrintWindow
 *    capture so the user's physical cursor and foreground focus are untouched.
 *  - Linux: Isolated Xvfb virtual display (DISPLAY=:NN) with xdotool input and
 *    ffmpeg x11grab capture so the user's real desktop session is untouched.
 *
 * All external commands run through the injected $commandRunner callback so
 * every code path is deterministically testable offline.
 */
final class VirtualInputBackend
{
    public const string MODE_VIRTUAL = 'virtual';
    public const string MODE_TAKEOVER = 'takeover';

    private string $mode = self::MODE_VIRTUAL;
    private ?string $targetHwnd = null;
    private ?string $targetTitle = null;
    private ?string $cdpUrl = null;
    private ?string $virtualDisplay = null;
    private int $virtualWidth = 1280;
    private int $virtualHeight = 720;
    private ?int $xvfbPid = null;

    /** @var callable(list<string>, ?string, float): array{exit_code: int, stdout: string, stderr: string, timed_out: bool} */
    private $commandRunner;

    /** @var array<string, int> */
    private const array WIN_VK_MAP = [
        'enter' => 0x0D, 'return' => 0x0D,
        'esc' => 0x1B, 'escape' => 0x1B,
        'backspace' => 0x08, 'bs' => 0x08,
        'tab' => 0x09,
        'space' => 0x20, 'spacebar' => 0x20,
        'left' => 0x25, 'arrowleft' => 0x25,
        'up' => 0x26, 'arrowup' => 0x26,
        'right' => 0x27, 'arrowright' => 0x27,
        'down' => 0x28, 'arrowdown' => 0x28,
        'insert' => 0x2D, 'ins' => 0x2D,
        'delete' => 0x2E, 'del' => 0x2E,
        'home' => 0x24, 'end' => 0x23,
        'pageup' => 0x21, 'pgup' => 0x21,
        'pagedown' => 0x22, 'pgdn' => 0x22,
        'ctrl' => 0x11, 'control' => 0x11, 'lctrl' => 0xA2, 'rctrl' => 0xA3,
        'shift' => 0x10, 'lshift' => 0xA0, 'rshift' => 0xA1,
        'alt' => 0x12, 'lalt' => 0xA4, 'ralt' => 0xA5,
        'meta' => 0x5B, 'win' => 0x5B, 'super' => 0x5B, 'lwin' => 0x5B, 'rwin' => 0x5C,
        'f1' => 0x70, 'f2' => 0x71, 'f3' => 0x72, 'f4' => 0x73,
        'f5' => 0x74, 'f6' => 0x75, 'f7' => 0x76, 'f8' => 0x77,
        'f9' => 0x78, 'f10' => 0x79, 'f11' => 0x7A, 'f12' => 0x7B,
    ];

    /** @var array<string, string> */
    private const array X11_KEY_MAP = [
        'enter' => 'Return', 'return' => 'Return',
        'esc' => 'Escape', 'escape' => 'Escape',
        'backspace' => 'BackSpace', 'bs' => 'BackSpace',
        'tab' => 'Tab',
        'space' => 'space', 'spacebar' => 'space',
        'left' => 'Left', 'arrowleft' => 'Left',
        'up' => 'Up', 'arrowup' => 'Up',
        'right' => 'Right', 'arrowright' => 'Right',
        'down' => 'Down', 'arrowdown' => 'Down',
        'insert' => 'Insert', 'ins' => 'Insert',
        'delete' => 'Delete', 'del' => 'Delete',
        'home' => 'Home', 'end' => 'End',
        'pageup' => 'Prior', 'pgup' => 'Prior',
        'pagedown' => 'Next', 'pgdn' => 'Next',
        'ctrl' => 'ctrl', 'control' => 'ctrl', 'lctrl' => 'Control_L', 'rctrl' => 'Control_R',
        'shift' => 'shift', 'lshift' => 'Shift_L', 'rshift' => 'Shift_R',
        'alt' => 'alt', 'lalt' => 'Alt_L', 'ralt' => 'Alt_R',
        'meta' => 'super', 'win' => 'super', 'super' => 'super',
        'f1' => 'F1', 'f2' => 'F2', 'f3' => 'F3', 'f4' => 'F4',
        'f5' => 'F5', 'f6' => 'F6', 'f7' => 'F7', 'f8' => 'F8',
        'f9' => 'F9', 'f10' => 'F10', 'f11' => 'F11', 'f12' => 'F12',
    ];

    /**
     * @param callable(list<string>, ?string, float): array{exit_code: int, stdout: string, stderr: string, timed_out: bool} $commandRunner
     */
    public function __construct(
        private readonly OsEnvironment $osEnv,
        callable $commandRunner,
    ) {
        $this->commandRunner = $commandRunner;
    }

    public function mode(): string
    {
        return $this->mode;
    }

    public function setMode(string $mode): string
    {
        $norm = strtolower(trim($mode));
        if (!in_array($norm, [self::MODE_VIRTUAL, self::MODE_TAKEOVER], true)) {
            throw new InvalidArgumentException("Invalid input mode '{$mode}'; expected 'virtual' or 'takeover'.");
        }
        $this->mode = $norm;

        return $this->mode;
    }

    public function targetHwnd(): ?string
    {
        return $this->targetHwnd;
    }

    public function virtualDisplay(): ?string
    {
        return $this->virtualDisplay;
    }

    public function hasActiveVirtualTarget(?string $overrideHwnd = null, ?string $overrideDisplay = null): bool
    {
        if ($this->osEnv === OsEnvironment::Windows) {
            $hwnd = $overrideHwnd !== null && trim($overrideHwnd) !== '' ? $overrideHwnd : $this->targetHwnd;

            return $hwnd !== null && trim($hwnd) !== '';
        }

        $display = $overrideDisplay !== null && trim($overrideDisplay) !== '' ? $overrideDisplay : $this->virtualDisplay;

        return $display !== null && trim($display) !== '';
    }

    public function shouldUseVirtual(bool $takeover = false, ?string $overrideHwnd = null, ?string $overrideDisplay = null): bool
    {
        if ($takeover || $this->mode === self::MODE_TAKEOVER) {
            return false;
        }

        return $this->hasActiveVirtualTarget($overrideHwnd, $overrideDisplay);
    }

    /**
     * @return array<string, mixed>
     */
    public function status(): array
    {
        return [
            'ok' => true,
            'mode' => $this->mode,
            'os' => $this->osEnv->value,
            'backend' => $this->osEnv === OsEnvironment::Windows ? 'win32-hwnd-postmessage' : 'linux-xvfb-xdotool',
            'active' => $this->hasActiveVirtualTarget(),
            'target_hwnd' => $this->targetHwnd,
            'target_title' => $this->targetTitle,
            'cdp_url' => $this->cdpUrl,
            'virtual_display' => $this->virtualDisplay,
            'virtual_width' => $this->virtualWidth,
            'virtual_height' => $this->virtualHeight,
            'xvfb_pid' => $this->xvfbPid,
            'provenance' => Provenance::Measured->value,
        ];
    }

    public static function normalizeHwnd(string $hwnd): string
    {
        $trimmed = trim($hwnd);
        if (preg_match('/^0x[0-9a-fA-F]{1,16}$/', $trimmed)) {
            return '0x' . strtoupper(substr($trimmed, 2));
        }
        if (preg_match('/^[0-9]{1,20}$/', $trimmed)) {
            $val = (int) $trimmed;
            if ($val > 0) {
                return '0x' . strtoupper(dechex($val));
            }
        }

        throw new InvalidArgumentException("Invalid Windows HWND '{$hwnd}'; expected hex (0x...) or positive integer.");
    }

    public static function normalizeDisplay(string $display): string
    {
        $trimmed = trim($display);
        if (!preg_match('/^:[1-9][0-9]{0,3}(\.[0-9]+)?$/', $trimmed)) {
            throw new InvalidArgumentException("Invalid virtual X11 display '{$display}'; expected :1 through :9999 (never :0).");
        }

        return $trimmed;
    }

    /**
     * Bind a Windows HWND (by handle or title lookup) without focusing it.
     *
     * @return array<string, mixed>
     */
    public function bindWindow(?string $hwnd = null, ?string $title = null): array
    {
        if ($this->osEnv !== OsEnvironment::Windows) {
            return [
                'ok' => false,
                'error' => 'bind_window is only supported on Windows; use start_display on Linux.',
                'provenance' => Provenance::Untested->value,
            ];
        }

        if ($hwnd !== null && trim($hwnd) !== '') {
            $norm = self::normalizeHwnd($hwnd);
            $this->targetHwnd = $norm;
            $this->targetTitle = $title !== null && trim($title) !== '' ? PrivacySanitizer::sanitizeString(trim($title)) : $this->targetTitle;
            $this->mode = self::MODE_VIRTUAL;

            return $this->status();
        }

        $needle = trim((string) $title);
        if ($needle === '' || strlen($needle) > 200) {
            throw new InvalidArgumentException('Provide a valid window_handle or title (1-200 chars).');
        }

        $payload = json_encode(['title' => $needle], JSON_THROW_ON_ERROR);
        $ps = <<<'PS'
$ErrorActionPreference='Stop'
$p = ([Console]::In.ReadToEnd()) | ConvertFrom-Json
$needle = [string]$p.title
$proc = Get-Process | Where-Object { $_.MainWindowHandle -ne 0 -and $_.MainWindowTitle -like "*$needle*" } | Select-Object -First 1 Id,ProcessName,MainWindowTitle,MainWindowHandle
if ($proc) {
    [pscustomobject]@{
        hwnd = ("0x" + $proc.MainWindowHandle.ToInt64().ToString("X"))
        title = $proc.MainWindowTitle
        pid = $proc.Id
    } | ConvertTo-Json -Compress
}
PS;
        $res = ($this->commandRunner)(self::psCommand($ps), $payload, 6.0);
        if ($res['exit_code'] !== 0 || trim($res['stdout']) === '') {
            return [
                'ok' => false,
                'error' => 'No matching window found for title.',
                'provenance' => Provenance::Measured->value,
            ];
        }
        $decoded = json_decode(trim($res['stdout']), true);
        if (!is_array($decoded) || !is_string($decoded['hwnd'] ?? null)) {
            return [
                'ok' => false,
                'error' => 'Failed to resolve window handle.',
                'provenance' => Provenance::Measured->value,
            ];
        }

        $this->targetHwnd = self::normalizeHwnd($decoded['hwnd']);
        $this->targetTitle = PrivacySanitizer::sanitizeString((string) ($decoded['title'] ?? $needle));
        $this->mode = self::MODE_VIRTUAL;

        return $this->status();
    }

    public function unbindWindow(): array
    {
        $this->targetHwnd = null;
        $this->targetTitle = null;

        return $this->status();
    }

    /**
     * Bind a local loopback Chrome DevTools Protocol (CDP) endpoint for
     * background Electron/Chromium automation (e.g. http://127.0.0.1:9222).
     *
     * @return array<string, mixed>
     */
    public function bindCdp(string $cdpUrl): array
    {
        $norm = self::normalizeLoopbackCdpUrl($cdpUrl);
        $this->cdpUrl = $norm;
        $this->mode = self::MODE_VIRTUAL;

        return $this->status();
    }

    public static function normalizeLoopbackCdpUrl(string $url): string
    {
        $trimmed = rtrim(trim($url), '/');
        $parts = parse_url($trimmed);
        if (!is_array($parts) || !in_array(strtolower((string) ($parts['scheme'] ?? '')), ['http', 'https'], true)) {
            throw new InvalidArgumentException("Invalid CDP URL '{$url}'; expected http://127.0.0.1:<port>.");
        }
        $host = strtolower((string) ($parts['host'] ?? ''));
        if (!in_array($host, ['127.0.0.1', 'localhost', '::1'], true)) {
            throw new InvalidArgumentException("CDP URL must target loopback (127.0.0.1/localhost), got '{$host}'.");
        }
        $port = (int) ($parts['port'] ?? 0);
        if ($port < 1024 || $port > 65535) {
            throw new InvalidArgumentException("CDP URL must specify a port between 1024 and 65535.");
        }

        return strtolower((string) $parts['scheme']) . "://{$host}:{$port}";
    }

    /**
     * List interactive Windows UI Automation controls on the bound HWND
     * without focusing the window or moving the mouse cursor.
     *
     * @return array<string, mixed>
     */
    public function uiaListControls(?string $overrideHwnd = null): array
    {
        if ($this->osEnv !== OsEnvironment::Windows) {
            return ['ok' => false, 'error' => 'UI Automation is only supported on Windows.', 'controls' => [], 'provenance' => Provenance::Untested->value];
        }
        $hwnd = $this->resolveHwnd($overrideHwnd);
        $hwndInt = (int) hexdec(substr($hwnd, 2));
        $ps = <<<PS
\$ErrorActionPreference='Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
\$root = [System.Windows.Automation.AutomationElement]::FromHandle([IntPtr][long]{$hwndInt})
\$all = \$root.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
\$rows = @()
foreach (\$el in \$all) {
    \$c = \$el.Current
    \$t = \$c.ControlType.ProgrammaticName -replace 'ControlType\.',''
    if (\$t -match 'Edit|Button|TabItem|Document') {
        \$pats = (\$el.GetSupportedPatterns() | ForEach-Object { \$_.ProgrammaticName -replace 'PatternIdentifiers\.Pattern','' }) -join ','
        \$rows += [pscustomobject]@{type=\$t; name=\$c.Name; patterns=\$pats}
    }
    if (\$rows.Count -ge 40) { break }
}
\$rows | ConvertTo-Json -Compress
PS;
        $res = ($this->commandRunner)(self::psCommand($ps), null, 8.0);
        if ($res['exit_code'] !== 0) {
            return ['ok' => false, 'window_handle' => $hwnd, 'controls' => [], 'error' => PrivacySanitizer::sanitizeString(trim($res['stderr']) ?: 'UIA enumeration failed.'), 'provenance' => Provenance::Measured->value];
        }
        $decoded = json_decode(trim($res['stdout']), true);
        $controls = is_array($decoded) ? (array_is_list($decoded) ? $decoded : [$decoded]) : [];

        return ['ok' => true, 'window_handle' => $hwnd, 'input_mode' => 'virtual-uia', 'controls' => $controls, 'count' => count($controls), 'provenance' => Provenance::Measured->value];
    }

    /**
     * Invoke a button/tab or set text on an edit control via Windows UI
     * Automation (InvokePattern / SelectionItemPattern / ValuePattern) without
     * stealing focus or moving the mouse cursor.
     *
     * @return array<string, mixed>
     */
    public function uiaAction(string $action, string $name = '', string $text = '', ?string $overrideHwnd = null): array
    {
        if ($this->osEnv !== OsEnvironment::Windows) {
            return ['ok' => false, 'error' => 'UI Automation is only supported on Windows.', 'provenance' => Provenance::Untested->value];
        }
        $act = strtolower(trim($action));
        if (!in_array($act, ['invoke', 'set_text'], true)) {
            throw new InvalidArgumentException("Unsupported uiaAction '{$action}'; expected 'invoke' or 'set_text'.");
        }
        $hwnd = $this->resolveHwnd($overrideHwnd);
        $payload = json_encode(['hwnd' => (int) hexdec(substr($hwnd, 2)), 'action' => $act, 'name' => $name, 'text' => $text], JSON_THROW_ON_ERROR);
        $ps = <<<'PS'
$ErrorActionPreference='Stop'
$p = ([Console]::In.ReadToEnd()) | ConvertFrom-Json
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
$root = [System.Windows.Automation.AutomationElement]::FromHandle([IntPtr][long]$p.hwnd)
$all = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
$target = $null
foreach ($el in $all) {
    $c = $el.Current
    $t = $c.ControlType.ProgrammaticName -replace 'ControlType\.',''
    $matchName = ([string]::IsNullOrEmpty($p.name) -or $c.Name -like "*$($p.name)*" -or $c.AutomationId -like "*$($p.name)*")
    if ($p.action -eq 'set_text' -and $t -match 'Edit|Document' -and $matchName) {
        $target = $el; break
    } elseif ($p.action -eq 'invoke' -and -not [string]::IsNullOrEmpty($p.name) -and $t -match 'Button|TabItem|MenuItem|ListItem|Hyperlink' -and $matchName) {
        $target = $el; break
    }
}
if ($null -eq $target) { throw "Matching UIA control not found." }
if ($p.action -eq 'set_text') {
    $vp = $target.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
    $vp.SetValue([string]$p.text)
} else {
    try {
        $ip = $target.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
        $ip.Invoke()
    } catch {
        $sp = $target.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern)
        $sp.Select()
    }
}
PS;
        $res = ($this->commandRunner)(self::psCommand($ps), $payload, 8.0);
        if ($res['exit_code'] !== 0) {
            return ['ok' => false, 'window_handle' => $hwnd, 'input_mode' => 'virtual-uia', 'error' => PrivacySanitizer::sanitizeString(trim($res['stderr']) ?: "UIA {$act} failed."), 'provenance' => Provenance::Measured->value];
        }

        return ['ok' => true, 'window_handle' => $hwnd, 'action' => $act, 'name' => $name, 'input_mode' => 'virtual-uia', 'provenance' => Provenance::Measured->value];
    }

    /**
     * Evaluate a JS expression in the first page target of a bound loopback
     * Electron/Chromium CDP endpoint without touching the user's cursor/focus.
     *
     * @return array<string, mixed>
     */
    public function cdpEval(string $expression, ?string $overrideCdpUrl = null): array
    {
        if (trim($expression) === '' || strlen($expression) > 8192 || str_contains($expression, "\0")) {
            throw new InvalidArgumentException('CDP expression must be 1-8192 bytes and contain no NUL bytes.');
        }
        $baseUrl = $overrideCdpUrl !== null && trim($overrideCdpUrl) !== ''
            ? self::normalizeLoopbackCdpUrl($overrideCdpUrl)
            : $this->cdpUrl;
        if ($baseUrl === null) {
            throw new InvalidArgumentException('No CDP URL is bound. Call device_virtual_session(action="bind_cdp", cdp_url="http://127.0.0.1:9222").');
        }
        $payload = json_encode(['base_url' => $baseUrl, 'expression' => $expression], JSON_THROW_ON_ERROR);
        $py = <<<'PY'
import json, sys, urllib.request, socket, base64, struct
from urllib.parse import urlparse

MAX_FRAME_BYTES = 524288

def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise RuntimeError("Unexpected EOF reading CDP frame.")
        buf.extend(chunk)
    return bytes(buf)

req = json.loads(sys.stdin.read())
with urllib.request.urlopen(req["base_url"] + "/json/list", timeout=4) as r:
    targets = json.loads(r.read().decode("utf-8"))
ws_url = next((t.get("webSocketDebuggerUrl") for t in targets if t.get("type") == "page" and t.get("webSocketDebuggerUrl")), None)
if not ws_url:
    raise SystemExit("No debuggable CDP page target found.")
u = urlparse(ws_url)
if u.hostname not in ("127.0.0.1", "localhost", "::1"):
    raise SystemExit("Refusing non-loopback CDP WebSocket target.")
s = socket.create_connection((u.hostname, u.port), timeout=5)
s.settimeout(5)
try:
    key = base64.b64encode(b"rigmesh-cdp-key!").decode()
    hs = f"GET {u.path} HTTP/1.1\r\nHost: {u.hostname}:{u.port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    s.sendall(hs.encode())
    resp = b""
    while b"\r\n\r\n" not in resp:
        chunk = s.recv(4096)
        if not chunk:
            raise RuntimeError("CDP WebSocket handshake closed.")
        resp += chunk
        if len(resp) > 16384:
            raise RuntimeError("CDP handshake header too large.")
    if not resp.startswith(b"HTTP/1.1 101"):
        raise RuntimeError("CDP WebSocket upgrade rejected.")
    msg = json.dumps({"id": 1, "method": "Runtime.evaluate", "params": {"expression": req["expression"], "returnByValue": True, "awaitPromise": True}}).encode()
    mask = b"\x12\x34\x56\x78"
    hdr = bytearray([0x81])
    n = len(msg)
    if n < 126:
        hdr.append(0x80 | n)
    elif n < 65536:
        hdr.append(0x80 | 126); hdr.extend(struct.pack("!H", n))
    else:
        hdr.append(0x80 | 127); hdr.extend(struct.pack("!Q", n))
    hdr.extend(mask)
    s.sendall(bytes(hdr) + bytes(b ^ mask[i % 4] for i, b in enumerate(msg)))
    while True:
        h2 = recv_exact(s, 2)
        opcode = h2[0] & 0x0F
        ln = h2[1] & 0x7F
        if ln == 126:
            ln = struct.unpack("!H", recv_exact(s, 2))[0]
        elif ln == 127:
            ln = struct.unpack("!Q", recv_exact(s, 8))[0]
        if ln > MAX_FRAME_BYTES:
            raise RuntimeError("CDP response exceeds 512 KiB limit.")
        body = recv_exact(s, ln) if ln > 0 else b""
        if opcode == 0x8:
            raise RuntimeError("CDP WebSocket closed before reply.")
        if opcode == 0x9:
            continue
        data = json.loads(body.decode("utf-8"))
        if data.get("id") == 1:
            print(json.dumps(data.get("result", {}).get("result", {})))
            break
finally:
    s.close()
PY;
        $cmd = $this->osEnv === OsEnvironment::Windows ? ['py', '-c', $py] : ['python3', '-c', $py];
        $res = ($this->commandRunner)($cmd, $payload, 8.0);
        if ($res['exit_code'] !== 0) {
            return ['ok' => false, 'cdp_url' => $baseUrl, 'input_mode' => 'virtual-cdp', 'error' => PrivacySanitizer::sanitizeString(trim($res['stderr']) ?: 'CDP evaluate failed.'), 'provenance' => Provenance::Measured->value];
        }
        $decoded = json_decode(trim($res['stdout']), true);

        return ['ok' => true, 'cdp_url' => $baseUrl, 'input_mode' => 'virtual-cdp', 'result' => $decoded, 'provenance' => Provenance::Measured->value];
    }

    /**
     * Start an isolated Linux Xvfb virtual display (e.g. :99).
     *
     * @return array<string, mixed>
     */
    public function startVirtualDisplay(string $display = ':99', int $width = 1280, int $height = 720): array
    {
        if ($this->osEnv === OsEnvironment::Windows) {
            return [
                'ok' => false,
                'error' => 'start_display (Xvfb) is only supported on Linux; use bind_window on Windows.',
                'provenance' => Provenance::Untested->value,
            ];
        }

        $normDisplay = self::normalizeDisplay($display);
        $w = max(640, min(3840, $width));
        $h = max(480, min(2160, $height));
        $geom = "{$w}x{$h}x24";

        $cmd = [
            'sh', '-c',
            sprintf(
                'Xvfb %s -screen 0 %s -ac -nolisten tcp >/dev/null 2>&1 & echo $!',
                escapeshellarg($normDisplay),
                escapeshellarg($geom),
            ),
        ];
        $res = ($this->commandRunner)($cmd, null, 5.0);
        if ($res['exit_code'] !== 0) {
            return [
                'ok' => false,
                'error' => PrivacySanitizer::sanitizeString(trim($res['stderr']) ?: 'Failed to start Xvfb.'),
                'provenance' => Provenance::Untested->value,
            ];
        }

        $pid = (int) trim($res['stdout']);
        $this->virtualDisplay = $normDisplay;
        $this->virtualWidth = $w;
        $this->virtualHeight = $h;
        $this->xvfbPid = $pid > 0 ? $pid : null;
        $this->mode = self::MODE_VIRTUAL;

        return $this->status();
    }

    /**
     * Stop the active Linux Xvfb virtual display.
     *
     * @return array<string, mixed>
     */
    public function stopVirtualDisplay(): array
    {
        if ($this->xvfbPid !== null && $this->xvfbPid > 1) {
            ($this->commandRunner)(['kill', (string) $this->xvfbPid], null, 3.0);
        }
        $this->virtualDisplay = null;
        $this->xvfbPid = null;

        return $this->status();
    }

    /**
     * @return array<string, mixed>
     */
    public function move(float|int $x, float|int $y, bool $normalized = false, ?string $overrideHwnd = null, ?string $overrideDisplay = null): array
    {
        if ($this->osEnv === OsEnvironment::Windows) {
            $hwnd = $this->resolveHwnd($overrideHwnd);
            return $this->runWin32Input($hwnd, 'move', ['x' => (float) $x, 'y' => (float) $y, 'normalized' => $normalized]);
        }

        $display = $this->resolveDisplay($overrideDisplay);
        [$px, $py] = $this->resolveVirtualCoords($x, $y, $normalized);
        $res = $this->runXdotool($display, ['mousemove', '--sync', (string) $px, (string) $py]);

        return [
            'ok' => $res['exit_code'] === 0,
            'x' => $px,
            'y' => $py,
            'display' => $display,
            'input_mode' => 'virtual-xvfb',
            'error' => $res['exit_code'] === 0 ? null : PrivacySanitizer::sanitizeString(trim($res['stderr']) ?: 'xdotool mousemove failed'),
            'provenance' => Provenance::Measured->value,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function click(
        float|int $x,
        float|int $y,
        string $button = 'left',
        bool $double = false,
        bool $normalized = false,
        ?string $overrideHwnd = null,
        ?string $overrideDisplay = null,
    ): array {
        $btn = strtolower(trim($button)) ?: 'left';
        if ($this->osEnv === OsEnvironment::Windows) {
            $hwnd = $this->resolveHwnd($overrideHwnd);
            return $this->runWin32Input($hwnd, 'click', [
                'x' => (float) $x,
                'y' => (float) $y,
                'button' => $btn,
                'double' => $double,
                'normalized' => $normalized,
            ]);
        }

        $display = $this->resolveDisplay($overrideDisplay);
        [$px, $py] = $this->resolveVirtualCoords($x, $y, $normalized);
        $xBtn = match ($btn) {
            'right', 'r', 'secondary' => '3',
            'middle', 'm' => '2',
            default => '1',
        };
        $args = ['mousemove', '--sync', (string) $px, (string) $py, 'click'];
        if ($double) {
            $args[] = '--repeat';
            $args[] = '2';
        }
        $args[] = $xBtn;
        $res = $this->runXdotool($display, $args);

        return [
            'ok' => $res['exit_code'] === 0,
            'x' => $px,
            'y' => $py,
            'button' => $btn,
            'clicks' => $double ? 2 : 1,
            'display' => $display,
            'input_mode' => 'virtual-xvfb',
            'error' => $res['exit_code'] === 0 ? null : PrivacySanitizer::sanitizeString(trim($res['stderr']) ?: 'xdotool click failed'),
            'provenance' => Provenance::Measured->value,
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
        bool $normalized = false,
        ?string $overrideHwnd = null,
        ?string $overrideDisplay = null,
    ): array {
        $btn = strtolower(trim($button)) ?: 'left';
        $clampedSteps = max(1, min(60, $steps));
        if ($this->osEnv === OsEnvironment::Windows) {
            $hwnd = $this->resolveHwnd($overrideHwnd);
            return $this->runWin32Input($hwnd, 'drag', [
                'from_x' => (float) $fromX,
                'from_y' => (float) $fromY,
                'to_x' => (float) $toX,
                'to_y' => (float) $toY,
                'button' => $btn,
                'steps' => $clampedSteps,
                'normalized' => $normalized,
            ]);
        }

        $display = $this->resolveDisplay($overrideDisplay);
        [$fx, $fy] = $this->resolveVirtualCoords($fromX, $fromY, $normalized);
        [$tx, $ty] = $this->resolveVirtualCoords($toX, $toY, $normalized);
        $xBtn = match ($btn) {
            'right', 'r', 'secondary' => '3',
            'middle', 'm' => '2',
            default => '1',
        };
        $res = $this->runXdotool($display, [
            'mousemove', '--sync', (string) $fx, (string) $fy,
            'mousedown', $xBtn,
            'mousemove', '--sync', (string) $tx, (string) $ty,
            'mouseup', $xBtn,
        ]);

        return [
            'ok' => $res['exit_code'] === 0,
            'from' => ['x' => $fx, 'y' => $fy],
            'to' => ['x' => $tx, 'y' => $ty],
            'steps' => $clampedSteps,
            'display' => $display,
            'input_mode' => 'virtual-xvfb',
            'error' => $res['exit_code'] === 0 ? null : PrivacySanitizer::sanitizeString(trim($res['stderr']) ?: 'xdotool drag failed'),
            'provenance' => Provenance::Measured->value,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function scroll(int $dx = 0, int $dy = 0, ?string $overrideHwnd = null, ?string $overrideDisplay = null): array
    {
        $cx = max(-1200, min(1200, $dx));
        $cy = max(-1200, min(1200, $dy));
        if ($this->osEnv === OsEnvironment::Windows) {
            $hwnd = $this->resolveHwnd($overrideHwnd);
            return $this->runWin32Input($hwnd, 'scroll', ['dx' => $cx, 'dy' => $cy]);
        }

        $display = $this->resolveDisplay($overrideDisplay);
        $args = [];
        if ($cy !== 0) {
            $args = array_merge($args, ['click', '--repeat', (string) max(1, abs($cy)), $cy > 0 ? '4' : '5']);
        }
        if ($cx !== 0) {
            $args = array_merge($args, ['click', '--repeat', (string) max(1, abs($cx)), $cx > 0 ? '7' : '6']);
        }
        if ($args === []) {
            return ['ok' => true, 'wheel_x' => 0, 'wheel_y' => 0, 'display' => $display, 'input_mode' => 'virtual-xvfb', 'provenance' => Provenance::Measured->value];
        }
        $res = $this->runXdotool($display, $args);

        return [
            'ok' => $res['exit_code'] === 0,
            'wheel_x' => $cx,
            'wheel_y' => $cy,
            'display' => $display,
            'input_mode' => 'virtual-xvfb',
            'error' => $res['exit_code'] === 0 ? null : PrivacySanitizer::sanitizeString(trim($res['stderr']) ?: 'xdotool scroll failed'),
            'provenance' => Provenance::Measured->value,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function typeText(string $text, ?string $overrideHwnd = null, ?string $overrideDisplay = null): array
    {
        if (strlen($text) > 4096) {
            throw new InvalidArgumentException('text exceeds 4096-byte limit.');
        }
        if ($this->osEnv === OsEnvironment::Windows) {
            $hwnd = $this->resolveHwnd($overrideHwnd);
            return $this->runWin32Input($hwnd, 'type_text', ['text' => $text]);
        }

        $display = $this->resolveDisplay($overrideDisplay);
        $res = $this->runXdotool($display, ['type', '--clearmodifiers', '--delay', '12', '--', $text]);

        return [
            'ok' => $res['exit_code'] === 0,
            'typed_chars' => strlen($text),
            'skipped_chars' => 0,
            'display' => $display,
            'input_mode' => 'virtual-xvfb',
            'error' => $res['exit_code'] === 0 ? null : PrivacySanitizer::sanitizeString(trim($res['stderr']) ?: 'xdotool type failed'),
            'provenance' => Provenance::Measured->value,
        ];
    }

    /**
     * @param list<string> $keys
     * @return array<string, mixed>
     */
    public function hotkey(array $keys, ?string $overrideHwnd = null, ?string $overrideDisplay = null): array
    {
        if ($keys === [] || count($keys) > 8) {
            throw new InvalidArgumentException('keys must contain between 1 and 8 key names.');
        }
        if ($this->osEnv === OsEnvironment::Windows) {
            $hwnd = $this->resolveHwnd($overrideHwnd);
            $vks = [];
            foreach ($keys as $k) {
                $vk = self::keyNameToWinVk((string) $k);
                if ($vk === null) {
                    throw new InvalidArgumentException("Unsupported virtual key name: '{$k}'.");
                }
                $vks[] = $vk;
            }
            return $this->runWin32Input($hwnd, 'hotkey', ['vks' => $vks, 'keys' => array_values($keys)]);
        }

        $display = $this->resolveDisplay($overrideDisplay);
        $xKeys = [];
        foreach ($keys as $k) {
            $xKeys[] = self::keyNameToX11((string) $k);
        }
        $combo = implode('+', $xKeys);
        $res = $this->runXdotool($display, ['key', '--clearmodifiers', $combo]);

        return [
            'ok' => $res['exit_code'] === 0,
            'keys' => array_values($keys),
            'key_count' => count($keys),
            'display' => $display,
            'input_mode' => 'virtual-xvfb',
            'error' => $res['exit_code'] === 0 ? null : PrivacySanitizer::sanitizeString(trim($res['stderr']) ?: 'xdotool key failed'),
            'provenance' => Provenance::Measured->value,
        ];
    }

    /**
     * Capture a screenshot strictly from the bound Windows HWND (PrintWindow)
     * or Linux Xvfb virtual display (x11grab).
     *
     * @return array<string, mixed>
     */
    public function captureScreenshot(int $maxWidth = 1280, int $quality = 75, ?string $overrideHwnd = null, ?string $overrideDisplay = null): array
    {
        $clampedWidth = max(320, min(1920, $maxWidth));
        $clampedQuality = max(30, min(90, $quality));

        if ($this->osEnv === OsEnvironment::Windows) {
            $hwnd = $this->resolveHwnd($overrideHwnd);
            $hwndInt = hexdec(substr($hwnd, 2));
            $ps = self::buildWin32PrintWindowScript((int) $hwndInt, $clampedWidth);
            $res = ($this->commandRunner)(self::psCommand($ps), null, 8.0);
            if ($res['exit_code'] !== 0 || trim($res['stdout']) === '') {
                return [
                    'ok' => false,
                    'error' => PrivacySanitizer::sanitizeString(trim($res['stderr']) ?: 'Win32 PrintWindow capture failed.'),
                    'input_mode' => 'virtual-hwnd',
                    'window_handle' => $hwnd,
                    'provenance' => Provenance::Untested->value,
                ];
            }
            $raw = base64_decode(trim($res['stdout']), true);
            if (!is_string($raw) || !str_starts_with($raw, "\xFF\xD8")) {
                return [
                    'ok' => false,
                    'error' => 'PrintWindow returned non-JPEG data.',
                    'input_mode' => 'virtual-hwnd',
                    'window_handle' => $hwnd,
                    'provenance' => Provenance::Untested->value,
                ];
            }
            if (strlen($raw) > DesktopAgentRuntime::MAX_SCREENSHOT_BYTES) {
                return [
                    'ok' => false,
                    'error' => 'Captured screenshot exceeds 1.5 MB limit; retry with smaller max_width or quality.',
                    'input_mode' => 'virtual-hwnd',
                    'window_handle' => $hwnd,
                    'provenance' => Provenance::Measured->value,
                ];
            }
            $dims = DesktopAgentRuntime::parseJpegDimensions($raw);

            return [
                'ok' => true,
                'mime_type' => 'image/jpeg',
                'image_b64' => base64_encode($raw),
                'bytes' => strlen($raw),
                'width' => $dims['width'] ?? null,
                'height' => $dims['height'] ?? null,
                'backend' => 'win32-printwindow',
                'input_mode' => 'virtual-hwnd',
                'window_handle' => $hwnd,
                'provenance' => Provenance::Measured->value,
            ];
        }

        $display = $this->resolveDisplay($overrideDisplay);
        $qscale = max(2, min(31, (int) round(31.0 - (($clampedQuality - 30) / 60.0) * 29.0)));
        $cmd = [
            'ffmpeg', '-hide_banner', '-loglevel', 'error',
            '-f', 'x11grab', '-framerate', '1', '-i', $display,
            '-frames:v', '1',
            '-vf', "scale='min({$clampedWidth},iw)':-2",
            '-q:v', (string) $qscale,
            '-f', 'image2pipe', '-vcodec', 'mjpeg', 'pipe:1',
        ];
        $res = ($this->commandRunner)($cmd, null, 8.0);
        if ($res['exit_code'] !== 0 || !str_starts_with($res['stdout'], "\xFF\xD8")) {
            return [
                'ok' => false,
                'error' => PrivacySanitizer::sanitizeString(trim($res['stderr']) ?: "Xvfb capture failed on {$display}."),
                'input_mode' => 'virtual-xvfb',
                'display' => $display,
                'provenance' => Provenance::Untested->value,
            ];
        }
        $raw = $res['stdout'];
        if (strlen($raw) > DesktopAgentRuntime::MAX_SCREENSHOT_BYTES) {
            return [
                'ok' => false,
                'error' => 'Captured screenshot exceeds 1.5 MB limit; retry with smaller max_width or quality.',
                'input_mode' => 'virtual-xvfb',
                'display' => $display,
                'provenance' => Provenance::Measured->value,
            ];
        }
        $dims = DesktopAgentRuntime::parseJpegDimensions($raw);

        return [
            'ok' => true,
            'mime_type' => 'image/jpeg',
            'image_b64' => base64_encode($raw),
            'bytes' => strlen($raw),
            'width' => $dims['width'] ?? null,
            'height' => $dims['height'] ?? null,
            'backend' => 'ffmpeg-x11grab-xvfb',
            'input_mode' => 'virtual-xvfb',
            'display' => $display,
            'provenance' => Provenance::Measured->value,
        ];
    }

    public static function keyNameToWinVk(string $name): ?int
    {
        $norm = strtolower(trim($name));
        if (isset(self::WIN_VK_MAP[$norm])) {
            return self::WIN_VK_MAP[$norm];
        }
        if (strlen($norm) === 1) {
            $ord = ord($norm);
            if ($ord >= 97 && $ord <= 122) { // a-z -> 0x41-0x5A
                return $ord - 32;
            }
            if ($ord >= 48 && $ord <= 57) { // 0-9 -> 0x30-0x39
                return $ord;
            }
        }

        return null;
    }

    public static function keyNameToX11(string $name): string
    {
        $norm = strtolower(trim($name));
        if (isset(self::X11_KEY_MAP[$norm])) {
            return self::X11_KEY_MAP[$norm];
        }

        return $norm;
    }

    private function resolveHwnd(?string $overrideHwnd): string
    {
        $raw = $overrideHwnd !== null && trim($overrideHwnd) !== '' ? $overrideHwnd : $this->targetHwnd;
        if ($raw === null || trim($raw) === '') {
            throw new InvalidArgumentException('No virtual target window_handle is bound. Call device_virtual_session(action="bind_window") or pass window_handle.');
        }

        return self::normalizeHwnd($raw);
    }

    private function resolveDisplay(?string $overrideDisplay): string
    {
        $raw = $overrideDisplay !== null && trim($overrideDisplay) !== '' ? $overrideDisplay : $this->virtualDisplay;
        if ($raw === null || trim($raw) === '') {
            throw new InvalidArgumentException('No virtual Xvfb display is active. Call device_virtual_session(action="start_display") or pass virtual_display.');
        }

        return self::normalizeDisplay($raw);
    }

    /**
     * @return array{0: int, 1: int}
     */
    private function resolveVirtualCoords(float|int $x, float|int $y, bool $normalized): array
    {
        if ($normalized) {
            $nx = max(0.0, min(1.0, (float) $x));
            $ny = max(0.0, min(1.0, (float) $y));

            return [(int) round($nx * $this->virtualWidth), (int) round($ny * $this->virtualHeight)];
        }

        return [max(0, (int) round((float) $x)), max(0, (int) round((float) $y))];
    }

    /**
     * @param list<string> $xdotoolArgs
     * @return array{exit_code: int, stdout: string, stderr: string, timed_out: bool}
     */
    private function runXdotool(string $display, array $xdotoolArgs): array
    {
        return ($this->commandRunner)(array_merge(['env', "DISPLAY={$display}", 'xdotool'], $xdotoolArgs), null, 6.0);
    }

    /**
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    private function runWin32Input(string $hwnd, string $action, array $payload): array
    {
        $payload['hwnd'] = hexdec(substr($hwnd, 2));
        $payload['action'] = $action;
        $json = json_encode($payload, JSON_THROW_ON_ERROR);
        $ps = self::buildWin32PostMessageScript();
        $res = ($this->commandRunner)(self::psCommand($ps), $json, 8.0);

        if ($res['exit_code'] !== 0) {
            return [
                'ok' => false,
                'window_handle' => $hwnd,
                'input_mode' => 'virtual-hwnd',
                'error' => PrivacySanitizer::sanitizeString(trim($res['stderr']) ?: "Win32 PostMessage {$action} failed."),
                'provenance' => Provenance::Measured->value,
            ];
        }

        return [
            'ok' => true,
            'window_handle' => $hwnd,
            'action' => $action,
            'input_mode' => 'virtual-hwnd',
            'provenance' => Provenance::Measured->value,
        ];
    }

    /**
     * @return list<string>
     */
    private static function psCommand(string $script): array
    {
        return ['powershell.exe', '-NoLogo', '-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-EncodedCommand', self::encodePsCommand($script)];
    }

    private static function encodePsCommand(string $script): string
    {
        return base64_encode(mb_convert_encoding($script, 'UTF-16LE', 'UTF-8'));
    }

    /**
     * PowerShell snippet that loads a cached compiled Win32 helper assembly
     * (avoiding per-call csc.exe compilation overhead) or compiles it once
     * atomically into %LOCALAPPDATA%\Rigmesh\cache\RmVirtHelper_v1.dll.
     */
    private static function win32HelperLoaderPs(): string
    {
        return <<<'PS'
$cacheDir = if ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'Rigmesh\cache' } else { $env:TEMP }
$dllPath = Join-Path $cacheDir 'RmVirtHelper_v1.dll'
if (Test-Path $dllPath) {
    try { Add-Type -Path $dllPath } catch { Remove-Item -Force -ErrorAction SilentlyContinue $dllPath }
}
if (-not ([System.Management.Automation.PSTypeName]'RmVirtWin').Type) {
    $src = @"
using System;
using System.Runtime.InteropServices;
public static class RmVirtWin {
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
    [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr hWnd, out RECT lpRect);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);
    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hWnd, IntPtr hdc, uint flags);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern bool PostMessageW(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);
    public static IntPtr MakeLParam(int x, int y) { return (IntPtr)(((y & 0xFFFF) << 16) | (x & 0xFFFF)); }
}
"@
    try {
        if (-not (Test-Path $cacheDir)) { New-Item -ItemType Directory -Path $cacheDir -Force | Out-Null }
        $tmpDll = Join-Path $cacheDir ('RmVirtHelper_v1_' + [guid]::NewGuid().ToString('N') + '.dll')
        Add-Type -TypeDefinition $src -OutputAssembly $tmpDll -OutputType Library
        try { Move-Item -Path $tmpDll -Destination $dllPath -Force } catch { Remove-Item -Force -ErrorAction SilentlyContinue $tmpDll }
        Add-Type -Path $dllPath
    } catch {
        Add-Type -TypeDefinition $src
    }
}
PS;
    }

    private static function buildWin32PostMessageScript(): string
    {
        $loader = self::win32HelperLoaderPs();

        return "\$ErrorActionPreference='Stop'\n\$raw=[Console]::In.ReadToEnd()\n\$p=\$raw | ConvertFrom-Json\n{$loader}\n" . <<<'PS'
$h=[IntPtr][long]$p.hwnd
if (-not [RmVirtWin]::IsWindow($h)) { throw "Target HWND is no longer valid." }
$rc = New-Object RmVirtWin+RECT
[void][RmVirtWin]::GetClientRect($h, [ref]$rc)
$cw = [Math]::Max(1, $rc.Right - $rc.Left)
$ch = [Math]::Max(1, $rc.Bottom - $rc.Top)
function ToPx($vx, $vy, $norm) {
    if ($norm) { return @([int][Math]::Round($vx * $cw), [int][Math]::Round($vy * $ch)) }
    return @([int][Math]::Round($vx), [int][Math]::Round($vy))
}
switch ($p.action) {
    'move' {
        $xy = ToPx $p.x $p.y $p.normalized
        [void][RmVirtWin]::PostMessageW($h, 0x0200, [IntPtr]::Zero, [RmVirtWin]::MakeLParam($xy[0], $xy[1]))
    }
    'click' {
        $xy = ToPx $p.x $p.y $p.normalized
        $lp = [RmVirtWin]::MakeLParam($xy[0], $xy[1])
        [void][RmVirtWin]::PostMessageW($h, 0x0200, [IntPtr]::Zero, $lp)
        $down = 0x0201; $up = 0x0202; $wp = [IntPtr]1
        if ($p.button -eq 'right') { $down = 0x0204; $up = 0x0205; $wp = [IntPtr]2 }
        elseif ($p.button -eq 'middle') { $down = 0x0207; $up = 0x0208; $wp = [IntPtr]16 }
        $cnt = if ($p.double) { 2 } else { 1 }
        for ($i=0; $i -lt $cnt; $i++) {
            [void][RmVirtWin]::PostMessageW($h, $down, $wp, $lp)
            [void][RmVirtWin]::PostMessageW($h, $up, [IntPtr]::Zero, $lp)
        }
    }
    'drag' {
        $a = ToPx $p.from_x $p.from_y $p.normalized
        $b = ToPx $p.to_x $p.to_y $p.normalized
        $down = 0x0201; $up = 0x0202; $wp = [IntPtr]1
        if ($p.button -eq 'right') { $down = 0x0204; $up = 0x0205; $wp = [IntPtr]2 }
        elseif ($p.button -eq 'middle') { $down = 0x0207; $up = 0x0208; $wp = [IntPtr]16 }
        [void][RmVirtWin]::PostMessageW($h, $down, $wp, [RmVirtWin]::MakeLParam($a[0], $a[1]))
        $steps = [Math]::Max(1, [int]$p.steps)
        for ($i=1; $i -le $steps; $i++) {
            $t = $i / [double]$steps
            $ix = [int][Math]::Round($a[0] + ($b[0] - $a[0]) * $t)
            $iy = [int][Math]::Round($a[1] + ($b[1] - $a[1]) * $t)
            [void][RmVirtWin]::PostMessageW($h, 0x0200, $wp, [RmVirtWin]::MakeLParam($ix, $iy))
        }
        [void][RmVirtWin]::PostMessageW($h, $up, [IntPtr]::Zero, [RmVirtWin]::MakeLParam($b[0], $b[1]))
    }
    'scroll' {
        if ($p.dy -ne 0) {
            $wp = [IntPtr]((([int]$p.dy * 120) -band 0xFFFF) -shl 16)
            [void][RmVirtWin]::PostMessageW($h, 0x020A, $wp, [IntPtr]::Zero)
        }
        if ($p.dx -ne 0) {
            $wp = [IntPtr]((([int]$p.dx * 120) -band 0xFFFF) -shl 16)
            [void][RmVirtWin]::PostMessageW($h, 0x020E, $wp, [IntPtr]::Zero)
        }
    }
    'type_text' {
        foreach ($ch in ([string]$p.text).ToCharArray()) {
            [void][RmVirtWin]::PostMessageW($h, 0x0102, [IntPtr][int]$ch, [IntPtr]::Zero)
        }
    }
    'hotkey' {
        foreach ($vk in $p.vks) {
            [void][RmVirtWin]::PostMessageW($h, 0x0100, [IntPtr][int]$vk, [IntPtr]::Zero)
        }
        $rev = @($p.vks); [Array]::Reverse($rev)
        foreach ($vk in $rev) {
            [void][RmVirtWin]::PostMessageW($h, 0x0101, [IntPtr][int]$vk, [IntPtr]::Zero)
        }
    }
}
PS;
    }

    private static function buildWin32PrintWindowScript(int $hwndInt, int $maxWidth): string
    {
        $loader = self::win32HelperLoaderPs();

        return <<<PS
\$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Drawing
{$loader}
\$h = [IntPtr][long]{$hwndInt}
\$r = New-Object RmVirtWin+RECT
if (-not [RmVirtWin]::GetWindowRect(\$h, [ref]\$r)) { exit 1 }
\$w = [Math]::Max(1, \$r.Right - \$r.Left)
\$hh = [Math]::Max(1, \$r.Bottom - \$r.Top)
\$bmp = New-Object System.Drawing.Bitmap(\$w, \$hh)
\$g = [System.Drawing.Graphics]::FromImage(\$bmp)
\$hdc = \$g.GetHdc()
[void][RmVirtWin]::PrintWindow(\$h, \$hdc, 2)
\$g.ReleaseHdc(\$hdc)
\$nw = [Math]::Min({$maxWidth}, \$w)
\$nh = [Math]::Max(1, [int][Math]::Round(\$hh * (\$nw / [double]\$w)))
\$dst = New-Object System.Drawing.Bitmap(\$nw, \$nh)
\$g2 = [System.Drawing.Graphics]::FromImage(\$dst)
\$g2.DrawImage(\$bmp, 0, 0, \$nw, \$nh)
\$ms = New-Object System.IO.MemoryStream
\$dst.Save(\$ms, [System.Drawing.Imaging.ImageFormat]::Jpeg)
[Console]::Out.Write([Convert]::ToBase64String(\$ms.ToArray()))
\$g2.Dispose(); \$dst.Dispose(); \$g.Dispose(); \$bmp.Dispose(); \$ms.Dispose()
PS;
    }
}
