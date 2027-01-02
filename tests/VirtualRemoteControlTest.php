<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use Valgorithms\Rigmesh\Agent\AgentPolicy;
use Valgorithms\Rigmesh\Agent\DesktopAgentRuntime;
use Valgorithms\Rigmesh\Agent\VirtualInputBackend;
use Valgorithms\Rigmesh\Peripherals\Driver\VirtualInputInjector;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Security\SharePolicy;

final class VirtualRemoteControlTest extends TestCase
{
    public function testWindowsHwndVirtualInputDoesNotTouchPhysicalHidInjector(): void
    {
        $commands = [];
        $runner = static function (array $cmd, ?string $stdin, float $timeout) use (&$commands): array {
            $commands[] = ['cmd' => $cmd, 'stdin' => $stdin];
            if ($stdin === null && str_contains((string) ($cmd[4] ?? ''), 'PrintWindow')) {
                // Minimal valid JPEG SOI + SOF0 + EOI
                $jpeg = "\xFF\xD8\xFF\xC0\x00\x11\x08\x02\xD0\x05\x00\x03\x01\x11\x00\x02\x11\x01\x03\x11\x01\xFF\xD9";

                return ['exit_code' => 0, 'stdout' => base64_encode($jpeg), 'stderr' => '', 'timed_out' => false];
            }

            return ['exit_code' => 0, 'stdout' => '', 'stderr' => '', 'timed_out' => false];
        };

        $injector = new VirtualInputInjector();
        $runtime = new DesktopAgentRuntime(
            stateDir: sys_get_temp_dir(),
            osEnv: OsEnvironment::Windows,
            peerId: 'win-peer',
            label: 'WinNode',
            policy: new SharePolicy(),
            injector: $injector,
            commandRunner: $runner,
        );

        $bound = $runtime->virtualSession(['action' => 'bind_window', 'window_handle' => '0x001A0B2C']);
        self::assertTrue($bound['ok']);
        self::assertTrue($bound['active']);
        self::assertSame('0x001A0B2C', $bound['target_hwnd']);

        $click = $runtime->click(0.5, 0.5, normalized: true);
        self::assertTrue($click['ok']);
        self::assertSame('virtual-hwnd', $click['input_mode']);
        self::assertCount(0, $injector->injectedEvents(), 'Physical HID injector must not receive events in virtual mode.');

        $typed = $runtime->typeText('hello');
        self::assertTrue($typed['ok']);
        self::assertSame('virtual-hwnd', $typed['input_mode']);
        self::assertCount(0, $injector->injectedEvents());

        $shot = $runtime->captureScreenshot(1280, 75);
        self::assertTrue($shot['ok']);
        self::assertSame('win32-printwindow', $shot['backend']);
        self::assertSame('virtual-hwnd', $shot['input_mode']);
        self::assertSame(1280, $shot['width']);
        self::assertSame(720, $shot['height']);

        // Explicit takeover opt-in routes to the physical HID injector
        $takeoverClick = $runtime->click(100, 100, screenWidth: 1920, screenHeight: 1080, takeover: true);
        self::assertTrue($takeoverClick['ok']);
        self::assertSame('takeover', $takeoverClick['input_mode']);
        self::assertGreaterThan(0, count($injector->injectedEvents()));
    }

    public function testLinuxXvfbVirtualDisplayRoutesInputAndScreenshotToIsolatedDisplay(): void
    {
        $commands = [];
        $runner = static function (array $cmd, ?string $stdin, float $timeout) use (&$commands): array {
            $commands[] = $cmd;
            if (($cmd[0] ?? '') === 'sh') {
                return ['exit_code' => 0, 'stdout' => "4242\n", 'stderr' => '', 'timed_out' => false];
            }
            if (($cmd[0] ?? '') === 'ffmpeg') {
                $jpeg = "\xFF\xD8\xFF\xC0\x00\x11\x08\x02\xD0\x05\x00\x03\x01\x11\x00\x02\x11\x01\x03\x11\x01\xFF\xD9";

                return ['exit_code' => 0, 'stdout' => $jpeg, 'stderr' => '', 'timed_out' => false];
            }

            return ['exit_code' => 0, 'stdout' => '', 'stderr' => '', 'timed_out' => false];
        };

        $injector = new VirtualInputInjector();
        $runtime = new DesktopAgentRuntime(
            stateDir: sys_get_temp_dir(),
            osEnv: OsEnvironment::LinuxNative,
            peerId: 'linux-peer',
            label: 'LinuxNode',
            policy: new SharePolicy(),
            injector: $injector,
            commandRunner: $runner,
        );

        $started = $runtime->virtualSession(['action' => 'start_display', 'display' => ':99', 'width' => 1280, 'height' => 720]);
        self::assertTrue($started['ok']);
        self::assertTrue($started['active']);
        self::assertSame(':99', $started['virtual_display']);
        self::assertSame(4242, $started['xvfb_pid']);

        $click = $runtime->click(0.5, 0.5, normalized: true);
        self::assertTrue($click['ok']);
        self::assertSame('virtual-xvfb', $click['input_mode']);
        self::assertSame(':99', $click['display']);
        self::assertSame(640, $click['x']);
        self::assertSame(360, $click['y']);
        self::assertCount(0, $injector->injectedEvents());

        $hotkey = $runtime->hotkey(['ctrl', 'c']);
        self::assertTrue($hotkey['ok']);
        self::assertSame('virtual-xvfb', $hotkey['input_mode']);

        $shot = $runtime->captureScreenshot(1280, 75);
        self::assertTrue($shot['ok']);
        self::assertSame('ffmpeg-x11grab-xvfb', $shot['backend']);
        self::assertSame(':99', $shot['display']);

        $stopped = $runtime->virtualSession(['action' => 'stop_display']);
        self::assertFalse($stopped['active']);
        self::assertNull($stopped['virtual_display']);
    }

    public function testHostDisplayZeroIsRejectedForVirtualXvfb(): void
    {
        $this->expectException(InvalidArgumentException::class);
        VirtualInputBackend::normalizeDisplay(':0');
    }

    public function testAgentPolicyAuthorizesVirtualSessionAtOperatorTier(): void
    {
        self::assertSame(AgentPolicy::TIER_OPERATOR, AgentPolicy::requiredTierForOp('agent_virtual_session'));
    }
}
