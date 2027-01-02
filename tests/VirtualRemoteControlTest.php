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
            $encIdx = array_search('-EncodedCommand', $cmd, true);
            $script = ($encIdx !== false && isset($cmd[$encIdx + 1]))
                ? mb_convert_encoding((string) base64_decode((string) $cmd[$encIdx + 1], true), 'UTF-8', 'UTF-16LE')
                : (string) ($cmd[4] ?? '');
            if ($stdin === null && str_contains($script, 'PrintWindow')) {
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

    public function testAgentPolicyEnforcesLeastPrivilegeTiersForVirtualSession(): void
    {
        self::assertSame(AgentPolicy::TIER_OBSERVE, AgentPolicy::requiredTierForOp('agent_virtual_session', ['action' => 'status']));
        self::assertSame(AgentPolicy::TIER_OBSERVE, AgentPolicy::requiredTierForOp('agent_virtual_session', ['action' => 'uia_list']));
        self::assertSame(AgentPolicy::TIER_OPERATOR, AgentPolicy::requiredTierForOp('agent_virtual_session', ['action' => 'bind_window']));
        self::assertSame(AgentPolicy::TIER_OPERATOR, AgentPolicy::requiredTierForOp('agent_virtual_session', ['action' => 'uia_set_text']));
        self::assertSame(AgentPolicy::TIER_FULL, AgentPolicy::requiredTierForOp('agent_virtual_session', ['action' => 'cdp_eval']));
    }

    public function testWindowsUiaAndLoopbackCdpVirtualActions(): void
    {
        $runner = static function (array $cmd, ?string $stdin, float $timeout): array {
            if (($cmd[0] ?? '') === 'py') {
                return ['exit_code' => 0, 'stdout' => '{"type":"string","value":"VIRTUAL_INPUT_OK"}', 'stderr' => '', 'timed_out' => false];
            }
            if ($stdin === null) {
                return ['exit_code' => 0, 'stdout' => '[{"type":"Edit","name":"Prompt","patterns":"Value"},{"type":"Button","name":"Send","patterns":"Invoke"}]', 'stderr' => '', 'timed_out' => false];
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

        $runtime->virtualSession(['action' => 'bind_window', 'window_handle' => '0x001F0EF8']);
        $list = $runtime->virtualSession(['action' => 'uia_list']);
        self::assertTrue($list['ok']);
        self::assertSame(2, $list['count']);

        $setText = $runtime->virtualSession(['action' => 'uia_set_text', 'name' => 'Prompt', 'text' => 'hello']);
        self::assertTrue($setText['ok']);
        self::assertSame('virtual-uia', $setText['input_mode']);

        $invoke = $runtime->virtualSession(['action' => 'uia_invoke', 'name' => 'Send']);
        self::assertTrue($invoke['ok']);

        $cdpBind = $runtime->virtualSession(['action' => 'bind_cdp', 'cdp_url' => 'http://127.0.0.1:9222']);
        self::assertTrue($cdpBind['ok']);
        self::assertSame('http://127.0.0.1:9222', $cdpBind['cdp_url']);

        $eval = $runtime->virtualSession(['action' => 'cdp_eval', 'expression' => '"VIRTUAL_INPUT_OK"']);
        self::assertTrue($eval['ok']);
        self::assertSame('VIRTUAL_INPUT_OK', $eval['result']['value']);
        self::assertCount(0, $injector->injectedEvents());
    }

    public function testNonLoopbackCdpUrlIsRejected(): void
    {
        $this->expectException(InvalidArgumentException::class);
        VirtualInputBackend::normalizeLoopbackCdpUrl('http://192.168.1.50:9222');
    }

    public function testCdpEvalRejectsNulBytes(): void
    {
        $backend = new VirtualInputBackend(
            OsEnvironment::Windows,
            static fn (): array => ['exit_code' => 0, 'stdout' => '', 'stderr' => '', 'timed_out' => false],
        );
        $backend->bindCdp('http://127.0.0.1:9222');
        $this->expectException(InvalidArgumentException::class);
        $backend->cdpEval("1 + 1\0");
    }
}
